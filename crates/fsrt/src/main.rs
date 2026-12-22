#![allow(clippy::type_complexity)]

mod commands;
mod forge_project;
mod imports;
mod interpreter;
#[cfg(test)]
mod test;

use clap::{Parser, ValueEnum, ValueHint};
use forge_permission_resolver::{permissions_cache::CacheConfig, permissions_resolver::PermMap};
use glob::glob;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    env, fmt, fs,
    path::{Path, PathBuf},
};

use graphql_parser::{
    query::{Mutation, Query, SelectionSet},
    schema::{EnumType, EnumValue, ObjectType},
};

use graphql_parser::{
    parse_schema,
    query::{self, Definition, Field, OperationDefinition, Selection, Type, parse_query},
    schema::{ObjectTypeExtension, TypeDefinition, TypeExtension},
};

use tracing::{debug, warn};
use tracing_subscriber::{EnvFilter, prelude::*};
use tracing_tree::HierarchicalLayer;

use forge_analyzer::{
    arbitrary_code_execution::ArbitraryCodeExecutionChecker,
    checkers::{
        AuthHeaderChecker, AuthZChecker, AuthenticateChecker, DEFAULT_EXCLUDED_SECRET_SUFFIXES,
        DEFAULT_SECRET_SUFFIXES, ForgeRuntimeVersionPolicyChecker, PermissionChecker,
        PermissionVuln, PersonalDataKind, PersonalDataLoggingChecker, SecretChecker,
        SecretLoggingChecker, SecretSuffixes, SecretType,
    },
    ctx::ModId,
    definitions::{Const, DefId, PackageData, Value},
    reporter::{CoverageNote, Report, Reporter},
    sql_injection::SqlInjectionChecker,
};

use crate::{
    commands::Command,
    forge_project::{ForgeProjectFromDir, ForgeProjectTrait, find_manifest_path},
    interpreter::InterpreterFactory,
};
use forge_loader::manifest::{self, Entrypoint};
use walkdir::WalkDir;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum Scanner {
    Authentication,
    Authorization,
    AuthHeader,
    Permission,
    Secret,
    SecretLogging,
    ArbitraryCodeExecution,
    RuntimeVersion,
    SqlInjection,
    PersonalDataLogging,
}

impl Scanner {
    /// Opt-in scanners only run when selected with `--scanners`.
    fn enabled_by_default(self) -> bool {
        !matches!(
            self,
            Self::SecretLogging
                | Self::ArbitraryCodeExecution
                | Self::SqlInjection
                | Self::PersonalDataLogging
        )
    }
}

/// Options for one scanner are a flattened group: each flag is prefixed with the
/// scanner's name, and `--help` lists the group under its own heading.
#[derive(clap::Args, Debug)]
#[command(next_help_heading = "Secret logging (--scanners secret-logging)")]
struct SecretLoggingArgs {
    /// Comma separated property-name suffixes that mark a secret, compared
    /// case-insensitively after removing `_` and `-`. A property read from a
    /// secret is reported only when its last property name matches one.
    #[arg(
        long = "secret-logging-suffixes",
        value_name = "SUFFIXES",
        value_delimiter = ',',
        default_values = DEFAULT_SECRET_SUFFIXES
    )]
    suffixes: Vec<String>,

    /// Comma separated suffixes that never mark a secret. The longest
    /// matching suffix decides.
    #[arg(
        long = "secret-logging-excluded-suffixes",
        value_name = "SUFFIXES",
        value_delimiter = ',',
        default_values = DEFAULT_EXCLUDED_SECRET_SUFFIXES
    )]
    excluded_suffixes: Vec<String>,
}

impl SecretLoggingArgs {
    fn suffixes(&self) -> SecretSuffixes {
        SecretSuffixes::new(&self.suffixes, &self.excluded_suffixes)
    }
}

/// A kind of personal data the personal-data logging scanner reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum PersonalDataKindArg {
    Name,
    Email,
    AccountId,
    Ugc,
}

impl From<PersonalDataKindArg> for PersonalDataKind {
    fn from(kind: PersonalDataKindArg) -> Self {
        match kind {
            PersonalDataKindArg::Name => Self::Name,
            PersonalDataKindArg::Email => Self::Email,
            PersonalDataKindArg::AccountId => Self::AccountId,
            PersonalDataKindArg::Ugc => Self::Ugc,
        }
    }
}

/// Options for the personal-data logging scanner, in the same shape as
/// `SecretLoggingArgs`.
#[derive(clap::Args, Debug)]
#[command(next_help_heading = "Personal data logging (--scanners personal-data-logging)")]
struct PersonalDataLoggingArgs {
    /// Comma separated kinds of personal data to report. Narrowing the kinds
    /// never changes the check name of a finding that is still reported.
    #[arg(
        long = "personal-data-logging-kinds",
        value_name = "KINDS",
        value_enum,
        value_delimiter = ',',
        default_values_t = [
            PersonalDataKindArg::Name,
            PersonalDataKindArg::Email,
            PersonalDataKindArg::AccountId,
            PersonalDataKindArg::Ugc,
        ]
    )]
    kinds: Vec<PersonalDataKindArg>,
}

impl PersonalDataLoggingArgs {
    fn kinds(&self) -> impl Iterator<Item = PersonalDataKind> + '_ {
        self.kinds.iter().copied().map(PersonalDataKind::from)
    }
}

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    #[arg(short, long)]
    debug: bool,

    /// Print diagnostics to stderr. A valid `FORGE_LOG` filter takes precedence.
    #[arg(long, global = true, default_value_t = false, display_order = 100)]
    verbose: bool,

    /// Dump the IR for the specified function
    #[arg(long)]
    dump_ir: Option<String>,

    /// Dump the Dominator Tree for specified file
    #[arg(long)]
    dump_dt: Option<String>,

    /// A specific function to scan. Must be an entrypoint specified in `manifest.yml`
    #[arg(short, long)]
    function: Option<String>,

    /// The Marketplace app key.
    #[arg(long)]
    appkey: Option<String>,

    /// A file to redirect output to.
    #[arg(short, long)]
    out: Option<PathBuf>,

    #[arg(long)]
    graphql_schema_path: Option<PathBuf>,

    /// If true, disable cached permissions and re-download and reparse Swagger files.
    #[arg(long, default_value_t = false)]
    no_cache: bool,

    /// Path to store or load cached permissions. If not provided, defaults to `~/.cache/fsrt`.
    #[arg(long)]
    cached_permissions_path: Option<PathBuf>,

    /// Comma separated list of scanners to enable. Defaults to all of them except
    /// secret-logging, arbitrary-code-execution, sql-injection and
    /// personal-data-logging, which only run when selected.
    #[arg(long, value_delimiter = ',')]
    scanners: Vec<Scanner>,

    /// Scan all function/closure bodies for auth-header issues, not just entrypoint-reachable code.
    #[arg(long, default_value_t = true)]
    scan_functions: bool,

    /// The directory to scan. Assumes there is a `manifest.ya?ml` file in the top level
    /// directory, and that the handlers are located in `src/`. `src/` is read in full. A source
    /// file anywhere else in the app is read only when a file that is read imports it, by a
    /// relative path, a path from the app root or a path under `src/`, directly or through
    /// other such files: a front-end bundle or a leftover build folder that nothing imports is
    /// skipped. Files in `node_modules/` and dot-folders and minified `*.min.js` builds are
    /// never read, and imports of packages, dynamic imports with a variable, `tsconfig.json`
    /// path aliases and monorepo workspace packages are not followed. At most 2,000 files
    /// outside `src/` are read; the rest are skipped with a warning. Symlinks to files inside
    /// the app are read; links to folders or outside the app are not
    #[arg(name = "DIRS", default_values_os_t = std::env::current_dir(), value_hint = ValueHint::DirPath)]
    dirs: Vec<PathBuf>,

    /// Run a subcommand instead of the default scan.
    #[command(subcommand)]
    command: Option<Command>,

    #[arg(long)]
    enable_aec_mode: bool,

    #[command(flatten)]
    secret_logging: SecretLoggingArgs,

    #[command(flatten)]
    personal_data_logging: PersonalDataLoggingArgs,
}

impl Args {
    fn scanner_enabled(&self, scanner: Scanner) -> bool {
        if self.scanners.is_empty() {
            scanner.enabled_by_default()
        } else {
            self.scanners.contains(&scanner)
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct ResolvedEntryPoint<'a> {
    function_key: &'a str,
    handler: &'a str,
    module_bindings: Vec<manifest::ModuleBinding<'a>>,
    func_name: &'a str,
    path: PathBuf,
    module: ModId,
    def_id: DefId,
    invocation_def: DefId,
    product_events: Vec<&'a str>,
    scheduled: bool,
    webtrigger: bool,
    invokable: bool,
    admin: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    TranspiledAsyncError,
    UnableToReport,
}

impl std::error::Error for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TranspiledAsyncError => write!(f, "Could not scan due to transpiled async."),
            Error::UnableToReport => write!(f, "Could not report."),
        }
    }
}

/// How the platform invokes an entrypoint, which decides what its arguments are.
fn entry_input_category(func: &ResolvedEntryPoint<'_>) -> forge_analyzer::interp::InputCategory {
    if func.webtrigger {
        forge_analyzer::interp::InputCategory::WebRequest
    } else if !func.product_events.is_empty() {
        forge_analyzer::interp::InputCategory::ProductEvent
    } else {
        forge_analyzer::interp::InputCategory::Payload
    }
}

fn contains_transpiled_async(source: &str) -> bool {
    const TRANSPILED_ASYNC_MARKERS: [&str; 4] = [
        "__awaiter",
        "__generator",
        "_asyncToGenerator",
        "regeneratorRuntime",
    ];

    TRANSPILED_ASYNC_MARKERS
        .iter()
        .any(|marker| source.contains(marker))
}

struct PermissionsAndNextSelection<'a, 'b> {
    permission_vec: Vec<&'a str>,
    next_selection: NextSelection<'a, 'b>,
}

struct NextSelection<'a, 'b> {
    selection_set: &'b SelectionSet<'b, &'b str>,
    next_type: &'a str,
}

fn parse_grapqhql_schema<'a: 'b, 'b>(
    schema_doc: &'a [graphql_parser::schema::Definition<'a, &'a str>],
    query_doc: &'b [graphql_parser::query::Definition<'b, &'b str>],
) -> Vec<&'a str> {
    let mut permission_list = vec![];

    // dequeue of (parsed_query_selection: SelectionSet, schema_type_field: Field)
    let mut deq = VecDeque::from([]);

    let fragments: HashMap<&str, &Vec<graphql_parser::query::Selection<'_, &str>>> = query_doc
        .iter()
        .filter_map(|def| match def {
            Definition::Fragment(fragment) => {
                Some((fragment.name, fragment.selection_set.items.as_ref()))
            }
            _ => None,
        })
        .collect();

    query_doc.iter().for_each(|def| match def {
        Definition::Operation(OperationDefinition::Mutation(Mutation {
            selection_set, ..
        }))
        | Definition::Operation(OperationDefinition::Query(Query { selection_set, .. })) => deq
            .extend(selection_set.items.iter().filter_map(|item| {
                let definition =
                    if let Definition::Operation(OperationDefinition::Mutation(_)) = def {
                        "Mutation"
                    } else if let Definition::Operation(OperationDefinition::Query(_)) = def {
                        "Query"
                    } else {
                        "Unkown"
                    };

                if let Selection::Field(field) = &item
                    && let Some(PermissionsAndNextSelection { next_selection, .. }) =
                        get_permissions_and_next_selection(field, schema_doc, definition)
                {
                    return Some(next_selection);
                };
                None
            })),
        _ => {}
    });

    while let Some(NextSelection {
        next_type: schema_field,
        selection_set: query_set,
    }) = deq.pop_front()
    {
        deq.extend(
            query_set
                .items
                .iter()
                .filter_map(|item| {
                    if let Selection::Field(field) = &item {
                        if let Some(PermissionsAndNextSelection {
                            permission_vec,
                            next_selection,
                        }) = get_permissions_and_next_selection(field, schema_doc, schema_field)
                        {
                            permission_list.extend(permission_vec);
                            return Some(vec![next_selection]);
                        };
                    } else if let Selection::FragmentSpread(fragment_spread) = item {
                        // check to see if the fragment spread resolves as fragmemnt
                        if let Some(set) = fragments.get(&fragment_spread.fragment_name) {
                            return Some(
                                set.iter()
                                    .filter_map(|selection| {
                                        if let Selection::Field(field) = selection
                                            && let Some(PermissionsAndNextSelection {
                                                permission_vec,
                                                next_selection,
                                            }) = get_permissions_and_next_selection(
                                                field,
                                                schema_doc,
                                                schema_field,
                                            )
                                        {
                                            permission_list.extend(permission_vec);
                                            return Some(next_selection);
                                        };
                                        None
                                    })
                                    .collect(),
                            );
                        }
                    }

                    None
                })
                .flatten(),
        )
    }

    permission_list
}

fn get_permissions_and_next_selection<'a, 'b>(
    field: &'b Field<'b, &'b str>,
    schema_doc: &'a [graphql_parser::schema::Definition<'a, &'a str>],
    schema_field: &'b str,
) -> Option<PermissionsAndNextSelection<'a, 'b>> {
    let field_type = get_type_or_typex_with_name(schema_doc, schema_field)
        .find(|sub_field| sub_field.name == field.name);

    if let Some(field_type) = field_type
        && let Type::NamedType(name) = &&field_type.field_type
    {
        return Some(PermissionsAndNextSelection {
            permission_vec: get_field_directives(field_type),
            next_selection: NextSelection {
                selection_set: &field.selection_set,
                next_type: name,
            },
        });
    }
    None
}

fn get_type_or_typex_with_name<'a, 'b>(
    definitions: &'a [graphql_parser::schema::Definition<'a, &'a str>],
    search_name: &'b str,
) -> impl Iterator<Item = &'a graphql_parser::schema::Field<'a, &'a str>> + use<'a, 'b> {
    definitions
        .iter()
        .filter_map(move |def| match def {
            graphql_parser::schema::Definition::TypeDefinition(TypeDefinition::Object(
                ObjectType { name, fields, .. },
            ))
            | graphql_parser::schema::Definition::TypeExtension(TypeExtension::Object(
                ObjectTypeExtension { name, fields, .. },
            )) => {
                if name == &search_name {
                    return Some(fields);
                }
                None
            }
            _ => None,
        })
        .flatten()
}

fn get_field_directives<'a>(field: &'a graphql_parser::schema::Field<'_, &'a str>) -> Vec<&'a str> {
    let mut perm_vec = vec![];
    field.directives.iter().for_each(|directive| {
        if directive.name == "scopes" {
            directive.arguments.iter().for_each(|arg| {
                if arg.0 == "required"
                    && let query::Value::List(val) = &arg.1
                {
                    val.iter().for_each(|val| {
                        if let query::Value::Enum(en) = val {
                            perm_vec.push(*en);
                        }
                    });
                }
            });
        }
    });
    perm_vec
}

fn check_graphql_and_perms<'a>(
    val: &'a Value,
    path: &'a graphql_parser::schema::Document<'a, &'a str>,
) -> Vec<&'a str> {
    let mut operations = vec![];

    match val {
        Value::Const(Const::Literal(s)) => {
            if let std::result::Result::Ok(query_doc) = parse_query::<&str>(s) {
                operations.extend(parse_grapqhql_schema(
                    &path.definitions,
                    &query_doc.definitions,
                ));
            }
        }
        Value::Phi(vals) => vals.iter().for_each(|val| match val {
            Const::Literal(s) => {
                if let std::result::Result::Ok(query_doc) = parse_query::<&str>(s) {
                    operations.extend(parse_grapqhql_schema(
                        &path.definitions,
                        &query_doc.definitions,
                    ));
                }
            }
        }),
        _ => {}
    }

    operations
}

fn is_js_file<P: AsRef<Path>>(path: P) -> bool {
    path.as_ref()
        .extension()
        .is_some_and(|ext| ext == "jsx" || ext == "js" || ext == "tsx" || ext == "ts")
}

/// Deepest directory level scanned below `src/`.
const MAX_SOURCE_DEPTH: usize = 5;

/// Whether a walked entry is a source file the scan may read. A regular file with a JS/TS name
/// is; so is a symlink whose fully resolved target is a regular file inside `app_root` (the
/// module keeps the path of the link, which is the one the app imports). A directory named like
/// a source file, a link to a directory, to a file outside the app, a broken link and a link
/// loop are not. `app_root` is the canonical app directory; without it no link is followed.
fn is_source_file(entry: &walkdir::DirEntry, app_root: Option<&Path>) -> bool {
    if !is_js_file(entry.path()) {
        return false;
    }
    let file_type = entry.file_type();
    if file_type.is_file() {
        return true;
    }
    file_type.is_symlink()
        && app_root.is_some_and(|app_root| {
            fs::canonicalize(entry.path())
                .is_ok_and(|target| target.is_file() && target.starts_with(app_root))
        })
}

fn collect_sourcefiles(app_dir: &Path, src_dir: &Path) -> impl Iterator<Item = PathBuf> {
    let app_root = fs::canonicalize(app_dir).ok();
    WalkDir::new(src_dir)
        .min_depth(1)
        .max_depth(MAX_SOURCE_DEPTH)
        .into_iter()
        .filter_map(move |e| {
            let entry = e.ok()?;
            is_source_file(&entry, app_root.as_deref()).then(|| entry.into_path())
        })
}

/// Transpiled async in `src/` fails the scan. A file outside `src/` only gets left out: it is
/// often build output (`dist/`, `build/`) that a scan used to ignore completely.
fn without_transpiled_async_outside_src(
    paths: HashSet<PathBuf>,
    src_dir: &Path,
) -> HashSet<PathBuf> {
    paths
        .into_iter()
        .filter(|path| {
            let transpiled = !path.starts_with(src_dir)
                && fs::read_to_string(path).is_ok_and(|source| contains_transpiled_async(&source));
            if transpiled {
                warn!(
                    "skipping {} because it contains transpiled async",
                    path.display()
                );
            }
            !transpiled
        })
        .collect()
}

fn check_perm(perm: &str) -> bool {
    !matches!(perm, "storage:app" | "report:personal-data")
}

fn get_empty_report() -> Report {
    Reporter::new().into_report()
}

fn check_remotes(remotes: &Option<Vec<manifest::Remotes>>) -> HashSet<String> {
    let Some(content) = remotes else {
        return HashSet::new();
    };

    let result = content
        .iter()
        .filter(|e| e.passes_system_auth() && !e.passes_user_auth())
        .map(|e| e.key.clone());

    HashSet::from_iter(result)
}

fn has_remote_auth(remotes: &Option<Vec<manifest::Remotes>>) -> bool {
    let Some(content) = remotes else {
        return false;
    };

    content.iter().any(|e| e.contains_auth())
}

#[tracing::instrument(level = "debug")]
pub(crate) fn scan_directory<'a>(
    dir: PathBuf,
    opts: &mut Args,
    project: impl ForgeProjectTrait<'a> + std::fmt::Debug,
    secret_packages: &[PackageData],
) -> Result<Report> {
    let src_dir = dir.join("src");
    let paths = without_transpiled_async_outside_src(project.get_paths(), &src_dir);
    let manifest = match project.get_manifest() {
        Ok(manifest) => manifest,
        Err(err) => {
            let error_message = format!(
                "Could not process manifest, failed on {err}, submit an issue if you believe this is a bug --> https://github.com/atlassian-labs/FSRT/issues"
            );
            warn!("{error_message}");
            return Ok(Report::error(
                error_message,
                vec![opts.appkey.clone().unwrap_or_default()],
            ));
        }
    };

    let runtime_policy_vuln = if opts.scanner_enabled(Scanner::RuntimeVersion) {
        ForgeRuntimeVersionPolicyChecker::check(
            manifest
                .app
                .runtime
                .as_ref()
                .and_then(|runtime| runtime.name),
        )
    } else {
        None
    };

    let requested_permissions = manifest.permissions;
    let permissions_declared = requested_permissions
        .scopes
        .iter()
        .map(|s| s.replace('\"', ""))
        .filter(|s| check_perm(s))
        .collect::<Vec<_>>();
    let permset = permissions_declared
        .iter()
        .map(|s| s.as_str())
        .collect::<HashSet<_>>();
    // FIXME: Find Custom UI path instead
    // Dumping exits before any scanner runs.
    let run_permission_scanner = opts.dump_ir.is_none()
        && opts.dump_dt.is_none()
        && opts.scanner_enabled(Scanner::Permission)
        && manifest.resources.is_empty();
    // Only the permission scanner needs the Swagger specs, which may require a download.
    let permission_cache = run_permission_scanner.then(|| {
        CacheConfig::new(
            !opts.no_cache
                && !std::env::var("FSRT_CACHE").is_ok_and(|value| {
                    let value = value.trim();
                    value == "0" || value.eq_ignore_ascii_case("false")
                }),
            opts.cached_permissions_path.clone(),
        )
    });
    let mut perm_map = permission_cache
        .as_ref()
        .map(|config| PermMap::new(&permset, config))
        .unwrap_or_default();
    let contains_remote_auth_token = has_remote_auth(&manifest.remotes);

    let mut sorted_paths: Vec<PathBuf> = paths.iter().cloned().collect();
    sorted_paths.sort();

    let suspicious_remotes = check_remotes(&manifest.remotes);
    let mut proj = project.with_files_and_sourceroot(
        // the real source root: `baseUrl`-style imports (`utils/db`) are looked up below it
        &src_dir,
        sorted_paths,
        |path| !path.starts_with(&src_dir),
        secret_packages,
        &mut perm_map,
        &suspicious_remotes,
    )?;

    let name = manifest.app.name.unwrap_or_default();

    let transpiled_async = paths.iter().any(|path| {
        fs::read_to_string(path).is_ok_and(|source| contains_transpiled_async(&source))
    });

    if transpiled_async {
        warn!("Unable to scan due to transpiled async");
        Err(Error::TranspiledAsyncError)?;
    }
    let run_permission_checker = run_permission_scanner && !contains_remote_auth_token;
    let run_authentication_scanner = opts.scanner_enabled(Scanner::Authentication);
    let run_authorization_scanner = opts.scanner_enabled(Scanner::Authorization);
    let run_auth_header_scanner = opts.scanner_enabled(Scanner::AuthHeader);
    let run_secret_scanner = opts.scanner_enabled(Scanner::Secret);
    let run_secret_logging_scanner = opts.scanner_enabled(Scanner::SecretLogging);
    let run_arbitrary_code_execution_scanner =
        opts.scanner_enabled(Scanner::ArbitraryCodeExecution);
    let run_sql_injection_scanner = opts.scanner_enabled(Scanner::SqlInjection)
        && SqlInjectionChecker::has_candidate_sinks(&proj.env);
    let run_personal_data_logging_scanner = opts.scanner_enabled(Scanner::PersonalDataLogging)
        && PersonalDataLoggingChecker::has_candidate_sinks(&proj.env);
    let scan_functions =
        opts.scan_functions || std::env::var_os("SCAN_FUNCTIONS").is_some_and(|s| !s.is_empty());

    // Entrypoints that cannot be followed to a function are skipped by every scanner. Keep
    // them so the report can say so instead of looking like a clean result.
    let mut coverage_notes = Vec::new();
    let funcrefs: Vec<_> = manifest
        .modules
        .into_analyzable_functions()
        .filter_map(|entrypoint| {
            let function_key = entrypoint.function.key();
            let handler = entrypoint.handler;
            match entrypoint.function.try_resolve(&paths, &dir) {
                Ok(function) => Some(Entrypoint {
                    function,
                    handler,
                    module_bindings: entrypoint.module_bindings,
                    invokable: entrypoint.invokable,
                    web_trigger: entrypoint.web_trigger,
                    admin: entrypoint.admin,
                    product_events: entrypoint.product_events,
                    scheduled: entrypoint.scheduled,
                }),
                Err(err) => {
                    warn!("could not resolve entrypoint {function_key}: {err}");
                    coverage_notes.push(CoverageNote {
                        function_key: function_key.to_owned(),
                        handler: handler.to_owned(),
                        reason: "the handler file was not found in the app source".to_owned(),
                    });
                    None
                }
            }
        })
        .collect();

    coverage_notes.extend(proj.add_funcs(funcrefs));
    // resolve_calls(&mut proj.ctx);
    if let Some(func) = opts.dump_ir.as_ref() {
        proj.env.dump_function(&mut std::io::stdout().lock(), func);
        std::process::exit(0);
    }

    if let Some(func) = opts.dump_dt.as_ref() {
        proj.env.dump_tree(&mut std::io::stdout().lock(), func);
        std::process::exit(0);
    }

    // Hardcoded credentials remain findings even in trivially unreachable code.
    let mut secret_checker = SecretChecker::new();
    if run_secret_scanner {
        let interpreters = InterpreterFactory::new(&proj.env, permissions_declared.clone(), None);
        let mut interp = interpreters.create::<SecretChecker>(true);
        for func in &proj.funcs {
            if let Err(err) = interp.run_checker(
                func.def_id,
                &mut secret_checker,
                func.path.clone(),
                func.func_name.to_owned(),
            ) {
                warn!("error while running secret checker: {err}");
            }
        }
    }
    proj.env.simplify_constant_branches();

    let interpreters = InterpreterFactory::new(
        &proj.env,
        permissions_declared,
        permission_cache.as_ref().filter(|_| run_permission_checker),
    );
    let mut authz_interp =
        run_authorization_scanner.then(|| interpreters.create::<AuthZChecker>(true));
    let mut authn_interp =
        run_authentication_scanner.then(|| interpreters.create::<AuthenticateChecker>(true));
    let mut secret_logging_interp =
        run_secret_logging_scanner.then(|| interpreters.create::<SecretLoggingChecker>(false));
    let mut arbitrary_code_execution_interp = run_arbitrary_code_execution_scanner
        .then(|| interpreters.create::<ArbitraryCodeExecutionChecker>(false));
    // Auth-header checks handle uncalled bodies separately in the full-function pass.
    let mut auth_header_interp =
        run_auth_header_scanner.then(|| interpreters.create::<AuthHeaderChecker>(false));
    let mut perm_interp =
        run_permission_checker.then(|| interpreters.create::<PermissionChecker<'_>>(true));

    let mut reporter = Reporter::new();
    reporter.add_app(opts.appkey.clone().unwrap_or_default(), name.to_owned());
    reporter.add_coverage_notes(coverage_notes);
    if let Some(vuln) = runtime_policy_vuln {
        reporter.add_vulnerabilities([vuln]);
    }

    let mut secret_logging_checker = SecretLoggingChecker::new(opts.secret_logging.suffixes());
    let mut auth_header_checker = AuthHeaderChecker::new();
    let mut arbitrary_code_execution_checker = ArbitraryCodeExecutionChecker::new();
    let mut sql_checker = SqlInjectionChecker::new(std::sync::Arc::clone(&proj.sm));
    let mut personal_data_logging_checker = PersonalDataLoggingChecker::new(
        std::sync::Arc::clone(&proj.sm),
        dir.clone(),
        opts.personal_data_logging.kinds(),
    );

    if run_secret_scanner
        && let Some(providers) = &manifest.providers
        && let Some(auth_providers) = &providers.auth
    {
        for provider in auth_providers {
            let secrets = provider.find_hardcoded_secrets();
            for location in secrets {
                let field_name = location.rsplit('.').next().unwrap_or("").to_string();
                secret_checker.add_manifest_secret(location, field_name, SecretType::OAuthProvider);
            }
        }
    }

    for func in &proj.funcs {
        if let Some(interp) = &mut arbitrary_code_execution_interp
            && let Err(err) = interp.run_checker(
                func.def_id,
                &mut arbitrary_code_execution_checker,
                func.path.clone(),
                func.func_name.to_owned(),
            )
        {
            warn!("error while running arbitrary code execution checker: {err}");
        }
        if let Some(interp) = &mut secret_logging_interp
            && let Err(err) = interp.run_checker(
                func.def_id,
                &mut secret_logging_checker,
                func.path.clone(),
                func.func_name.to_owned(),
            )
        {
            warn!("error while running secret logging checker: {err}");
        }
        if let Some(interp) = &mut perm_interp {
            let mut checker = PermissionChecker::new();
            if let Err(err) = interp.run_checker(
                func.def_id,
                &mut checker,
                func.path.clone(),
                func.func_name.to_owned(),
            ) {
                warn!("error while running permission checker: {err}");
            }
        }

        if let Some(interp) = &mut auth_header_interp
            && let Err(err) = interp.run_checker(
                func.def_id,
                &mut auth_header_checker,
                func.path.clone(),
                func.func_name.to_owned(),
            )
        {
            warn!("error while running auth header checker: {err}");
        }

        if run_sql_injection_scanner {
            // SQL source state is entrypoint-specific. A fresh interpreter prevents
            // one resolver or trigger from tainting an unrelated entrypoint.
            let mut sql_interp = interpreters.create::<SqlInjectionChecker>(false);
            sql_interp.set_input_category(entry_input_category(func));
            if let Err(err) = sql_interp.run_checker_with_contract(
                func.invocation_def,
                &mut sql_checker,
                func.path.clone(),
                func.func_name.to_owned(),
                forge_analyzer::interp::InvocationContract::ForgeFunction,
            ) {
                warn!("error while running SQL injection checker: {err}");
            }
        }

        if run_personal_data_logging_scanner {
            // What an entrypoint reads is specific to it, so each gets a fresh
            // interpreter. A sink reached from several entrypoints is one finding.
            let mut interp = interpreters.create::<PersonalDataLoggingChecker>(false);
            interp.set_input_category(entry_input_category(func));
            interp.set_product_events(func.product_events.iter().map(|e| e.to_string()).collect());
            if let Err(err) = interp.run_checker_with_contract(
                func.invocation_def,
                &mut personal_data_logging_checker,
                func.path.clone(),
                func.func_name.to_owned(),
                forge_analyzer::interp::InvocationContract::ForgeFunction,
            ) {
                warn!("error while running personal data logging checker: {err}");
            }
        }

        if func.invokable {
            if let Some(interp) = &mut authz_interp {
                let mut checker = AuthZChecker::new(opts.enable_aec_mode);
                debug!("checking {:?} at {:?}", func.func_name, &func.path);
                if let Err(err) = interp.run_checker(
                    func.def_id,
                    &mut checker,
                    func.path.clone(),
                    func.func_name.to_string(),
                ) {
                    warn!(
                        "error while scanning {:?} in {:?}: {err}",
                        func.func_name, func.path,
                    );
                }
                reporter.add_vulnerabilities_with_proof(
                    checker.into_vulns(),
                    &func.manifest_proof(manifest::BindingKind::Invokable),
                );
            }
        } else if func.webtrigger
            && let Some(interp) = &mut authn_interp
        {
            let mut checker = AuthenticateChecker::new();
            debug!(
                "checking webtrigger {:?} at {:?}",
                func.func_name, func.path,
            );
            if let Err(err) = interp.run_checker(
                func.def_id,
                &mut checker,
                func.path.clone(),
                func.func_name.to_string(),
            ) {
                warn!(
                    "error while scanning {:?} in {:?}: {err}",
                    func.func_name, func.path,
                );
            }
            reporter.add_vulnerabilities_with_proof(
                checker.into_vulns(),
                &func.manifest_proof(manifest::BindingKind::WebTrigger),
            );
        }
    }

    // Optional full-function auth-header scan. When enabled, scan all function and
    // closure bodies for Authorization header misuse, not just code reachable from
    // manifest entry points. This is primarily useful for finding issues in helper
    // functions and class methods that are present in the codebase but not on an
    // entry-point-reachable call chain.
    if scan_functions && let Some(interp) = &mut auth_header_interp {
        let mut full_scan_checker = AuthHeaderChecker::new();
        let all_functions = proj.env.get_all_functions_and_closures();
        for func_def in &all_functions {
            let func_name = proj.env.def_name(*func_def).to_string();
            if let Err(err) = interp.check_function(
                *func_def,
                &mut full_scan_checker,
                PathBuf::from("<project>"),
                func_name,
            ) {
                warn!("error while running auth header checker (scan_functions): {err}");
            }
        }
        auth_header_checker.extend_vulns(full_scan_checker);
    }

    reporter.add_vulnerabilities(secret_checker.into_vulns());
    reporter.add_vulnerabilities(secret_logging_checker.into_vulns());
    reporter.add_vulnerabilities(auth_header_checker.into_vulns());
    reporter.add_vulnerabilities(arbitrary_code_execution_checker.into_vulns());
    reporter.add_vulnerabilities(sql_checker.into_vulns());
    reporter.add_vulnerabilities(personal_data_logging_checker.into_vulns());

    if !run_permission_scanner {
        return Ok(reporter.into_report());
    }

    let path = if let Some(ref mut path) = opts.graphql_schema_path {
        path
    } else {
        let mut path: PathBuf = env::var("XDG_CONFIG_HOME")
            .unwrap_or(env::var("HOME").unwrap_or_default() + "/.config")
            .into();

        path.push("fsrt/graphql-central-schema");
        &mut path.to_owned()
    };

    let mut scope_path = path.clone();

    scope_path.push("schema/shared/agg-shared-scopes.nadel");

    let scope_map = fs::read_to_string(&scope_path).unwrap_or_default();

    let ast = parse_schema::<&str>(&scope_map).unwrap_or_default();

    let mut scope_name_to_oauth = HashMap::new();

    ast.definitions.iter().for_each(|val| {
        if let graphql_parser::schema::Definition::TypeDefinition(TypeDefinition::Enum(
            EnumType { values, .. },
        )) = val
        {
            values.iter().for_each(
                |EnumValue {
                     directives, name, ..
                 }| {
                    if let Some(directive) = directives.first()
                        && let graphql_parser::schema::Value::String(oauth_scope) = &directive
                            .arguments
                            .first()
                            .expect("Should only be one directive")
                            .1
                    {
                        scope_name_to_oauth.insert(*name, &**oauth_scope);
                    }
                },
            )
        }
    });

    path.push("schema/*/*.nadel");

    let joined_schema = glob(path.to_str().unwrap_or_default())
        .expect("Failed to read glob pattern")
        .map(|path| fs::read_to_string(path.unwrap()).unwrap_or_default())
        .collect::<Vec<String>>()
        .join("\n");

    // excess Forge storage scopes should not increase the severity of an AuthZ vuln
    // let mut final_perms: HashSet<&str> = perm_interp
    //     .permissions
    //     .iter()
    //     .map(|x| &**x)
    //     .filter(|x| *x != "report:personal-data" && *x != "storage:app")
    //     .collect();
    let ast = parse_schema::<&str>(&joined_schema);

    // Lack of coverage, since no apps use raw GraphQL currently.
    if let Ok(doc) = ast
        && let Some(interp) = &authz_interp
    {
        let mut used_graphql_perms: Vec<&str> = interp
            .value_manager
            .varid_to_value_with_proj
            .values()
            .flat_map(|val| check_graphql_and_perms(val, &doc))
            .collect();

        let graphql_perms_varid: Vec<&str> = interp
            .value_manager
            .varid_to_value
            .values()
            .flat_map(|val| check_graphql_and_perms(val, &doc))
            .collect();

        let graphql_perms_defid: Vec<&str> = interp
            .value_manager
            .defid_to_value
            .values()
            .flat_map(|val| check_graphql_and_perms(val, &doc))
            .collect();

        used_graphql_perms.extend_from_slice(&graphql_perms_defid);
        used_graphql_perms.extend_from_slice(&graphql_perms_varid);

        // let oauth_scopes: HashSet<&str> = used_graphql_perms
        //     .iter()
        //     .copied()
        //     .filter_map(|val| {
        //         if !scope_name_to_oauth.contains_key(&val) {
        //             warn!("Scope is not contained in the scope definitions")
        //         }
        //
        //         scope_name_to_oauth.get(&val).copied()
        //     })
        //     .collect();

        //final_perms = &final_perms - &oauth_scopes;
    }
    debug!("perms: {:?}", perm_map.unused_scopes());
    // let final_perms = final_perms
    //     .into_iter()
    //     .filter(|&s| perm_map.unused_scopes().iter().any(|unused| unused == s)).collect::<Vec<_>>();
    //
    if !perm_map.unused_scopes().is_empty()
        && perm_map.unused_scopes() != perm_map.declared_scopes()
    {
        reporter.add_vulnerabilities([PermissionVuln::new(
            perm_map.unused_scopes().iter().map(String::as_str),
        )]);
    }

    Ok(reporter.into_report())
}

fn select_env_filter(configured: Option<EnvFilter>, diagnostics_requested: bool) -> EnvFilter {
    configured.unwrap_or_else(|| {
        if diagnostics_requested {
            EnvFilter::new("info")
        } else {
            EnvFilter::new("")
        }
    })
}

fn main() -> Result<()> {
    let args = argfile::expand_args(argfile::parse_fromfile, argfile::PREFIX)?;
    let mut args = Args::parse_from(args);
    let diagnostics_requested = args.verbose
        || args
            .command
            .as_ref()
            .is_some_and(Command::diagnostic_logging_requested);
    let env_filter = select_env_filter(
        EnvFilter::try_from_env("FORGE_LOG").ok(),
        diagnostics_requested,
    );
    tracing_subscriber::registry()
        .with(HierarchicalLayer::new(2))
        .with(env_filter)
        .init();

    if let Some(command) = &args.command {
        if let Err(err) = command.run() {
            eprintln!("error: {err}");
            let mut source = err.source();
            while let Some(cause) = source {
                eprintln!("  caused by: {cause}");
                source = cause.source();
            }
            std::process::exit(1);
        }
        return Ok(());
    }

    let dirs = std::mem::take(&mut args.dirs);

    let secretdata_file = include_str!("../../../secretdata.yaml");
    let secret_packages: Vec<PackageData> =
        serde_yaml::from_str(secretdata_file).expect("Failed to deserialize packages");

    for dir in dirs {
        if let Some(path) = &args.out {
            let report = serde_json::to_string(&get_empty_report())?;
            fs::write(path, report)?;
        }

        let reporter_result = (|| -> Result<Report> {
            let manifest_file = find_manifest_path(&dir)?;
            debug!(?manifest_file);

            let manifest_text = fs::read_to_string(&manifest_file)?;
            let forge_project_from_dir = ForgeProjectFromDir {
                dir: dir.clone(),
                manifest_file_content: manifest_text,
            };

            debug!(?dir);
            scan_directory(dir, &mut args, forge_project_from_dir, &secret_packages)
        })();

        let report = match reporter_result {
            Ok(report) => report,
            Err(err) => {
                let error_message = err.to_string();
                warn!("Could not scan due to {error_message}");
                Report::error(error_message, vec![args.appkey.clone().unwrap_or_default()])
            }
        };
        let report = serde_json::to_string(&report)?;
        debug!("On the debug layer: Writing Report");
        match &args.out {
            Some(path) => fs::write(path, &*report)?,
            None => println!("{report}"),
        }
    }
    Ok(())
}
