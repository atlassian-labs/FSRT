#![allow(clippy::type_complexity)]

mod forge_project;
mod imports;
#[cfg(test)]
mod test;

use forge_permission_resolver::{permissions_cache::CacheConfig, permissions_resolver::PermMap};
use std::{
    collections::HashSet,
    fmt, fs,
    path::{Path, PathBuf},
};

use tracing::{debug, warn};

use forge_analyzer::{
    checkers::{
        AuthHeaderChecker, AuthZChecker, AuthenticateChecker, ForgeRuntimeVersionPolicyChecker,
        PermissionChecker, PermissionVuln, SecretChecker, SecretType,
    },
    ctx::ModId,
    definitions::{DefId, PackageData},
    interp::factory::InterpreterFactory,
    reporter::{CoverageNote, Report, Reporter},
};

use forge_code_execution::ArbitraryCodeExecutionChecker;
use forge_secret_logging::{SecretLoggingChecker, SecretSuffixes};
use forge_sql_injection::SqlInjectionChecker;

use crate::forge_project::{ForgeProjectFromDir, ForgeProjectTrait};
use forge_loader::{
    find_manifest_path,
    manifest::{self, Entrypoint},
};
pub use fsrt_cli::{Args, Scanner};
use walkdir::WalkDir;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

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

    let mut secret_logging_checker = SecretLoggingChecker::new(SecretSuffixes::new(
        &opts.secret_logging.suffixes,
        &opts.secret_logging.excluded_suffixes,
    ));
    let mut auth_header_checker = AuthHeaderChecker::new();
    let mut arbitrary_code_execution_checker = ArbitraryCodeExecutionChecker::new();
    let mut sql_checker = SqlInjectionChecker::new(proj.sm.clone());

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
            sql_interp.set_input_category(if func.webtrigger {
                forge_analyzer::interp::InputCategory::WebRequest
            } else if !func.product_events.is_empty() {
                forge_analyzer::interp::InputCategory::ProductEvent
            } else {
                forge_analyzer::interp::InputCategory::Payload
            });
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

    if !run_permission_scanner {
        return Ok(reporter.into_report());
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

pub fn main() -> Result<()> {
    let Some(mut args) = fsrt_cli::start()? else {
        return Ok(());
    };

    let dirs = std::mem::take(&mut args.dirs);

    let secretdata_file = include_str!("../../../secretdata.yaml");
    let secret_packages =
        PackageData::parse_list(secretdata_file).expect("Failed to deserialize packages");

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
