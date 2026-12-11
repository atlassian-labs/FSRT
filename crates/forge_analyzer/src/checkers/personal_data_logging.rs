//! Personal data written to the console, as a policy on the shared taint tracker.
//!
//! A finding is one console call that logs one kind of personal data (a name, an
//! email address, an Atlassian account ID, or user-generated content) read from a
//! source the scanner knows. A scanner finding is keyed by its check name, which
//! partners dispute and Ecoscanner ticket by, so the name is derived only from
//! things that change when the *finding* changes: where the console call is, how
//! it logs and what kind of personal data it carries. See [`check_name`].

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fmt,
    ops::ControlFlow,
    path::{Component, Path, PathBuf},
    rc::Rc,
    sync::Arc,
};

use smallvec::SmallVec;
use swc_core::common::{FileName, SourceMap, SourceMapper};

use crate::{
    definitions::{DefId, Environment},
    interp::{Checker, EntryKind, Interp, Runner, WithCallStack},
    ir::{ConsoleMethod, Inst, Intrinsic, Location, Operand, Rvalue},
    reporter::{IntoVuln, Reporter, Severity, Vulnerability},
    taint::{FlowValue, Taint, TaintDataflow, TaintPolicy, TaintReader, visit_taint_call},
};

/// The kind of personal data a console call logs.
///
/// There is no username kind: usernames were removed from the Jira and
/// Confluence APIs in 2019, so no documented source holds one. Session IDs are
/// credentials and belong to the secret-logging check, not to this scanner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PersonalDataKind {
    Name,
    Email,
    AccountId,
    Ugc,
}

impl PersonalDataKind {
    pub const ALL: [Self; 4] = [Self::Name, Self::Email, Self::AccountId, Self::Ugc];

    /// The kind's identifier. It is part of the check name's hash input, so
    /// changing one renames every finding of that kind.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Email => "email",
            Self::AccountId => "account-id",
            Self::Ugc => "ugc",
        }
    }

    const fn noun(self) -> &'static str {
        match self {
            Self::Name => "A user's display name",
            Self::Email => "A user's email address",
            Self::AccountId => "An Atlassian account ID",
            Self::Ugc => "User-generated content (issue or comment text, or a page body)",
        }
    }

    const fn recommendation(self) -> &'static str {
        match self {
            Self::Name => {
                "Remove the user's name from the log message. If a log must tie to a user, log a one-way hash or a value cut to at most 12 characters."
            }
            Self::Email => {
                "Remove the user's email address from the log message. If a log must tie to a user, log a one-way hash or a value cut to at most 12 characters."
            }
            Self::AccountId => {
                "Log an Atlassian account ID only when it is needed for support, and avoid pairing it with other identifiers. Otherwise log a one-way hash or a value cut to at most 12 characters."
            }
            Self::Ugc => {
                "Do not log user-generated content such as issue text, comment text or page bodies. Log an identifier of the item instead."
            }
        }
    }
}

/// The requirement every personal-data finding is filed under.
const REQUIREMENT: &str = "Requirement 6.0";

/// Separates the hash input's fields from each other and from other versions.
const NAME_DOMAIN: &str = "fsrt/personal-data-logging/v1";

/// FNV-1a, 64 bits. The offset basis and prime are fixed by the algorithm, so
/// unlike `DefaultHasher` the result never depends on a Rust release.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    bytes.iter().fold(OFFSET_BASIS, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(PRIME)
    })
}

/// The check name of a personal-data finding:
/// `Custom-Check-Personal-Data-Logging-<decimal u64>`.
///
/// ```text
/// hash input = "fsrt/personal-data-logging/v1" 0x00
///              path 0x00 function 0x00 method 0x00 kind 0x00 ordinal
/// ```
///
/// * `path` is the file that holds the console call, relative to the app's
///   manifest directory, with `/` separators.
/// * `function` is the source-level name of the function that holds the call.
/// * `method` is `log`, `info`, `warn`, `error` or `debug`.
/// * `kind` is a [`PersonalDataKind::id`].
/// * `ordinal` is the finding's 0-based index, in source order, among the
///   findings with the same path, function, method and kind. It is written as
///   decimal digits.
///
/// Nothing else goes in: not the logged call's text, its arguments or its line
/// number, not the entry point that reached it, the absolute path, an IR
/// location, a `DefId`, the date or the version of FSRT. Editing what is logged
/// while the kind stays the same, reformatting, moving the statement within its
/// function and adding unrelated code all keep the name.
///
/// What does change a name: renaming the function, moving or renaming the file,
/// changing the console method, changing the kind of personal data the call
/// carries, and adding or removing an earlier finding with the same path,
/// function, method and kind. If any rule here changes, bump `v1` in
/// [`NAME_DOMAIN`] on purpose, and say why: it renames every issued finding.
pub fn check_name(
    path: &str,
    function: &str,
    method: ConsoleMethod,
    kind: PersonalDataKind,
    ordinal: usize,
) -> String {
    let input = [
        NAME_DOMAIN,
        path,
        function,
        method.name(),
        kind.id(),
        &ordinal.to_string(),
    ]
    .join("\0");
    format!(
        "Custom-Check-Personal-Data-Logging-{}",
        fnv1a64(input.as_bytes())
    )
}

/// What the policy found at each console call: the kinds it carries, and the
/// catalogue rows that put each kind there.
type SinkEvidence =
    Rc<RefCell<BTreeMap<(DefId, Location), BTreeMap<PersonalDataKind, BTreeSet<String>>>>>;

/// The taint policy of the personal-data scanner.
#[derive(Clone, Debug, Default)]
pub struct PersonalDataPolicy;

impl TaintPolicy for PersonalDataPolicy {
    type Facts = Taint;

    fn intrinsic_value(&self, _intrinsic: &Intrinsic) -> FlowValue<Taint> {
        FlowValue::default()
    }

    fn is_violation(&self, _inst: &Inst, _values: &TaintReader<'_, Self>) -> bool {
        false
    }
}

/// Where a console call is: a line and column, or the IR location when the
/// instruction has no source span.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Position {
    Source { line: usize, column: usize },
    Ir { block: u32, statement: u32 },
}

/// One logging site and kind. Sites order by file, function, method, kind and
/// then source position, which is the order the ordinals count in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SiteKey {
    file: String,
    function: String,
    method: &'static str,
    kind: PersonalDataKind,
    position: Position,
}

#[derive(Clone, Debug)]
struct Site {
    method: ConsoleMethod,
    /// `file:line:col`, for the finding's text only.
    location: String,
    /// The logged call as written, for the finding's proof only.
    expression: String,
    rows: BTreeSet<String>,
    entries: BTreeSet<String>,
}

/// The longest logged call the proof quotes, in characters.
const MAX_EXPRESSION_CHARS: usize = 200;
/// The most entry points a finding lists.
const MAX_ENTRIES: usize = 8;

pub struct PersonalDataLoggingChecker {
    /// The manifest directory, which paths in names are relative to.
    root: PathBuf,
    source_map: Arc<SourceMap>,
    kinds: Vec<PersonalDataKind>,
    evidence: SinkEvidence,
    sites: BTreeMap<SiteKey, Site>,
}

impl PersonalDataLoggingChecker {
    /// Whether any lowered body calls a console method this scanner watches. A
    /// scan with none has nothing to report and skips the analysis.
    pub fn has_candidate_sinks(env: &Environment) -> bool {
        env.bodies().any(|body| {
            body.iter_blocks_enumerated().any(|(_, block)| {
                block.insts.iter().any(|inst| {
                    matches!(
                        inst.rvalue(),
                        Rvalue::Intrinsic(Intrinsic::ConsoleLog(_), _)
                    )
                })
            })
        })
    }

    /// A checker that reports only `kinds`. The kind is part of a finding's
    /// name, so narrowing the kinds never renames a finding.
    pub fn new(
        source_map: Arc<SourceMap>,
        root: PathBuf,
        kinds: impl IntoIterator<Item = PersonalDataKind>,
    ) -> Self {
        Self {
            root,
            source_map,
            kinds: kinds.into_iter().collect(),
            evidence: SinkEvidence::default(),
            sites: BTreeMap::new(),
        }
    }

    /// The findings in a stable order, each with its final check name. One
    /// logging site reached from several entry points is one finding.
    pub fn into_vulns(self) -> impl IntoIterator<Item = PersonalDataVuln> {
        let mut ordinal = 0;
        let mut previous: Option<(String, String, &'static str, PersonalDataKind)> = None;
        let mut vulns = Vec::with_capacity(self.sites.len());
        for (key, site) in self.sites {
            let group = (key.file.clone(), key.function.clone(), key.method, key.kind);
            ordinal = if previous.as_ref() == Some(&group) {
                ordinal + 1
            } else {
                0
            };
            previous = Some(group);
            vulns.push(PersonalDataVuln {
                check_name: check_name(&key.file, &key.function, site.method, key.kind, ordinal),
                kind: key.kind,
                method: site.method,
                function: key.function,
                location: site.location,
                expression: site.expression,
                rows: site.rows.into_iter().collect(),
                entries: site.entries.into_iter().take(MAX_ENTRIES).collect(),
            });
        }
        vulns
    }

    fn add_site(&mut self, key: SiteKey, site: Site) {
        match self.sites.get_mut(&key) {
            Some(existing) => {
                existing.rows.extend(site.rows);
                existing.entries.extend(site.entries);
            }
            None => {
                self.sites.insert(key, site);
            }
        }
    }

    fn record<'cx>(
        &mut self,
        interp: &Interp<'cx, Self>,
        def: DefId,
        loc: Location,
        method: ConsoleMethod,
    ) {
        let Some(found) = self.evidence.borrow().get(&(def, loc)).cloned() else {
            return;
        };
        let body = interp.env().def_ref(def).expect_body();
        let span = body.instruction_span(loc);
        let lookup = span.and_then(|span| self.source_map.try_lookup_char_pos(span.lo).ok());
        let (file, position, location) = match &lookup {
            Some(position) => {
                let file = app_relative_path(&self.root, &position.file.name);
                let column = position.col_display + 1;
                let location = format!("{file}:{}:{column}", position.line);
                (
                    file,
                    Position::Source {
                        line: position.line,
                        column,
                    },
                    location,
                )
            }
            None => {
                let file =
                    app_relative_path(&self.root, &FileName::Real(interp.entry().file.clone()));
                let location = format!(
                    "{file} (IR block {}, instruction {})",
                    loc.block.0, loc.stmt
                );
                (
                    file,
                    Position::Ir {
                        block: loc.block.0,
                        statement: loc.stmt,
                    },
                    location,
                )
            }
        };
        let expression = span
            .and_then(|span| self.source_map.span_to_snippet(span).ok())
            .map(|text| quote(&text))
            .unwrap_or_default();
        let entry = match &interp.entry().kind {
            EntryKind::Function(name) => name.clone(),
            EntryKind::Resolver(name, property) => format!("{name}.{property}"),
            EntryKind::Empty => String::new(),
        };
        let function = enclosing_function(interp.env(), def);
        for (kind, rows) in found {
            if !self.kinds.contains(&kind) {
                continue;
            }
            self.add_site(
                SiteKey {
                    file: file.clone(),
                    function: function.clone(),
                    method: method.name(),
                    kind,
                    position,
                },
                Site {
                    method,
                    location: location.clone(),
                    expression: expression.clone(),
                    rows,
                    entries: BTreeSet::from_iter((!entry.is_empty()).then(|| entry.clone())),
                },
            );
        }
    }
}

/// The path of `file` below the manifest directory, with `/` separators. A file
/// outside it keeps only its name, so a name never depends on where the app was
/// unpacked.
fn app_relative_path(root: &Path, file: &FileName) -> String {
    let FileName::Real(path) = file else {
        return file.to_string();
    };
    let relative = path
        .strip_prefix(root)
        .ok()
        .or_else(|| path.file_name().map(Path::new))
        .unwrap_or(path);
    relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The source-level name of the function that holds a console call. Functions
/// the lowering names itself, such as `__UNKNOWN`, have no source name.
fn enclosing_function(env: &Environment, def: DefId) -> String {
    let name = env.def_name(def);
    if name.is_empty() || name.starts_with("__") {
        "<anonymous>".to_owned()
    } else {
        name.to_owned()
    }
}

/// A call's source text on one line, cut to a readable length.
fn quote(text: &str) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() > MAX_EXPRESSION_CHARS {
        let cut: String = text.chars().take(MAX_EXPRESSION_CHARS).collect();
        format!("{cut}...")
    } else {
        text
    }
}

#[derive(Clone, Debug)]
pub struct PersonalDataVuln {
    check_name: String,
    kind: PersonalDataKind,
    method: ConsoleMethod,
    function: String,
    location: String,
    expression: String,
    rows: Vec<String>,
    entries: Vec<String>,
}

impl fmt::Display for PersonalDataVuln {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} logged to {}", self.kind.noun(), self.method)
    }
}

impl WithCallStack for PersonalDataVuln {
    fn add_call_stack(&mut self, _stack: Vec<DefId>) {}
}

impl IntoVuln for PersonalDataVuln {
    fn into_vuln(self, reporter: &Reporter) -> Vulnerability {
        let rows = if self.rows.is_empty() {
            "none recorded".to_owned()
        } else {
            self.rows.join("; ")
        };
        let entries = if self.entries.is_empty() {
            "not recorded".to_owned()
        } else {
            self.entries.join(", ")
        };
        Vulnerability {
            check_name: self.check_name,
            description: format!(
                "{} is logged to {} at {} in {}.",
                self.kind.noun(),
                self.method,
                self.location,
                self.function
            ),
            recommendation: self.kind.recommendation(),
            proof: format!(
                "Source rows: {rows}. Logged call: `{}`. Entry points that reach it: {entries}. Limitation: FSRT reports personal data logged from code reachable from the app's manifest entry points, and does not report a value that may have been masked; review the reported source and call in application context.",
                self.expression
            ),
            severity: Severity::Medium,
            marketplace_security_requirement: REQUIREMENT,
            app_key: reporter.app_key().to_owned(),
            app_name: reporter.app_name().to_owned(),
            date: reporter.current_date(),
        }
    }
}

impl<'cx> Runner<'cx> for PersonalDataLoggingChecker {
    type State = Vec<Taint>;
    type Dataflow = TaintDataflow<PersonalDataPolicy>;
    const NAME: &'static str = "PersonalDataLogging";
    const VISIT_GLOBALS: bool = true;

    fn dataflow(&self, _interp: &Interp<'cx, Self>) -> Self::Dataflow {
        // Each entry point is solved afresh, and so is what it found.
        self.evidence.borrow_mut().clear();
        TaintDataflow::new(PersonalDataPolicy)
    }

    fn visit_intrinsic(
        &mut self,
        _interp: &Interp<'cx, Self>,
        _intrinsic: &'cx Intrinsic,
        _def: DefId,
        _loc: Location,
        state: &Self::State,
        _operands: Option<SmallVec<[Operand; 4]>>,
    ) -> ControlFlow<(), Self::State> {
        ControlFlow::Continue(state.clone())
    }

    fn visit_call(
        &mut self,
        interp: &Interp<'cx, Self>,
        caller: DefId,
        callee: &'cx Operand,
        _args: &'cx [Operand],
        loc: Location,
        state: &Self::State,
    ) -> ControlFlow<(), Self::State> {
        visit_taint_call(self, interp, caller, callee, loc, state)
    }

    fn visit_inst(
        &mut self,
        interp: &Interp<'cx, Self>,
        def: DefId,
        loc: Location,
        inst: &'cx Inst,
        state: &Self::State,
    ) -> ControlFlow<(), Self::State> {
        if let Rvalue::Intrinsic(Intrinsic::ConsoleLog(method), _) = inst.rvalue()
            && interp.instruction_has_finding(def, loc)
        {
            self.record(interp, def, loc, *method);
        }
        self.visit_rvalue(interp, inst.rvalue(), def, loc, state)
    }
}

impl Checker<'_> for PersonalDataLoggingChecker {
    type Vuln = PersonalDataVuln;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checker() -> PersonalDataLoggingChecker {
        PersonalDataLoggingChecker::new(Arc::default(), PathBuf::from("app"), PersonalDataKind::ALL)
    }

    fn key(
        file: &str,
        function: &str,
        method: ConsoleMethod,
        kind: PersonalDataKind,
        line: usize,
    ) -> SiteKey {
        SiteKey {
            file: file.to_owned(),
            function: function.to_owned(),
            method: method.name(),
            kind,
            position: Position::Source { line, column: 5 },
        }
    }

    fn site(method: ConsoleMethod, expression: &str, row: &str, entry: &str) -> Site {
        Site {
            method,
            location: String::new(),
            expression: expression.to_owned(),
            rows: BTreeSet::from([row.to_owned()]),
            entries: BTreeSet::from([entry.to_owned()]),
        }
    }

    fn names(checker: PersonalDataLoggingChecker) -> Vec<String> {
        checker
            .into_vulns()
            .into_iter()
            .map(|vuln| vuln.check_name)
            .collect()
    }

    #[test]
    fn fnv1a64_matches_the_published_vectors() {
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn kind_ids_are_pinned() {
        let ids: Vec<_> = PersonalDataKind::ALL.iter().map(|kind| kind.id()).collect();
        assert_eq!(ids, ["name", "email", "account-id", "ugc"]);
    }

    #[test]
    fn check_names_are_pinned() {
        // A failing golden name means a change is about to rename every issued
        // finding. Bump `NAME_DOMAIN` on purpose, or undo the change.
        assert_eq!(
            check_name(
                "src/index.js",
                "getUser",
                ConsoleMethod::Log,
                PersonalDataKind::AccountId,
                0
            ),
            "Custom-Check-Personal-Data-Logging-17939070432877517134"
        );
        assert_eq!(
            check_name(
                "src/resolvers/profile.ts",
                "<anonymous>",
                ConsoleMethod::Error,
                PersonalDataKind::Email,
                2
            ),
            "Custom-Check-Personal-Data-Logging-2835591838967257846"
        );
    }

    #[test]
    fn check_name_depends_on_each_input_and_nothing_else() {
        let base = check_name("a.js", "f", ConsoleMethod::Log, PersonalDataKind::Name, 0);
        assert!(base.starts_with("Custom-Check-Personal-Data-Logging-"));
        assert!(
            base["Custom-Check-Personal-Data-Logging-".len()..]
                .chars()
                .all(|c| c.is_ascii_digit())
        );
        let changed = [
            check_name("b.js", "f", ConsoleMethod::Log, PersonalDataKind::Name, 0),
            check_name("a.js", "g", ConsoleMethod::Log, PersonalDataKind::Name, 0),
            check_name("a.js", "f", ConsoleMethod::Warn, PersonalDataKind::Name, 0),
            check_name("a.js", "f", ConsoleMethod::Log, PersonalDataKind::Email, 0),
            check_name("a.js", "f", ConsoleMethod::Log, PersonalDataKind::Name, 1),
        ];
        for name in &changed {
            assert_ne!(*name, base);
        }
        // Fields cannot run into each other.
        assert_ne!(
            check_name("a.jsf", "", ConsoleMethod::Log, PersonalDataKind::Name, 0),
            check_name("a.js", "f", ConsoleMethod::Log, PersonalDataKind::Name, 0)
        );
        assert_eq!(
            base,
            check_name("a.js", "f", ConsoleMethod::Log, PersonalDataKind::Name, 0)
        );
    }

    #[test]
    fn ordinals_count_in_source_order_within_a_path_function_method_and_kind() {
        let mut checker = checker();
        // Recorded out of order, as reaching entries in another order would.
        for line in [30, 10, 20] {
            checker.add_site(
                key(
                    "src/a.js",
                    "f",
                    ConsoleMethod::Log,
                    PersonalDataKind::Email,
                    line,
                ),
                site(ConsoleMethod::Log, "", "row", "entry"),
            );
        }
        checker.add_site(
            key(
                "src/a.js",
                "f",
                ConsoleMethod::Log,
                PersonalDataKind::Name,
                15,
            ),
            site(ConsoleMethod::Log, "", "row", "entry"),
        );
        checker.add_site(
            key(
                "src/a.js",
                "f",
                ConsoleMethod::Error,
                PersonalDataKind::Email,
                12,
            ),
            site(ConsoleMethod::Error, "", "row", "entry"),
        );
        let expected = |method, kind, ordinal| check_name("src/a.js", "f", method, kind, ordinal);
        let mut found = names(checker);
        found.sort();
        let mut want = vec![
            expected(ConsoleMethod::Log, PersonalDataKind::Email, 0),
            expected(ConsoleMethod::Log, PersonalDataKind::Email, 1),
            expected(ConsoleMethod::Log, PersonalDataKind::Email, 2),
            expected(ConsoleMethod::Log, PersonalDataKind::Name, 0),
            expected(ConsoleMethod::Error, PersonalDataKind::Email, 0),
        ];
        want.sort();
        assert_eq!(found, want);
    }

    #[test]
    fn a_site_reached_from_several_entries_is_one_finding_listing_each() {
        let mut checker = checker();
        let key = key(
            "src/a.js",
            "log",
            ConsoleMethod::Info,
            PersonalDataKind::Name,
            4,
        );
        checker.add_site(
            key.clone(),
            site(ConsoleMethod::Info, "", "row one", "first"),
        );
        checker.add_site(key, site(ConsoleMethod::Info, "", "row two", "second"));
        let vulns: Vec<_> = checker.into_vulns().into_iter().collect();
        assert_eq!(vulns.len(), 1);
        assert_eq!(vulns[0].entries, ["first", "second"]);
        assert_eq!(vulns[0].rows, ["row one", "row two"]);
    }

    #[test]
    fn names_ignore_the_logged_text_line_numbers_and_unrelated_findings() {
        let build = |lines: [usize; 2], text: &str, unrelated: bool| {
            let mut checker = checker();
            for line in lines {
                checker.add_site(
                    key(
                        "src/a.js",
                        "f",
                        ConsoleMethod::Log,
                        PersonalDataKind::Email,
                        line,
                    ),
                    site(ConsoleMethod::Log, text, "row", "entry"),
                );
            }
            if unrelated {
                // Another function or another file never shifts an ordinal.
                checker.add_site(
                    key(
                        "src/a.js",
                        "g",
                        ConsoleMethod::Log,
                        PersonalDataKind::Email,
                        1,
                    ),
                    site(ConsoleMethod::Log, "", "row", "entry"),
                );
                checker.add_site(
                    key(
                        "src/b.js",
                        "f",
                        ConsoleMethod::Log,
                        PersonalDataKind::Email,
                        1,
                    ),
                    site(ConsoleMethod::Log, "", "row", "entry"),
                );
            }
            names(checker)
        };
        let expected = [0, 1].map(|ordinal| {
            check_name(
                "src/a.js",
                "f",
                ConsoleMethod::Log,
                PersonalDataKind::Email,
                ordinal,
            )
        });
        for found in [
            build([10, 20], "console.log(user.emailAddress)", false),
            // Reformatted, moved and edited, but in the same order.
            build(
                [40, 55],
                "console.log(`Email: ${user.emailAddress}`)",
                false,
            ),
            build([10, 20], "console.log(user.emailAddress)", true),
        ] {
            for name in &expected {
                assert!(found.contains(name), "{name} missing from {found:?}");
            }
        }
    }

    #[test]
    fn narrowing_the_kinds_never_renames_a_finding() {
        let all = {
            let mut checker = checker();
            for kind in PersonalDataKind::ALL {
                checker.add_site(
                    key("src/a.js", "f", ConsoleMethod::Log, kind, 3),
                    site(ConsoleMethod::Log, "", "row", "entry"),
                );
            }
            names(checker)
        };
        let email_only = {
            let mut checker = PersonalDataLoggingChecker::new(
                Arc::default(),
                PathBuf::from("app"),
                [PersonalDataKind::Email],
            );
            checker.add_site(
                key(
                    "src/a.js",
                    "f",
                    ConsoleMethod::Log,
                    PersonalDataKind::Email,
                    3,
                ),
                site(ConsoleMethod::Log, "", "row", "entry"),
            );
            names(checker)
        };
        assert!(all.contains(&email_only[0]));
    }

    #[test]
    fn paths_are_relative_to_the_manifest_directory() {
        let real = |path: &str| FileName::Real(PathBuf::from(path));
        assert_eq!(
            app_relative_path(
                Path::new("/tmp/one/app"),
                &real("/tmp/one/app/src/index.js")
            ),
            "src/index.js"
        );
        assert_eq!(
            app_relative_path(
                Path::new("/var/deeper/nest/app"),
                &real("/var/deeper/nest/app/src/index.js")
            ),
            "src/index.js"
        );
        assert_eq!(
            app_relative_path(Path::new("./app"), &real("./app/src/lib/util.ts")),
            "src/lib/util.ts"
        );
        assert_eq!(
            app_relative_path(Path::new(""), &real("src/index.js")),
            "src/index.js"
        );
        // A file outside the app keeps only its name.
        assert_eq!(
            app_relative_path(Path::new("/tmp/app"), &real("/elsewhere/shared/util.js")),
            "util.js"
        );
    }

    #[test]
    fn a_long_call_is_quoted_on_one_line_and_cut() {
        assert_eq!(quote("console.log(\n  a,\n  b)"), "console.log( a, b)");
        let long = format!("console.log({})", "x".repeat(300));
        let quoted = quote(&long);
        assert_eq!(quoted.chars().count(), MAX_EXPRESSION_CHARS + 3);
        assert!(quoted.ends_with("..."));
    }
}
