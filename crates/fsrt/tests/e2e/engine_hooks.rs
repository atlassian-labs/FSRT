//! The taint engine's optional policy hooks, exercised on toy policies: one
//! that overrides them and one that does not, which must see what the engine
//! offered before the hooks existed.

use std::{cell::RefCell, ops::ControlFlow, rc::Rc};

use forge_analyzer::{
    interp::{
        Checker, InputCategory, Interp, InvocationContract, Runner, WithCallStack,
        factory::InterpreterFactory,
    },
    ir::{Inst, Intrinsic, Location, Operand, Rvalue},
    taint::{
        EntryInput, FlowValue, InstSite, StaticRoute, Taint, TaintDataflow, TaintPolicy,
        TaintReader, TrackedValue, visit_taint_call,
    },
};
use forge_permission_resolver::permissions_resolver::PermMap;
use smallvec::SmallVec;

use super::*;

#[derive(Default)]
struct Seen {
    /// The unresolved path of each property read, as the hook saw it.
    paths: Vec<Vec<Option<String>>>,
    /// The name `property_value` saw for each property read.
    names: Vec<Option<String>>,
    /// The kind of each intrinsic and the route its first operand holds.
    intrinsics: Vec<(&'static str, Option<StaticRoute>)>,
    /// The events each entry argument was seeded with, by argument position.
    events: Vec<(usize, Vec<String>)>,
    /// The taint each console argument read, in order.
    logged: Vec<Taint>,
}

type Recorder = Rc<RefCell<Seen>>;

fn kind(intrinsic: &Intrinsic) -> &'static str {
    match intrinsic {
        Intrinsic::ApiCall(_)
        | Intrinsic::SafeCall(_)
        | Intrinsic::ApiCustomField
        | Intrinsic::UserFieldAccess => "api",
        Intrinsic::ConsoleLog(_) => "console",
        _ => "other",
    }
}

/// A sink reads its arguments, which is where a property read is resolved.
fn read_console_arguments<P: TaintPolicy>(inst: &Inst, values: &TaintReader<'_, P>) {
    if let Inst::Assign(_, Rvalue::Intrinsic(Intrinsic::ConsoleLog(_), args))
    | Inst::Expr(Rvalue::Intrinsic(Intrinsic::ConsoleLog(_), args)) = inst
    {
        for arg in args {
            values.operand(arg);
        }
    }
}

/// A policy that overrides every hook.
#[derive(Clone, Default)]
struct Hooked(Recorder);

impl TaintPolicy for Hooked {
    type Facts = Taint;

    fn intrinsic_value(&self, _intrinsic: &Intrinsic) -> FlowValue<Taint> {
        unreachable!("intrinsic_value_at is overridden")
    }

    fn intrinsic_value_at(
        &self,
        site: &InstSite<'_>,
        intrinsic: &Intrinsic,
        args: &[Operand],
    ) -> FlowValue<Taint> {
        let route = args.first().and_then(|arg| site.static_route(arg));
        self.0
            .borrow_mut()
            .intrinsics
            .push((kind(intrinsic), route));
        FlowValue::default()
    }

    fn is_violation(&self, inst: &Inst, values: &TaintReader<'_, Self>) -> bool {
        read_console_arguments(inst, values);
        false
    }

    fn property_value(&self, _base: FlowValue<Taint>, _name: Option<&str>) -> FlowValue<Taint> {
        unreachable!("property_value_path is overridden")
    }

    fn property_value_path(
        &self,
        base: FlowValue<Taint>,
        path: &[Option<&str>],
    ) -> FlowValue<Taint> {
        assert!(!path.is_empty());
        self.0
            .borrow_mut()
            .paths
            .push(path.iter().map(|name| name.map(str::to_owned)).collect());
        base
    }

    fn entry_argument(&self, input: &EntryInput<'_>) -> Option<TrackedValue<Taint>> {
        self.0
            .borrow_mut()
            .events
            .push((input.position, input.events.to_vec()));
        None
    }
}

/// A policy that overrides none of them, only what existed before.
#[derive(Clone, Default)]
struct Plain(Recorder);

impl TaintPolicy for Plain {
    type Facts = Taint;

    fn intrinsic_value(&self, intrinsic: &Intrinsic) -> FlowValue<Taint> {
        self.0.borrow_mut().intrinsics.push((kind(intrinsic), None));
        FlowValue::default()
    }

    fn is_violation(&self, inst: &Inst, values: &TaintReader<'_, Self>) -> bool {
        read_console_arguments(inst, values);
        false
    }

    fn property_value(&self, base: FlowValue<Taint>, name: Option<&str>) -> FlowValue<Taint> {
        self.0.borrow_mut().names.push(name.map(str::to_owned));
        base
    }
}

struct Toy<P>(P);

impl<P> WithCallStack for Toy<P> {
    fn add_call_stack(&mut self, _stack: Vec<forge_analyzer::definitions::DefId>) {}
}

impl<P> std::fmt::Display for Toy<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "toy")
    }
}

impl<'cx, P: TaintPolicy<Facts = Taint> + Default + Clone> Runner<'cx> for Toy<P> {
    type State = Vec<Taint>;
    type Dataflow = TaintDataflow<P>;
    const NAME: &'static str = "EngineHooks";

    fn dataflow(&self, _interp: &Interp<'cx, Self>) -> Self::Dataflow {
        TaintDataflow::new(self.0.clone())
    }

    fn visit_intrinsic(
        &mut self,
        _interp: &Interp<'cx, Self>,
        _intrinsic: &'cx Intrinsic,
        _def: forge_analyzer::definitions::DefId,
        _loc: Location,
        state: &Self::State,
        _operands: Option<SmallVec<[Operand; 4]>>,
    ) -> ControlFlow<(), Self::State> {
        ControlFlow::Continue(state.clone())
    }

    fn visit_call(
        &mut self,
        interp: &Interp<'cx, Self>,
        caller: forge_analyzer::definitions::DefId,
        callee: &'cx Operand,
        _args: &'cx [Operand],
        loc: Location,
        state: &Self::State,
    ) -> ControlFlow<(), Self::State> {
        visit_taint_call(self, interp, caller, callee, loc, state)
    }
}

impl<'cx, P: TaintPolicy<Facts = Taint> + Default + Clone> Checker<'cx> for Toy<P> {
    type Vuln = Toy<P>;
}

/// Run `policy` over `source`'s `run` export as a Forge function.
fn run<P: TaintPolicy<Facts = Taint> + Default + Clone>(policy: P, source: &str, events: &[&str]) {
    let path = PathBuf::from("src/index.js");
    let mut project = MockForgeProject::files_from_string("// src/index.js\n");
    project.add_file(path.clone(), source.to_owned());
    let mut permission_map = PermMap::default();
    let lowered = forge_project::load_project(
        &project,
        Path::new("src"),
        vec![path.clone()],
        &|_| false,
        &[],
        &mut permission_map,
        &HashSet::new(),
    )
    .unwrap();
    let module = lowered.ctx.modid_from_path(&path).unwrap();
    let entry = lowered.env.module_export(module, "run").unwrap();
    let factory = InterpreterFactory::new(&lowered.env, vec![], None);
    let mut interp = factory.create::<Toy<P>>(false);
    interp.set_input_category(if events.is_empty() {
        InputCategory::Payload
    } else {
        InputCategory::ProductEvent
    });
    interp.set_product_events(events.iter().map(|event| (*event).to_owned()).collect());
    interp
        .run_checker_with_contract(
            entry,
            &mut Toy(policy),
            path,
            "run".to_owned(),
            InvocationContract::ForgeFunction,
        )
        .unwrap();
}

fn run_hooked(source: &str, events: &[&str]) -> Seen {
    let recorder = Recorder::default();
    run(Hooked(recorder.clone()), source, events);
    recorder.take()
}

fn run_plain(source: &str) -> Seen {
    let recorder = Recorder::default();
    run(Plain(recorder.clone()), source, &[]);
    recorder.take()
}

const READS: &str = "export function run(event, context) {
    console.log(event.fields.reporter.displayName);
    const users = event.values;
    for (const i of [0]) {
        console.log(users[i].displayName);
    }
    return context.principal.accountId;
}";

fn path(names: &[Option<&str>]) -> Vec<Option<String>> {
    names.iter().map(|name| name.map(str::to_owned)).collect()
}

#[test]
fn property_value_path_sees_every_step_of_an_unresolved_read() {
    let seen = run_hooked(READS, &[]);
    for expected in [
        path(&[Some("fields"), Some("reporter"), Some("displayName")]),
        path(&[None, Some("displayName")]),
        path(&[Some("principal"), Some("accountId")]),
    ] {
        assert!(
            seen.paths.contains(&expected),
            "{expected:?} not in {:?}",
            seen.paths
        );
    }
}

#[test]
fn the_default_path_hook_gives_property_value_the_last_name_as_before() {
    let hooked = run_hooked(READS, &[]);
    let plain = run_plain(READS);
    let last_names: Vec<_> = hooked
        .paths
        .iter()
        .map(|path| path.last().cloned().unwrap())
        .collect();
    assert!(!plain.names.is_empty());
    assert_eq!(plain.names, last_names);
}

const REQUESTS: &str = "import api, { route } from '@forge/api';
export async function run(event, context) {
    await api.asApp().requestJira(route`/rest/api/3/myself`);
    await api.asUser().requestJira(route`/rest/api/3/user/search?query=${event.q}`);
    const mine = route`/rest/api/3/issue/KEY-1`;
    await api.asApp().requestJira(mine);
    await api.asApp().requestConfluence(route`/wiki/rest/api/user/current`);
    await api.asApp().requestJira('/rest/api/3/field');
    await api.asApp().requestJira(event.path);
    let later = route`/rest/api/3/one`;
    later = route`/rest/api/3/two`;
    await api.asApp().requestJira(later);
    console.log('done');
}";

#[test]
fn intrinsic_value_at_reads_the_static_route_of_an_api_call() {
    let seen = run_hooked(REQUESTS, &[]);
    let routes: Vec<_> = seen
        .intrinsics
        .iter()
        .filter(|(kind, _)| *kind == "api")
        .map(|(_, route)| {
            route
                .as_ref()
                .map(|route| (route.text.as_str(), route.complete))
        })
        .collect();
    assert_eq!(
        routes,
        [
            Some(("/rest/api/3/myself", true)),
            Some(("/rest/api/3/user/search?query=", false)),
            Some(("/rest/api/3/issue/KEY-1", true)),
            Some(("/wiki/rest/api/user/current", true)),
            Some(("/rest/api/3/field", true)),
            // Computed from the event, and assigned twice: no static route.
            None,
            None,
        ]
    );
}

#[test]
fn the_default_intrinsic_hook_delegates_to_intrinsic_value() {
    let hooked = run_hooked(REQUESTS, &[]);
    let plain = run_plain(REQUESTS);
    let kinds = |seen: &Seen| {
        seen.intrinsics
            .iter()
            .map(|(kind, _)| *kind)
            .collect::<Vec<_>>()
    };
    assert!(kinds(&plain).contains(&"api"));
    assert_eq!(kinds(&hooked), kinds(&plain));
}

#[test]
fn entry_arguments_carry_the_manifest_events() {
    let source = "export function run(event, context) { console.log(event.user.accountId); }";
    let seen = run_hooked(source, &["avi:jira:created:user", "avi:jira:updated:user"]);
    let events = vec![
        "avi:jira:created:user".to_owned(),
        "avi:jira:updated:user".to_owned(),
    ];
    assert_eq!(seen.events, [(0, events.clone()), (1, events)]);

    // An entry that is not a product-event entry has none.
    let seen = run_hooked(source, &[]);
    assert_eq!(seen.events, [(0, vec![]), (1, vec![])]);
}

/// A policy that tracks fields and seeds the first entry argument with a tainted
/// field `a` and the second with a tainted field `b`. With `SELECT`, `||` and
/// `??` keep their operands' fields; without it the policy overrides nothing.
#[derive(Clone, Default)]
struct Fielded<const SELECT: bool>(Recorder);

impl<const SELECT: bool> TaintPolicy for Fielded<SELECT> {
    type Facts = Taint;

    fn intrinsic_value(&self, _intrinsic: &Intrinsic) -> FlowValue<Taint> {
        FlowValue::default()
    }

    fn tracks_fields(&self) -> bool {
        true
    }

    fn selects_operand(&self, op: forge_analyzer::ir::BinOp) -> bool {
        use forge_analyzer::ir::BinOp;
        SELECT && matches!(op, BinOp::Or | BinOp::NullishCoalesce)
    }

    fn is_violation(&self, inst: &Inst, values: &TaintReader<'_, Self>) -> bool {
        if let Inst::Assign(_, Rvalue::Intrinsic(Intrinsic::ConsoleLog(_), args))
        | Inst::Expr(Rvalue::Intrinsic(Intrinsic::ConsoleLog(_), args)) = inst
        {
            for arg in args {
                let read = values.operand(arg);
                self.0.borrow_mut().logged.push(read.facts);
            }
        }
        false
    }

    fn property_value(&self, base: FlowValue<Taint>, _name: Option<&str>) -> FlowValue<Taint> {
        base
    }

    fn entry_argument(&self, input: &EntryInput<'_>) -> Option<TrackedValue<Taint>> {
        let field = match input.position {
            0 => "a",
            1 => "b",
            _ => return None,
        };
        Some(TrackedValue::default().with_field(&[field], FlowValue::from_taint(Taint::Yes)))
    }
}

fn logged<const SELECT: bool>(body: &str) -> Vec<Taint> {
    let recorder = Recorder::default();
    let source = format!("export function run(event, context) {{ {body} }}");
    run(Fielded::<SELECT>(recorder.clone()), &source, &[]);
    recorder.take().logged
}

const NO: Taint = Taint::No;
const YES: Taint = Taint::Yes;

#[test]
fn a_policy_that_does_not_select_operands_blurs_the_fields_of_or_as_before() {
    for operator in ["||", "??"] {
        let body =
            format!("const {{ a, c }} = event {operator} {{}}; console.log(a); console.log(c);");
        // The default is false: every field of the result carries what any
        // field of an operand did.
        assert_eq!(logged::<false>(&body), [YES, YES], "{body}");
    }
}

#[test]
fn a_policy_that_selects_operands_keeps_the_fields_of_or_and_nullish() {
    for operator in ["||", "??"] {
        let body =
            format!("const {{ a, c }} = event {operator} {{}}; console.log(a); console.log(c);");
        assert_eq!(logged::<true>(&body), [YES, NO], "{body}");
        // The right operand's fields count too.
        let body =
            format!("const {{ a, c }} = {{}} {operator} event; console.log(a); console.log(c);");
        assert_eq!(logged::<true>(&body), [YES, NO], "{body}");
    }
}

#[test]
fn both_operands_contribute_when_each_is_a_different_tainted_object() {
    for operator in ["||", "??"] {
        let body = format!(
            "const {{ a, b, c }} = event {operator} context; console.log(a); console.log(b); console.log(c);"
        );
        assert_eq!(logged::<true>(&body), [YES, YES, NO], "{body}");
    }
}

#[test]
fn selecting_operands_changes_nothing_for_a_whole_value_read() {
    // Logging the result itself reads every field, as before.
    for body in [
        "console.log(event || {});",
        "console.log(event ?? context);",
        "console.log({} || context);",
    ] {
        assert_eq!(logged::<true>(body), logged::<false>(body), "{body}");
        assert_eq!(logged::<true>(body), [YES], "{body}");
    }
    // `&&` and other operators are not operand selections.
    let body = "const { a, c } = event && context; console.log(a); console.log(c);";
    assert_eq!(logged::<true>(body), logged::<false>(body));
}
