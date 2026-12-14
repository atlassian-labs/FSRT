//! IR-based execution checks. `sink` recognizes execution targets from IR
//! bindings, so a call and a `new` expression are classified the same way.
//! `ExecutionTaint` supplies sources and the reporting predicate to the shared
//! fixed-point engine: Forge entrypoint arguments, IO results and package call
//! results are sources, and text assembled only from constants is not. A call
//! the analysis cannot account for is floored at `Taint::Unknown`, which
//! reports; a result is only followed back to the receiver and the arguments
//! for the members named by `pure_helper`, `pure_builtin`, `pure_global` and
//! `pure_global_member`. `adds_arguments_to_receiver` names the members that
//! put their arguments in a receiver held in a variable.

use std::{
    collections::HashSet,
    fmt,
    hash::{Hash, Hasher},
    ops::ControlFlow,
    path::PathBuf,
};

use smallvec::SmallVec;

use crate::{
    definitions::{DefId, DefKind, Environment, ImportKind},
    interp::{Checker, Interp, Runner, WithCallStack},
    ir::{Body, Inst, Intrinsic, Literal, Location, Operand, Projection, Rvalue, VarId, VarKind},
    reporter::{IntoVuln, Reporter, Severity, Vulnerability},
    taint::{
        EntryInput, FlowValue, InstSite, Taint, TaintDataflow, TaintPolicy, TaintReader,
        TrackedValue, UnresolvedCall, visit_taint_call,
    },
};

fn child_process_api(name: &str) -> Option<&'static str> {
    [
        "exec",
        "execFile",
        "execSync",
        "execFileSync",
        "fork",
        "spawn",
        "spawnSync",
    ]
    .into_iter()
    .find(|api| *api == name)
}

/// `node:vm` entry points that compile their first argument.
fn vm_api(name: &str) -> Option<&'static str> {
    [
        "compileFunction",
        "runInContext",
        "runInNewContext",
        "runInThisContext",
        "Script",
        "SourceTextModule",
    ]
    .into_iter()
    .find(|api| *api == name)
}

/// The `Function` family, whose every argument is compiled.
fn function_constructor(name: &str) -> Option<&'static str> {
    [
        "Function",
        "AsyncFunction",
        "GeneratorFunction",
        "AsyncGeneratorFunction",
    ]
    .into_iter()
    .find(|api| *api == name)
}

/// Global bindings that compile their arguments, whether called or constructed.
fn code_constructor(name: &str) -> Option<&'static str> {
    match name {
        "eval" => Some("eval"),
        _ => function_constructor(name),
    }
}

/// The module namespace bound by `require(module)`. A relative path is app code.
fn required_module(module: &str) -> Option<Binding> {
    match module {
        "child_process" | "node:child_process" => Some(Binding::ChildProcess),
        "vm" | "node:vm" => Some(Binding::Vm),
        _ if module.starts_with(['.', '/']) => None,
        _ => Some(Binding::Library {
            pure: pure_package(module),
        }),
    }
}

/// lodash and `path`, whose `pure_helper` members compute their result from
/// their arguments.
fn pure_package(module: &str) -> bool {
    let module = module.strip_prefix("node:").unwrap_or(module);
    matches!(module, "lodash" | "lodash-es" | "path")
        || ["lodash/", "lodash-es/", "lodash.", "path/"]
            .into_iter()
            .any(|prefix| module.starts_with(prefix))
}

/// The lodash and `path` members whose result is derived from their arguments.
/// Any other member keeps the package floor, including one that accepts a
/// function, such as `map` or `replace`, whose result can come from that call.
fn pure_helper(name: &str) -> bool {
    matches!(
        name,
        // `path`, whose members only inspect and rewrite path text.
        "basename"
            | "dirname"
            | "extname"
            | "format"
            | "isAbsolute"
            | "normalize"
            | "parse"
            | "relative"
            | "resolve"
            | "toNamespacedPath"
            // Array and collection members that take no iteratee.
            | "chunk"
            | "compact"
            | "concat"
            | "difference"
            | "drop"
            | "dropRight"
            | "fill"
            | "first"
            | "flatten"
            | "flattenDeep"
            | "head"
            | "indexOf"
            | "initial"
            | "intersection"
            | "join"
            | "last"
            | "lastIndexOf"
            | "nth"
            | "reverse"
            | "slice"
            | "take"
            | "takeRight"
            | "union"
            | "uniq"
            | "unzip"
            | "without"
            | "xor"
            | "zip"
            // Object members addressed by key or path.
            | "assign"
            | "clone"
            | "cloneDeep"
            | "defaults"
            | "defaultsDeep"
            | "entries"
            | "get"
            | "has"
            | "invert"
            | "keys"
            | "merge"
            | "omit"
            | "pick"
            | "set"
            | "toPairs"
            | "unset"
            | "values"
            // String members, whose arguments are text or a pattern.
            | "camelCase"
            | "capitalize"
            | "endsWith"
            | "escape"
            | "escapeRegExp"
            | "kebabCase"
            | "lowerCase"
            | "lowerFirst"
            | "pad"
            | "padEnd"
            | "padStart"
            | "repeat"
            | "snakeCase"
            | "split"
            | "startCase"
            | "startsWith"
            | "toLower"
            | "toUpper"
            | "trim"
            | "trimEnd"
            | "trimStart"
            | "truncate"
            | "unescape"
            | "upperCase"
            | "upperFirst"
            | "words"
            // Comparisons, sizes and conversions.
            | "clamp"
            | "isEmpty"
            | "isEqual"
            | "isNil"
            | "size"
            | "toInteger"
            | "toNumber"
            | "toString"
    )
}

/// Built-in string and array members whose result is the receiver's own text or
/// elements, possibly with the arguments. A member that returns what a callback
/// returned, such as `map` or `reduce`, keeps the floor, as does a member whose
/// name an app commonly defines for a lookup, such as `get`, `find` or `keys`.
fn pure_builtin(name: &str) -> bool {
    matches!(
        name,
        // String members, whose arguments are text or a pattern.
        "charAt"
            | "charCodeAt"
            | "codePointAt"
            | "endsWith"
            | "localeCompare"
            | "match"
            | "matchAll"
            | "normalize"
            | "padEnd"
            | "padStart"
            | "repeat"
            | "split"
            | "startsWith"
            | "substr"
            | "substring"
            | "toLocaleLowerCase"
            | "toLocaleUpperCase"
            | "toLowerCase"
            | "toUpperCase"
            | "trim"
            | "trimEnd"
            | "trimStart"
            // Array members that select, reorder or join what the receiver
            // already holds.
            | "concat"
            | "filter"
            | "flat"
            | "join"
            | "reverse"
            | "slice"
            | "sort"
            | "toReversed"
            | "toSorted"
    )
}

/// Globals whose result is computed from their arguments.
fn pure_global(name: &str) -> bool {
    matches!(
        name,
        "String"
            | "Number"
            | "parseInt"
            | "parseFloat"
            | "encodeURI"
            | "encodeURIComponent"
            | "decodeURI"
            | "decodeURIComponent"
    )
}

/// Members of a built-in namespace whose result is computed from the arguments.
/// A member that accepts a callback, such as `Array.from`, keeps the floor.
fn pure_global_member(global: &str, name: &str) -> bool {
    match global {
        "JSON" => matches!(name, "parse" | "stringify"),
        "Object" => matches!(name, "entries" | "fromEntries" | "keys" | "values"),
        "String" => matches!(name, "fromCharCode" | "fromCodePoint" | "raw"),
        "Number" => matches!(name, "parseFloat" | "parseInt"),
        _ => false,
    }
}

/// How many leading arguments of `name` are executed as code or as a command.
fn executable_arguments(name: &str) -> usize {
    // Every parameter name is compiled alongside the body.
    if function_constructor(name).is_some() {
        return usize::MAX;
    }
    match name {
        // The command or the source text; options and callbacks follow it.
        "eval" | "exec" | "execSync" | "compileFunction" | "runInContext" | "runInNewContext"
        | "runInThisContext" | "Script" | "SourceTextModule" => 1,
        // The command and its argument vector.
        _ => 2,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Binding {
    Global(String),
    ChildProcess,
    Vm,
    /// `Object.getPrototypeOf` or `Reflect.getPrototypeOf`.
    GetPrototypeOf,
    /// A prototype object returned by `getPrototypeOf`, whose `constructor`
    /// property is the `Function` variant that built the inspected function.
    Prototype,
    /// A value that may hold a function, whose `constructor` property is the
    /// `Function` variant that built it and whose `__proto__` is its prototype.
    FunctionValue,
    /// A value reached through a property, whose `constructor` property is the
    /// function that built it.
    Opaque,
    Sink(&'static str),
    /// A binding imported or required from a package, or a value reached
    /// through its properties and calls. `pure` marks a `pure_package`.
    Library {
        pure: bool,
    },
    /// A `pure_global_member`, such as `JSON.stringify`.
    Pure,
}

/// Follow IR reads, including module captures and CommonJS destructuring. Only
/// single-assignment aliases are accepted; a reassigned binding is ambiguous.
fn binding(
    env: &Environment,
    body: &Body,
    op: &Operand,
    seen: &mut HashSet<(DefId, VarId)>,
) -> Option<Binding> {
    let Operand::Var(var) = op else { return None };
    let id = var.as_var_id()?;
    let key = (body.owner()?, id);
    if !seen.insert(key) {
        return None;
    }
    let def = match body.vars[id] {
        VarKind::GlobalRef(def) | VarKind::LocalDef(def) | VarKind::Arg(def) => Some(def),
        _ => None,
    };
    let mut result = def.and_then(|def| {
        if env.is_undeclared_global(def) {
            return Some(Binding::Global(env.def_name(def).to_owned()));
        }
        for (modules, namespace, api) in [
            (
                ["child_process", "node:child_process"],
                Binding::ChildProcess,
                child_process_api as fn(&str) -> Option<&'static str>,
            ),
            (["vm", "node:vm"], Binding::Vm, vm_api),
        ] {
            for module in modules {
                if let Some(import) = env.is_imported_from(def, module) {
                    return match import {
                        ImportKind::Star | ImportKind::Default => Some(namespace),
                        ImportKind::Named(name) => api(name).map(Binding::Sink),
                    };
                }
            }
        }
        env.foreign_import(def).map(|(module, _)| Binding::Library {
            pure: pure_package(module),
        })
    });
    if result.is_none() {
        let mut writes = writes(body, id);
        if let Some(value) = writes.next() {
            if writes.next().is_none() {
                result = match value {
                    Rvalue::Read(value) => binding(env, body, value, seen),
                    Rvalue::Call(callee, args) => match binding(env, body, callee, seen) {
                        Some(Binding::Global(name)) if name == "require" => match args.as_slice() {
                            [Operand::Lit(Literal::Str(module))] => required_module(module),
                            _ => None,
                        },
                        Some(Binding::GetPrototypeOf)
                            if args
                                .first()
                                .is_some_and(|arg| may_be_function(env, body, arg, seen)) =>
                        {
                            Some(Binding::Prototype)
                        }
                        Some(library @ Binding::Library { .. }) => Some(library),
                        _ => None,
                    },
                    _ => None,
                };
            }
        } else if let Some(def) = def
            && let Some(owner) = env.binding_owner(def)
            && Some(owner) != body.owner()
        {
            let owner_body = env.def_ref(owner).expect_body();
            if let Some(&owner_var) = owner_body.def_id_to_vars.get(&def) {
                result = binding(env, owner_body, &Operand::with_var(owner_var), seen);
            }
        }
    }
    // A declared function, closure or class is a value whose `constructor` is
    // the `Function` variant, so an alias of one reaches that variant through
    // the read above. A write to the binding is resolved first.
    if result.is_none()
        && let VarKind::GlobalRef(def) | VarKind::LocalDef(def) = body.vars[id]
        && matches!(
            env.def_ref(def),
            DefKind::Function(_) | DefKind::Closure(_) | DefKind::Class(_)
        )
    {
        result = Some(Binding::FunctionValue);
    }
    // A property of a base the analysis did not resolve is classified by
    // whether the base may hold a function. `key` stays in `seen` across the
    // call so a chain of projected aliases is walked once.
    if result.is_none() && !var.projections.is_empty() {
        let may_hold_function = may_be_function(env, body, &Operand::with_var(id), seen);
        result = Some(if may_hold_function {
            Binding::FunctionValue
        } else {
            Binding::Opaque
        });
    }
    seen.remove(&key);
    for projection in &var.projections {
        let Projection::Known(name) = projection else {
            return None;
        };
        result = match result? {
            Binding::Global(global) if pure_global_member(&global, name) => Some(Binding::Pure),
            Binding::Global(global) if global == "global" || global == "globalThis" => {
                code_constructor(name).map(Binding::Sink)
            }
            Binding::Global(global) if global == "Object" || global == "Reflect" => {
                (name == "getPrototypeOf").then_some(Binding::GetPrototypeOf)
            }
            Binding::ChildProcess => child_process_api(name).map(Binding::Sink),
            Binding::Vm => vm_api(name).map(Binding::Sink),
            // `Object.getPrototypeOf(function () {}).constructor` reaches the
            // `Function` variant for a generator or an async function.
            Binding::Prototype if name == "constructor" => Some(Binding::Sink("Function")),
            // `fn.constructor` and `fn.__proto__.constructor` reach the
            // `Function` variant that built `fn`.
            Binding::FunctionValue if name == "constructor" => Some(Binding::Sink("Function")),
            Binding::FunctionValue if name == "__proto__" => Some(Binding::Prototype),
            // The `constructor` of any other value is the function that built
            // it, so `[].constructor` is `Array` and
            // `[].constructor.constructor` is the `Function` variant.
            Binding::Opaque if name == "constructor" => Some(Binding::FunctionValue),
            // `[].__proto__` is the prototype object that carries the
            // `constructor` of `[]`, so `[].__proto__.constructor` is `Array`
            // and `[].__proto__.constructor.constructor` is the `Function`
            // variant.
            Binding::Opaque if name == "__proto__" => Some(Binding::Opaque),
            // `Function.constructor` is `Function`.
            Binding::Sink("Function") if name == "constructor" => Some(Binding::Sink("Function")),
            library @ Binding::Library { .. } => Some(library),
            _ => None,
        };
    }
    result
}

/// The values assigned to the whole variable `id`.
fn writes(body: &Body, id: VarId) -> impl Iterator<Item = &Rvalue> {
    body.blocks
        .iter()
        .flat_map(|block| block.iter())
        .filter_map(move |inst| match inst {
            Inst::Assign(target, value)
                if target.as_var_id() == Some(id) && target.projections.is_empty() =>
            {
                Some(value)
            }
            _ => None,
        })
}

/// Whether `op` may hold a function: a function or arrow expression, which
/// lowers to `undefined`, a binding to a declared function, closure or class,
/// or a package import, whose value is opaque.
fn may_be_function(
    env: &Environment,
    body: &Body,
    op: &Operand,
    seen: &mut HashSet<(DefId, VarId)>,
) -> bool {
    if matches!(binding(env, body, op, seen), Some(Binding::Library { .. })) {
        return true;
    }
    let var = match op {
        Operand::Lit(Literal::Undef) => return true,
        Operand::Var(var) if var.projections.is_empty() => var,
        _ => return false,
    };
    let (Some(id), Some(owner)) = (var.as_var_id(), body.owner()) else {
        return false;
    };
    if let VarKind::GlobalRef(def) | VarKind::LocalDef(def) = body.vars[id]
        && matches!(
            env.def_ref(def),
            DefKind::Function(_) | DefKind::Closure(_) | DefKind::Class(_)
        )
    {
        return true;
    }
    if !seen.insert((owner, id)) {
        return false;
    }
    let mut values = writes(body, id);
    let result = match (values.next(), values.next()) {
        (Some(Rvalue::Read(value)), None) => may_be_function(env, body, value, seen),
        _ => false,
    };
    seen.remove(&(owner, id));
    result
}

fn sink<'a>(
    env: &Environment,
    body: &Body,
    inst: &'a Inst,
) -> Option<(&'static str, &'a [Operand])> {
    let Rvalue::Call(callee, args) = inst.rvalue() else {
        return None;
    };
    let name = match binding(env, body, callee, &mut HashSet::new())? {
        Binding::Global(name) => code_constructor(&name)?,
        Binding::Sink(name) => name,
        _ => return None,
    };
    Some((name, &args[..args.len().min(executable_arguments(name))]))
}

#[derive(Default)]
pub struct ExecutionTaint;

impl TaintPolicy for ExecutionTaint {
    type Facts = Taint;

    fn intrinsic_value(&self, intrinsic: &Intrinsic) -> FlowValue<Taint> {
        FlowValue::from_taint(match intrinsic {
            Intrinsic::Fetch
            | Intrinsic::ApiCall(_)
            | Intrinsic::SafeCall(_)
            | Intrinsic::ApiCustomField
            | Intrinsic::UserFieldAccess
            | Intrinsic::StorageRead
            | Intrinsic::SecretRead
            | Intrinsic::EnvRead => Taint::Yes,
            _ => Taint::Unknown,
        })
    }

    // Each written property keeps its own taint, so reading one field of an
    // object excludes the taint of its siblings.
    fn tracks_fields(&self) -> bool {
        true
    }

    fn is_violation(&self, _inst: &Inst, _values: &TaintReader<'_, Self>) -> bool {
        false
    }

    fn is_violation_at(
        &self,
        site: &InstSite<'_>,
        inst: &Inst,
        values: &TaintReader<'_, Self>,
    ) -> bool {
        sink(site.env, site.body, inst).is_some_and(|(_, args)| {
            args.iter()
                .any(|arg| values.operand(arg).facts != Taint::No)
        })
    }

    /// Every argument of a Forge entrypoint is external input, including the
    /// arguments of non-resolver functions such as events and queue consumers.
    fn entry_argument(&self, _input: &EntryInput<'_>) -> Option<TrackedValue<Taint>> {
        Some(FlowValue::from_taint(Taint::Yes).into())
    }

    fn global_call_value(&self, name: &str, path: &[Projection]) -> Option<FlowValue<Taint>> {
        match (name, path) {
            // A bare `fetch` call nested in another call reaches the policy as
            // a global rather than as `Intrinsic::Fetch`.
            ("fetch" | "forgeFetch", []) => Some(FlowValue::from_taint(Taint::Yes)),
            // A coerced boolean carries a decision, not the text behind it.
            ("Boolean", []) => Some(FlowValue::default()),
            _ => None,
        }
    }

    fn method_value(&self, call: &UnresolvedCall<'_, Taint>) -> Option<FlowValue<Taint>> {
        // `None` combines the receiver and the arguments, so it is returned
        // only for a call whose result is known to be computed from them.
        let computed_from_inputs =
            match binding(call.env(), call.body(), call.callee(), &mut HashSet::new()) {
                // A pure helper's result comes from its arguments. Another member
                // of a package returns data the package read, such as a file or a
                // response.
                Some(Binding::Library { pure }) => pure && pure_helper(call.method),
                // An alias of a global, such as `const load = fetch`.
                Some(Binding::Global(name)) => match self.global_call_value(&name, &[]) {
                    Some(value) => return Some(value),
                    // `require` of a package is its module namespace, so a member
                    // of it is classified on its own. `require` of a relative path
                    // is the app's own exports, which may be any value.
                    None if name == "require" => match call.operands() {
                        [Operand::Lit(Literal::Str(module))]
                            if required_module(module).is_some() =>
                        {
                            return Some(FlowValue::default());
                        }
                        _ => false,
                    },
                    None => pure_global(&name),
                },
                Some(Binding::Pure) => true,
                Some(_) => false,
                // A call the analysis cannot account for is reportable unless its
                // name is a built-in whose result the receiver and the arguments
                // supply.
                None => match call.method {
                    // A string replacement computes the result; a function
                    // replacement returns what that call returned.
                    "replace" | "replaceAll" => call.operands().get(1).is_none_or(|replacement| {
                        !may_be_function(call.env(), call.body(), replacement, &mut HashSet::new())
                    }),
                    method => pure_builtin(method),
                },
            };
        (!computed_from_inputs).then(|| {
            call.args.iter().fold(
                call.receiver
                    .combine(&FlowValue::from_taint(Taint::Unknown)),
                |value, arg| value.combine(arg),
            )
        })
    }

    fn adds_arguments_to_receiver(&self, method: &str) -> bool {
        matches!(method, "add" | "push" | "set" | "splice" | "unshift")
    }
}

#[derive(Default)]
pub struct ArbitraryCodeExecutionChecker {
    vulns: Vec<ArbitraryCodeExecutionVuln>,
    reported: HashSet<(DefId, Location)>,
}

impl ArbitraryCodeExecutionChecker {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn into_vulns(self) -> impl Iterator<Item = ArbitraryCodeExecutionVuln> {
        self.vulns.into_iter()
    }
}

pub struct ArbitraryCodeExecutionVuln {
    sink: &'static str,
    file: PathBuf,
    function: String,
    body: DefId,
    location: Location,
}

impl fmt::Display for ArbitraryCodeExecutionVuln {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Potential arbitrary code execution through {}",
            self.sink
        )
    }
}

impl WithCallStack for ArbitraryCodeExecutionVuln {
    fn add_call_stack(&mut self, _stack: Vec<DefId>) {}
}

impl IntoVuln for ArbitraryCodeExecutionVuln {
    fn into_vuln(self, reporter: &Reporter) -> Vulnerability {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.file.hash(&mut hasher);
        self.body.hash(&mut hasher);
        self.location.hash(&mut hasher);
        self.sink.hash(&mut hasher);
        Vulnerability {
            check_name: format!("Custom-Check-Arbitrary-Code-Execution-{}", hasher.finish()),
            description: format!(
                "Non-constant input is passed to {} in {} (entry file {:?}), which may allow arbitrary code execution.",
                self.sink, self.function, self.file
            ),
            recommendation: "Do not execute dynamically constructed code, commands, or arguments. Remove child-process execution where possible; otherwise use a strict allowlist and an isolated sandbox.",
            proof: format!(
                "Potential execution input reaches {}; IR body: {:?} ({}); IR location: {:?}.",
                self.sink, self.body, self.function, self.location
            ),
            severity: Severity::Critical,
            app_key: reporter.app_key().to_owned(),
            app_name: reporter.app_name().to_owned(),
            marketplace_security_requirement: "Requirement 10.2",
            date: reporter.current_date(),
        }
    }
}

impl<'cx> Runner<'cx> for ArbitraryCodeExecutionChecker {
    type State = Vec<Taint>;
    type Dataflow = TaintDataflow<ExecutionTaint>;
    const NAME: &'static str = "ArbitraryCodeExecution";
    const VISIT_GLOBALS: bool = true;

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
        if interp.instruction_has_finding(def, loc)
            && let Some((sink, _)) =
                sink(interp.env(), interp.env().def_ref(def).expect_body(), inst)
            && self.reported.insert((def, loc))
        {
            self.vulns.push(ArbitraryCodeExecutionVuln {
                sink,
                file: interp.entry().file.clone(),
                function: interp.env().def_name(def).to_owned(),
                body: def,
                location: loc,
            });
        }
        self.visit_rvalue(interp, inst.rvalue(), def, loc, state)
    }
}

impl Checker<'_> for ArbitraryCodeExecutionChecker {
    type Vuln = ArbitraryCodeExecutionVuln;
}
