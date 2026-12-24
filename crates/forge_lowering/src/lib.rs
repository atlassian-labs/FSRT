//! Lowers the parsed modules of an app into the IR.

#![allow(dead_code, unused)]

mod visit;

use std::hash::Hash;
use std::mem;

use crate::visit::{Visit, VisitWith, noop_visit_type};
use forge_file_resolver::{FileResolver, ForgeResolver};
use forge_utils::{FxHashMap, RequestType, ScopeUsage};
use std::collections::{HashMap, HashSet};

use smallvec::{SmallVec, smallvec};
use swc_core::{
    common::{Span, Spanned},
    ecma::{
        ast::{
            ArrayLit, ArrayPat, ArrowExpr, AssignExpr, AssignPat, AssignPatProp, AssignProp,
            AssignTarget, AwaitExpr, BinExpr, BindingIdent, BlockStmt, BlockStmtOrExpr, BreakStmt,
            CallExpr, Callee, ClassDecl, ClassExpr, ClassMethod, ComputedPropName, CondExpr,
            Constructor, ContinueStmt, Decl, DefaultDecl, DoWhileStmt, ExportAll, ExportDecl,
            ExportDefaultDecl, ExportDefaultExpr, ExportNamedSpecifier, ExportSpecifier, Expr,
            ExprOrSpread, ExprStmt, FnDecl, FnExpr, ForHead, ForInStmt, ForOfStmt, ForStmt,
            Function, Id, Ident, IdentName, IfStmt, ImportDecl, ImportDefaultSpecifier,
            ImportNamedSpecifier, ImportSpecifier, ImportStarAsSpecifier, JSXAttrName,
            JSXAttrOrSpread, JSXAttrValue, JSXElement, JSXElementChild, JSXElementName, JSXExpr,
            JSXExprContainer, JSXFragment, JSXMemberExpr, JSXNamespacedName, JSXObject,
            JSXSpreadChild, JSXText, KeyValuePatProp, KeyValueProp, LabeledStmt, Lit, MemberExpr,
            MemberProp, MethodProp, Module, ModuleDecl, ModuleExportName, ModuleItem, NamedExport,
            NewExpr, Number, ObjectLit, ObjectPat, ObjectPatProp, OptCall, OptChainBase,
            OptChainExpr, Param, ParenExpr, Pat, PrivateName, Prop, PropName, PropOrSpread,
            RestPat, ReturnStmt, SeqExpr, SimpleAssignTarget, Stmt, Str, SuperProp, SuperPropExpr,
            SwitchStmt, TaggedTpl, ThrowStmt, Tpl, TplElement, TryStmt, TsAsExpr, TsConstAssertion,
            TsExportAssignment, TsInstantiation, TsNonNullExpr, TsSatisfiesExpr, TsTypeAssertion,
            UnaryExpr, UpdateExpr, VarDecl, VarDeclOrExpr, VarDeclarator, WhileStmt, WithStmt,
            YieldExpr,
        },
        atoms::Atom,
        utils::ident::IdentLike,
    },
};
use tracing::{debug, info, info_span, warn};
use typed_index_collections::{TiSlice, TiVec};

use forge_ir::{
    ctx::ModId,
    definitions::*,
    ir::{
        Base, BasicBlockId, BinOp, Body, CallFacts, CallPathPart, ConsoleMethod, Inst, Intrinsic,
        Literal, Location, Operand, Projection, RETURN_VAR, Rvalue, STARTING_BLOCK, Template,
        Terminator, VarId, VarKind, Variable,
    },
};

struct NormalizedExport {
    module: ModId,
    def: DefId,
}

struct ModuleDefs {
    symbols: FxHashMap<Id, DefId>,
    functions: Box<[DefId]>,
    globals: Box<[DefId]>,
    classes: Box<[DefId]>,
    exports: Box<[DefId]>,
}

pub fn run_resolver(
    modules: &TiSlice<ModId, Module>,
    file_resolver: &ForgeResolver,
    secret_packages: &[PackageData],
    perm_map: &mut dyn ScopeUsage,
    suspicious_remotes: &HashSet<String>,
) -> Environment {
    let _span = info_span!(
        "run_resolver",
        ?secret_packages,
        ?perm_map,
        ?suspicious_remotes
    )
    .entered();
    let mut environment = Environment::new();

    // This for loop parses each token of each code statement in the file.
    for (curr_mod, module) in modules.iter_enumerated() {
        let mut string_collector = StringCollector { strings: vec![] };

        module.visit_children_with(&mut string_collector);
        environment.all_strings.extend(string_collector.strings);

        let mut export_collector = ExportCollector {
            res_table: &mut environment.resolver,
            curr_mod,
            exports: vec![],
            default: None,
            imported: HashSet::default(),
        };
        module.visit_children_with(&mut export_collector);
        let mod_id = environment
            .exports
            .push_and_get_key(export_collector.exports);
        debug_assert_eq!(curr_mod, mod_id);
        if let Some(default) = export_collector.default {
            let def_id = environment.default_exports.insert(curr_mod, default);
            debug_assert_eq!(def_id, None, "def_id shouldn't be set");
        }
    }

    environment.reexports = modules
        .iter_enumerated()
        .map(|(curr_mod, module)| collect_reexports(curr_mod, module, file_resolver))
        .collect();

    // The following two for loops iterate through the imported modules of the file.
    let mut foreign = TiVec::default();
    for (curr_mod, module) in modules.iter_enumerated() {
        let mut import_collector = ImportCollector {
            resolver: &mut environment,
            file_resolver,
            foreign_defs: &mut foreign,
            curr_mod,
            current_import: Default::default(),
            in_foreign_import: false,
        };
        module.visit_with(&mut import_collector);
    }

    let mut foreign = TiVec::default();
    for (curr_mod, module) in modules.iter_enumerated() {
        let mut import_collector = ImportCollector {
            resolver: &mut environment,
            file_resolver,
            foreign_defs: &mut foreign,
            curr_mod,
            current_import: Default::default(),
            in_foreign_import: false,
        };
        module.visit_with(&mut import_collector);
    }

    // This loop runs through the different import modules and corresponding definitions.
    let defs = Definitions::new(
        environment
            .resolver
            .defs
            .iter_enumerated()
            .map(|(id, &d)| (id, d)),
        foreign,
    );
    environment.defs = defs;
    for (curr_mod, module) in modules.iter_enumerated() {
        let mut lowerer = Lowerer {
            res: &mut environment,
            curr_mod,
            curr_class: None,
            parents: vec![],
            curr_def: None,
        };
        module.visit_with(&mut lowerer);
    }
    environment.register_resolver_configs();
    for (curr_mod, module) in modules.iter_enumerated() {
        let global_id = environment.get_or_reserve_global_scope(curr_mod);
        let mut global_collector = GlobalCollector {
            res: &mut environment,
            global_id,
            secret_packages,
            module: curr_mod,
            parent: None,
            suspicious_remotes,
        };
        module.visit_with(&mut global_collector);
    }
    for (curr_mod, module) in modules.iter_enumerated() {
        let mut collector = FunctionCollector {
            res: &mut environment,
            file_resolver,
            curr_class: None,
            curr_function: None,
            secret_packages,
            module: curr_mod,
            parent: None,
            suspicious_remotes,
        };
        module.visit_with(&mut collector);
        module.visit_with(&mut PermCheck {
            res: &mut environment,
            env: perm_map,
        });
    }

    // Verify registration bindings after all modules and callback definitions
    // exist. Discovery may not rely on a binding that was subsequently replaced.
    for (module, ast) in modules.iter_enumerated() {
        ast.visit_with(&mut InvocationBindingValidator {
            env: &mut environment,
            module,
        });
    }

    // This loop iterates through env's bodies and recreates an updated set of bodies to satisfy SSA form of IR dump.
    let mut updated_vars: HashMap<VarId, VarId> = HashMap::new();
    for body in environment.bodies_mut() {
        // Updates the instruction set with creation of new global reference variables if necessary.
        for block in body.blocks.iter_mut() {
            for inst in block.iter_insts_mut() {
                update_rvalue(inst.rvalue_mut(), &updated_vars);
                match inst {
                    Inst::Assign(variable, rvalue) => {
                        if let Some(var_id) = variable.as_var_id() {
                            if let Some(updated_var_id) = updated_vars.get_mut(&var_id) {
                                if variable.projections.is_empty() {
                                    let var_kind = body.vars.get(var_id).unwrap();
                                    let new_var_id = body.vars.push_and_get_key(*var_kind);
                                    variable.base = Base::Var(new_var_id);
                                    *updated_var_id = new_var_id;
                                }
                            } else {
                                updated_vars.insert(var_id, var_id);
                            }
                        }
                        // else: Skip renaming for variables 'super' or 'this', as VarId = None.
                    }
                    Inst::Expr(rvalue) => {}
                }
            }
        }
        updated_vars.clear();
    }
    environment
}

// This is a helper function to run_resolver() 's SSA Form Loop.
// Input: rvalue of instruction and map of VarIds that have been updated in the SSA Form Loop.
pub fn update_rvalue(rvalue: &mut Rvalue, updated_vars: &HashMap<VarId, VarId>) {
    // Updates the VarId in the instruction to persist the changes made by the SSA Form Loop.
    let update_var = |variable: &mut Variable| {
        if let Some(op_var_id) = variable.as_var_id()
            && let Some(updated_var_id) = updated_vars.get(&op_var_id)
        {
            let mut base = &mut variable.base;
            *base = Base::Var(*updated_var_id);
        }
    };

    // Updates the Rvalue of the instruction.
    match rvalue {
        Rvalue::Unary(_, Operand::Var(variable))
        | Rvalue::Read(Operand::Var(variable))
        | Rvalue::Bin(_, Operand::Var(variable), _)
        | Rvalue::Bin(_, _, Operand::Var(variable)) => {
            update_var(variable);
        }
        // Rvalues of Read (Literal), Binary (Literal), Unary (Literal), Call (method), Intrinsic, Phi, and Template can be kept same.
        Rvalue::Read(_)
        | Rvalue::Bin(_, _, _)
        | Rvalue::Unary(_, _)
        | Rvalue::Call(_, _)
        | Rvalue::Intrinsic(_, _)
        | Rvalue::Phi(_)
        | Rvalue::Template(_) => {}
    }
}

/// Whether every property of this literal is one the lowering registers as a member:
/// a shorthand, a method, or a key with an identifier, static member, function or arrow
/// value. A spread, accessor, computed key or any other value could define or replace a
/// member the lowering does not see, so the literal does not say what it registers.
fn is_static_invocation_object(lit: &ObjectLit) -> bool {
    lit.props.iter().all(|prop| match prop {
        PropOrSpread::Prop(prop) => match &**prop {
            Prop::Shorthand(_) => true,
            Prop::KeyValue(prop) => {
                prop.key.as_symbol().is_some()
                    && matches!(
                        &*prop.value,
                        Expr::Ident(_) | Expr::Member(_) | Expr::Fn(_) | Expr::Arrow(_)
                    )
            }
            Prop::Method(prop) => prop.key.as_symbol().is_some(),
            _ => false,
        },
        PropOrSpread::Spread(_) => false,
    })
}

/// Whether coercing this literal to a primitive yields `"[object Object]"`.
///
/// Conservative: any property the lowering cannot account for (spread, computed keys,
/// accessors, methods) or that could change coercion rejects the literal.
fn coerces_to_default_tag_lit(lit: &ObjectLit) -> bool {
    lit.props.iter().all(|prop| {
        let PropOrSpread::Prop(prop) = prop else {
            return false;
        };
        let name = match &**prop {
            Prop::Shorthand(ident) => &ident.sym,
            Prop::KeyValue(KeyValueProp {
                key: PropName::Ident(ident),
                ..
            }) => &ident.sym,
            Prop::KeyValue(KeyValueProp {
                key: PropName::Str(s),
                ..
            }) => &s.value,
            _ => return false,
        };
        !matches!(&**name, "toString" | "valueOf" | "__proto__")
    })
}

enum PropKind {
    Alias(DefId),
    Unknown,
    Setter(DefId),
}

enum ObjTy {
    Class { constructor: DefId },
    Lit,
    LitProp { parent: DefId },
    ResolverProp { parent: DefId },
    Resolver,
}

struct Object {
    def: DefId,
    pub_members: Vec<(Atom, DefId)>,
    ty: ObjTy,
}

struct InvocationBindingValidator<'a> {
    env: &'a mut Environment,
    module: ModId,
}
impl Visit for InvocationBindingValidator<'_> {
    noop_visit_type!();
    fn visit_assign_expr(&mut self, assignment: &AssignExpr) {
        let binding = match &assignment.left {
            AssignTarget::Simple(SimpleAssignTarget::Ident(binding)) => Some(&binding.id),
            AssignTarget::Simple(SimpleAssignTarget::Member(member)) => member.obj.as_ident(),
            _ => None,
        };
        if let Some(binding) = binding
            && let Some(def) = self.env.sym_to_id(binding.to_id(), self.module)
        {
            let resolved = self.env.resolve_alias(def);
            self.env.unstable_invocation_bindings.insert(resolved);
        }
        assignment.visit_children_with(self);
    }
    fn visit_call_expr(&mut self, call: &CallExpr) {
        // `makeResolver(object)` is the registration itself; any other call may change
        // the object it registered.
        let registration = is_make_resolver(call, self.env, self.module);
        for argument in &call.args {
            if let Expr::Ident(binding) = &*argument.expr
                && let Some(def) = self.env.sym_to_id(binding.to_id(), self.module)
            {
                let resolved = self.env.resolve_alias(def);
                if matches!(self.env.def_ref(resolved), DefKind::Resolver(_))
                    || (!registration && self.env.is_resolver_object(resolved))
                {
                    self.env.unstable_invocation_bindings.insert(resolved);
                }
            }
        }
        call.visit_children_with(self);
    }
}

fn module_export_name(name: &ModuleExportName) -> Atom {
    match name {
        ModuleExportName::Ident(ident) => ident.sym.clone(),
        ModuleExportName::Str(s) => s.value.clone(),
    }
}

/// Finds the forwarding exports of `module`:
/// `export { x } from './y'`, `export * from './y'` and `import { x } from './y'; export { x }`.
fn collect_reexports(curr_mod: ModId, module: &Module, file_resolver: &ForgeResolver) -> ReExports {
    let resolve = |src: &Str| {
        file_resolver
            .resolve_import(curr_mod.into(), &*src.value)
            .ok()
            .map(ModId::from)
    };
    // local name -> (module it was imported from, name it has there)
    let mut imported: FxHashMap<Atom, (ModId, Atom)> = FxHashMap::default();
    for item in &module.body {
        let ModuleItem::ModuleDecl(ModuleDecl::Import(import)) = item else {
            continue;
        };
        if import.type_only {
            continue;
        }
        let Some(target) = resolve(&import.src) else {
            continue;
        };
        for specifier in &import.specifiers {
            match specifier {
                ImportSpecifier::Named(named) if !named.is_type_only => {
                    let orig = named
                        .imported
                        .as_ref()
                        .map_or_else(|| named.local.sym.clone(), module_export_name);
                    imported.insert(named.local.sym.clone(), (target, orig));
                }
                ImportSpecifier::Default(default) => {
                    imported.insert(default.local.sym.clone(), (target, "default".into()));
                }
                ImportSpecifier::Named(_) | ImportSpecifier::Namespace(_) => {}
            }
        }
    }

    let mut reexports = ReExports::default();
    for item in &module.body {
        let ModuleItem::ModuleDecl(decl) = item else {
            continue;
        };
        match decl {
            ModuleDecl::ExportAll(all) if !all.type_only => {
                reexports.star.extend(resolve(&all.src));
            }
            ModuleDecl::ExportNamed(named) if !named.type_only => {
                let source = named.src.as_deref().map(resolve);
                for specifier in &named.specifiers {
                    let ExportSpecifier::Named(specifier) = specifier else {
                        continue;
                    };
                    if specifier.is_type_only {
                        continue;
                    }
                    let orig = module_export_name(&specifier.orig);
                    let exported = specifier
                        .exported
                        .as_ref()
                        .map_or_else(|| orig.clone(), module_export_name);
                    let forwarded = match &source {
                        // `export { orig as exported } from './m'`
                        Some(target) => target.map(|target| (target, orig)),
                        // `export { local as exported }` of an imported binding
                        None => imported.get(&orig).cloned(),
                    };
                    if let Some((target, orig)) = forwarded {
                        reexports.named.push(ReExportedName {
                            exported,
                            target,
                            orig,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    reexports
}

struct ImportCollector<'cx> {
    resolver: &'cx mut Environment,
    file_resolver: &'cx ForgeResolver,
    foreign_defs: &'cx mut TiVec<ForeignId, ForeignItem>,
    curr_mod: ModId,
    current_import: Atom,
    in_foreign_import: bool,
}

struct ExportCollector<'cx> {
    res_table: &'cx mut ResolverTable,
    curr_mod: ModId,
    exports: Vec<(Atom, DefId)>,
    default: Option<DefId>,
    /// Local names bound by this module's imports. An `export { x }` of one of them is a
    /// re-export, which [`collect_reexports`] forwards, not an export of this module.
    imported: HashSet<Id>,
}

struct GlobalCollector<'cx> {
    res: &'cx mut Environment,
    module: ModId,
    global_id: DefId,
    secret_packages: &'cx [PackageData],
    parent: Option<DefId>,
    suspicious_remotes: &'cx HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LowerStage {
    Collect,
    Create,
}

struct Lowerer<'cx> {
    res: &'cx mut Environment,
    curr_mod: ModId,
    curr_class: Option<DefId>,
    parents: Vec<DefId>,
    curr_def: Option<DefId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PropPath {
    Def(DefId),
    Static(Atom),
    MemberCall(Atom),
    Unknown(Id),
    Expr(Option<Expr>),
    This,
    Super,
    Private(Id),
    Computed(Id),
}

fn normalize_callee_expr(
    callee: CalleeRef<'_>,
    res_table: &Environment,
    curr_mod: ModId,
) -> Vec<PropPath> {
    struct CalleeNormalizer<'cx> {
        res_table: &'cx Environment,
        curr_mod: ModId,
        path: Vec<PropPath>,
        in_prop: bool,
    }

    impl CalleeNormalizer<'_> {
        fn check_prop(&mut self, n: &MemberProp) {
            let old_prop = mem::replace(&mut self.in_prop, true);
            n.visit_with(self);
            self.in_prop = old_prop;
        }
    }

    impl Visit for CalleeNormalizer<'_> {
        fn visit_member_prop(&mut self, n: &MemberProp) {
            match n {
                MemberProp::Ident(n) => {
                    self.path.push(PropPath::Static(n.sym.clone()));
                }
                MemberProp::PrivateName(PrivateName { name, .. }) => {
                    self.path.push(PropPath::Private(name.to_id()))
                }
                MemberProp::Computed(ComputedPropName { expr, .. }) => {
                    let old_prop = mem::replace(&mut self.in_prop, true);
                    expr.visit_with(self);
                    self.in_prop = old_prop;
                }
            }
        }

        fn visit_ident(&mut self, n: &Ident) {
            let id = n.to_id();
            if self.in_prop {
                self.path.push(PropPath::Computed(id));
            } else {
                let prop = self
                    .res_table
                    .sym_to_id(id.clone(), self.curr_mod)
                    .map_or(PropPath::Unknown(id), PropPath::Def);
                self.path.push(prop);
            }
        }

        fn visit_str(&mut self, n: &Str) {
            let str = n.value.clone();
            self.path.push(PropPath::Static(str));
        }

        fn visit_lit(&mut self, n: &Lit) {
            match n {
                Lit::Str(n) => n.visit_with(self),
                Lit::Bool(_)
                | Lit::Null(_)
                | Lit::Num(_)
                | Lit::BigInt(_)
                | Lit::Regex(_)
                | Lit::JSXText(_) => self.path.push(PropPath::Expr(None)),
            }
        }

        fn visit_expr(&mut self, n: &Expr) {
            match n {
                Expr::Member(MemberExpr { obj, prop, .. }) if !self.in_prop => {
                    obj.visit_with(self);
                    prop.visit_with(self);
                }
                Expr::This(_) => {
                    if !self.path.is_empty() {
                        warn!("thisexpr in prop index: {}", self.path.len());
                    } else {
                        self.path.push(PropPath::This);
                    }
                }
                expr @ (Expr::Lit(_) | Expr::Paren(_) | Expr::Ident(_)) => {
                    expr.visit_children_with(self)
                }
                Expr::Call(CallExpr { callee, .. }) => {
                    let Some(expr) = callee.as_expr() else {
                        self.path.push(PropPath::Expr(Some(n.clone())));
                        return;
                    };
                    match &**expr {
                        Expr::Member(MemberExpr {
                            obj,
                            prop: MemberProp::Ident(ident),
                            ..
                        }) => {
                            obj.visit_with(self);
                            self.path.push(PropPath::MemberCall(ident.sym.clone()));
                        }
                        _ => {
                            self.path.push(PropPath::Expr(Some(n.clone())));
                        }
                    }
                }

                _ => self.path.push(PropPath::Expr(Some(n.clone()))),
            }
        }
    }
    match callee {
        CalleeRef::Expr(expr) => {
            let mut normalizer = CalleeNormalizer {
                res_table,
                curr_mod,
                path: vec![],
                in_prop: false,
            };
            normalizer.visit_expr(expr);
            normalizer.path
        }
        CalleeRef::Import => vec![],
        CalleeRef::Super => vec![PropPath::Super],
    }
}

struct FunctionCollector<'cx> {
    res: &'cx mut Environment,
    file_resolver: &'cx ForgeResolver,
    module: ModId,
    curr_class: Option<DefId>,
    curr_function: Option<DefId>,
    secret_packages: &'cx [PackageData],
    parent: Option<DefId>,
    suspicious_remotes: &'cx HashSet<String>,
}

struct FunctionAnalyzer<'cx> {
    pub res: &'cx mut Environment,
    module: ModId,
    current_def: DefId,
    assigning_to: Option<Variable>,
    pub body: Body,
    block: BasicBlockId,
    secret_packages: &'cx [PackageData],
    operand_stack: Vec<Operand>,
    in_lhs: bool,
    break_target: BasicBlockId,
    continue_target: BasicBlockId,
    suspicious_remotes: &'cx HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CalleeRef<'a> {
    Expr(&'a Expr),
    Import,
    Super,
}

impl<'a> From<&'a Callee> for CalleeRef<'a> {
    fn from(value: &'a Callee) -> Self {
        match value {
            Callee::Super(_) => Self::Super,
            Callee::Import(_) => Self::Import,
            Callee::Expr(expr) => Self::Expr(expr),
        }
    }
}

impl<'a> From<&'a Expr> for CalleeRef<'a> {
    fn from(value: &'a Expr) -> Self {
        Self::Expr(value)
    }
}

fn calls_method(n: CalleeRef<'_>, name: &str) -> bool {
    if let CalleeRef::Expr(Expr::Member(mem)) = &n
        && let MemberProp::Ident(ident) = &mem.prop
    {
        return ident.sym == *name;
    }
    false
}

fn eq_prop_name(n: &MemberProp, name: &str) -> bool {
    match n {
        MemberProp::Ident(ident) => ident.sym == *name,
        MemberProp::Computed(expr) => match expr.expr.as_ref() {
            Expr::Lit(Lit::Str(lit)) => *lit.value == *name,
            _ => false,
        },
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum ApiCallKind {
    #[default]
    Unknown,
    Fields,
    CustomField,
    Trivial,
    Authorize,
}

/// Specific API path prefixes that are unconditionally safe (trivial) for AuthZ purposes.
const TRIVIAL_API_PREFIXES: &[&str] = &["/wiki/api/v2/app/properties"];

fn classify_api_call(expr: &Expr) -> ApiCallKind {
    use regex::Regex;
    use std::cell::OnceCell;

    // FIXME: this should be done as a dataflow analysis instead of on the AST.
    fn trivial_regex(route: &str) -> bool {
        thread_local! {
            static TRIVIAL: OnceCell<Regex> = const { OnceCell::new() }
        }
        TRIVIAL.with(move |r| {
            r.get_or_init(|| {
                Regex::new(r"user|instance|avatar|license|preferences|server[iI]nfo").unwrap()
            })
            .is_match(route)
        })
    }

    #[derive(Default)]
    struct ApiCallClassifier {
        kind: ApiCallKind,
    }

    impl ApiCallClassifier {
        fn check(&mut self, name: &str) {
            if name.contains("permission") {
                self.kind = self.kind.max(ApiCallKind::Authorize);
            } else if trivial_regex(name)
                || name.contains("group")
                || TRIVIAL_API_PREFIXES.iter().any(|p| name.contains(p))
            {
                self.kind = self.kind.max(ApiCallKind::Trivial);
            } else if name == "/rest/api/3/field" || name == "/rest/api/2/field" {
                self.kind = ApiCallKind::Fields;
            } else if name.contains("field") {
                self.kind = self.kind.max(ApiCallKind::CustomField);
            }
        }
    }

    impl Visit for ApiCallClassifier {
        fn visit_tpl_element(&mut self, n: &TplElement) {
            self.check(&n.raw);
        }

        fn visit_str(&mut self, s: &Str) {
            self.check(&s.value);
        }
    }

    let mut classifier = ApiCallClassifier::default();
    expr.visit_with(&mut classifier);
    classifier.kind
}

impl FunctionAnalyzer<'_> {
    fn new<'cx>(
        env: &'cx mut Environment,
        module: ModId,
        current_def: DefId,
        secret_packages: &'cx [PackageData],
        body: Body,
        suspicious_remotes: &'cx HashSet<String>,
    ) -> FunctionAnalyzer<'cx> {
        FunctionAnalyzer {
            res: env,
            module,
            current_def,
            assigning_to: None,
            secret_packages,
            body,
            block: BasicBlockId::default(),
            operand_stack: vec![],
            in_lhs: false,
            break_target: BasicBlockId::default(),
            continue_target: BasicBlockId::default(),
            suspicious_remotes,
        }
    }

    fn lower_for(
        &mut self,
        ForStmt {
            init,
            test,
            update,
            body,
            ..
        }: &ForStmt,
    ) {
        match init {
            Some(VarDeclOrExpr::VarDecl(decl)) => {
                self.lower_var_decl(decl);
            }
            Some(VarDeclOrExpr::Expr(expr)) => {
                self.lower_expr(expr, None);
            }
            None => {}
        }

        let _: [_; 3] = self.body.new_blocks();
        let [check, cont, body_id] = self.body.new_blockbuilders();

        let mut ublock = check;
        if let Some(update) = update {
            ublock = self.body.new_block();
            self.body.new_blockbuilder();
            let current = mem::replace(&mut self.block, ublock);
            self.lower_expr(update, None);
            // This is only correct if javascript does not allow break/continue/return inside the update expression
            self.set_curr_terminator(Terminator::Goto(check));
            self.block = current;
        }

        let (old_break, old_continue) = (self.break_target, self.continue_target);
        self.break_target = cont;
        self.continue_target = ublock;

        self.goto_block(check);
        if let Some(test) = test {
            let cond = self.lower_expr(test, None);
            self.set_curr_terminator(Terminator::If {
                cond,
                cons: body_id,
                alt: cont,
            });
        } else {
            self.set_curr_terminator(Terminator::Goto(body_id));
        }

        self.block = body_id;
        self.lower_stmt(body);

        if self.get_curr_terminator().is_none() {
            self.set_curr_terminator(Terminator::Goto(ublock));
        }

        self.goto_block(cont);

        (self.break_target, self.continue_target) = (old_break, old_continue)
    }

    fn lower_switch(
        &mut self,
        SwitchStmt {
            discriminant,
            cases,
            ..
        }: &SwitchStmt,
    ) {
        let opnd = self.lower_expr(discriminant, None);
        if cases.is_empty() {
            return;
        }

        let opnd_tmp = self.body.push_tmp(self.block, Rvalue::Read(opnd), None);

        // cblock -> "Case block", tblock -> "Test block" (i.e. the block that evaluates the case value
        // comparison)
        let (mut cblock, mut tblock) = (self.block, self.block);
        let mut cblocks: Vec<BasicBlockId> = Vec::new();
        let mut default_case: Option<usize> = None;
        cblocks.resize(cases.len(), BasicBlockId(u32::MAX));
        for (n, case) in cases.iter().enumerate() {
            let Some(test_expr) = &case.test else {
                default_case = Some(n);
                continue;
            };

            let new_tblock = self.body.new_block();
            self.body.new_blockbuilder();

            self.block = tblock;
            let test_opnd = self.lower_expr(test_expr, None);

            let test_rvalue = Rvalue::Bin(BinOp::EqEqEq, Operand::with_var(opnd_tmp), test_opnd);

            let test_result = self.body.push_tmp(self.block, test_rvalue, None);

            let new_cblock = self.body.new_block();
            self.body.new_blockbuilder();

            self.set_curr_terminator(Terminator::If {
                cond: Operand::with_var(test_result),
                cons: new_cblock,
                alt: new_tblock,
            });

            tblock = new_tblock;
            cblock = new_cblock;

            cblocks[n] = cblock;
        }

        let mut end_block = tblock;

        if let Some(n) = default_case {
            // The correct CFG edges to the default case (at the end of the tblock chain)
            // have already been created pointing to `end_block`, so we reuse end_block as the default
            // cblock, and create an additional block to link the end of the case chain / any breaks to
            cblocks[n] = end_block;
            let new_end_block = self.body.new_block();
            self.body.new_blockbuilder();
            end_block = new_end_block;
        }

        let old_break = self.break_target;
        self.break_target = end_block;
        let mut is_first_cblock = true;
        for (n, curr_cblock) in cblocks.iter().enumerate() {
            let case = &cases[n];
            if !is_first_cblock && self.get_curr_terminator().is_none() {
                self.set_curr_terminator(Terminator::Goto(*curr_cblock));
            }

            is_first_cblock = false;
            self.block = *curr_cblock;
            self.lower_stmts(&case.cons);
        }

        end_block = self.break_target;
        self.break_target = old_break;
        if self.get_curr_terminator().is_none() {
            self.set_curr_terminator(Terminator::Goto(end_block));
        }

        self.block = end_block;
    }

    #[inline]
    fn set_curr_terminator(&mut self, term: Terminator) {
        self.body.set_terminator(self.block, term);
    }

    #[inline]
    fn get_curr_terminator(&mut self) -> Option<Terminator> {
        self.body.get_terminator(self.block)
    }

    fn as_intrinsic(&self, callee: &[PropPath], first_arg: Option<&Expr>) -> Option<Intrinsic> {
        fn is_storage_read(prop: &Atom) -> bool {
            *prop == *"get" || *prop == *"getSecret" || *prop == *"query"
        }

        // `kvs` is both the named and default export of `@forge/kvs`. Legacy apps
        // read secrets through the `storage` export of `@forge/api`.
        fn is_secret_store(res: &Environment, def: DefId) -> bool {
            match res.is_imported_from(def, "@forge/kvs") {
                Some(ImportKind::Default) => true,
                Some(ImportKind::Named(name)) => *name == *"kvs",
                _ => matches!(res.is_imported_from(def, "@forge/api"),
                    Some(ImportKind::Named(name)) if *name == *"storage"),
            }
        }

        fn resolve_jira_api_type(url: &str) -> Option<IntrinsicName> {
            // Pattern matching to classify, eg: api.[asApp | asUser]().requestJira(route`/rest/api/3/myself`);
            match url {
                // JSM requests
                url if url.starts_with("/rest/servicedeskapi/") => {
                    Some(IntrinsicName::RequestJiraServiceManagement)
                }
                // Jira Software requests from https://developer.atlassian.com/cloud/jira/software/rest/intro/#introduction
                url if url.starts_with("/rest/agile/")
                    || url.starts_with("/rest/devinfo/")
                    || url.starts_with("/rest/featureflags/")
                    || url.starts_with("/rest/deployments/")
                    || url.starts_with("/rest/builds")
                    || url.starts_with("/rest/remotelinks/")
                    || url.starts_with("/rest/security/")
                    || url.starts_with("/rest/operations/")
                    || url.starts_with("/rest/devopscomponents/") =>
                {
                    Some(IntrinsicName::RequestJiraSoftware)
                }
                // Jira requests, accept Jira API v2.0 or v3.0
                url if url.starts_with("/rest/api/2/") || url.starts_with("/rest/api/3/") => {
                    Some(IntrinsicName::RequestJira)
                }
                _ => None,
            }
        }

        fn get_intrinsic(
            first_arg: Option<&Expr>,
            is_as_app: bool,
            last: &Atom,
            suspicious_remotes: &HashSet<String>,
        ) -> Option<Intrinsic> {
            let first_arg = first_arg?;

            let function_name = if *last == "requestJira" {
                // Resolve Jira API requests to either JSM/JS/Jira as all are bundled within requestJira()
                match first_arg {
                    Expr::TaggedTpl(TaggedTpl { tpl, .. }) => {
                        tpl.quasis.first().map(|elem| &elem.raw)
                    }
                    Expr::Lit(Lit::Str(str_lit)) => Some(&str_lit.value),
                    _ => None,
                }
                .and_then(|atom| resolve_jira_api_type(atom.as_ref()))
                .unwrap_or_else(|| {
                    warn!("Could not resolve Jira API type, falling back to any Jira request");
                    IntrinsicName::RequestJiraAny
                })
            } else if *last == "requestBitbucket" {
                IntrinsicName::RequestBitbucket
            } else if *last == "requestGraph" {
                IntrinsicName::RequestGraph
            } else if *last == "invokeRemote" {
                // In general we'd want to detect cases where we can statically infer which remote or set of remotes
                // is being referred to
                IntrinsicName::InvokeRemote(match first_arg {
                    Expr::Lit(Lit::Str(str_lit)) => Some(str_lit.value.to_string()),
                    _ => None,
                })
            } else {
                IntrinsicName::RequestConfluence
            };

            match classify_api_call(first_arg) {
                ApiCallKind::Unknown => {
                    if is_as_app {
                        Some(Intrinsic::ApiCall(function_name))
                    } else if let IntrinsicName::InvokeRemote(remote_name) = &function_name {
                        match remote_name {
                            Some(name) => {
                                if suspicious_remotes.contains(name) {
                                    Some(Intrinsic::ApiCall(function_name))
                                } else {
                                    Some(Intrinsic::SafeCall(function_name))
                                }
                            }
                            None => Some(Intrinsic::ApiCall(function_name)),
                        }
                    } else {
                        Some(Intrinsic::SafeCall(function_name))
                    }
                }
                ApiCallKind::CustomField => {
                    if is_as_app {
                        Some(Intrinsic::ApiCustomField)
                    } else {
                        Some(Intrinsic::SafeCall(function_name))
                    }
                }
                ApiCallKind::Fields => {
                    if is_as_app {
                        Some(Intrinsic::ApiCustomField)
                    } else {
                        Some(Intrinsic::UserFieldAccess)
                    }
                }
                ApiCallKind::Trivial => Some(Intrinsic::SafeCall(function_name)),
                ApiCallKind::Authorize => Some(Intrinsic::Authorize(function_name)),
            }
        }

        match *callee {
            [PropPath::Def(def), PropPath::Static(ref method)]
                if self.res.def_name(def) == "console"
                    && matches!(self.res.def_ref(def), DefKind::Undefined)
                    && !self.res.resolver.declared_bindings.contains(&def) =>
            {
                ConsoleMethod::from_name(method).map(Intrinsic::ConsoleLog)
            }
            [
                PropPath::Unknown((ref name, ..)),
                PropPath::Static(ref method),
            ] if *name == *"console" => ConsoleMethod::from_name(method).map(Intrinsic::ConsoleLog),
            [PropPath::Def(def), PropPath::Static(ref method)]
                if *method == *"getSecret" && is_secret_store(self.res, def) =>
            {
                Some(Intrinsic::SecretRead)
            }
            [PropPath::Unknown((ref name, ..))] if *name == *"fetch" || *name == *"forgeFetch" => {
                Some(Intrinsic::Fetch)
            }
            [PropPath::Def(def)]
                if self.res.is_undeclared_global(def)
                    && matches!(self.res.def_name(def), "fetch" | "forgeFetch") =>
            {
                // Repeated references to a global fetch may resolve to the
                // placeholder created by an earlier reference in this module.
                Some(Intrinsic::Fetch)
            }
            [
                PropPath::Expr(ref n @ Some(ref expr)),
                PropPath::Static(ref last),
            ] => {
                if self.res.is_expr_imported_from(expr, self.module).is_some_and(
                    |imp| matches!(imp, ImportKind::Named(s) if *s == *"asApp" || *s == *"asUser")) {
                        let is_as_app = self.res.is_expr_imported_from(expr, self.module).is_some_and(
                            |imp| matches!(imp, ImportKind::Named(s) if *s == *"asApp"));
                    return get_intrinsic(first_arg, is_as_app, last, self.suspicious_remotes);
                }
                None
            }
            [
                PropPath::Def(def),
                ref authn @ ..,
                PropPath::Static(ref last),
            ] if ((*last == *"requestJira"
                || *last == *"requestConfluence"
                || *last == *"requestBitbucket"
                || *last == *"requestGraph")
                && Some(&ImportKind::Default) == self.res.is_imported_from(def, "@forge/api"))
                || self.res.is_imported_from(def, "@forge/api").is_some_and(
                    |imp| matches!(imp, ImportKind::Named(s) if *s == *"asApp" || *s == *"asUser"),
                ) =>
            {
                let is_as_app = authn.first() == Some(&PropPath::MemberCall("asApp".into()));
                let is_as_app = authn.first() == Some(&PropPath::MemberCall("asApp".into()));
                get_intrinsic(first_arg, is_as_app, last, self.suspicious_remotes)
            }
            // The custom entity store reads through `storage.entity(<name>)`
            // and `kvs.entity(<name>)` before the read method.
            [
                PropPath::Def(def),
                PropPath::MemberCall(ref entity),
                PropPath::Static(ref s),
                ..,
            ] if *entity == *"entity" && *s == *"getSecret" && is_secret_store(self.res, def) => {
                Some(Intrinsic::SecretRead)
            }
            [
                PropPath::Def(def),
                PropPath::MemberCall(ref entity),
                PropPath::Static(ref s),
                ..,
            ] if *entity == *"entity" && is_storage_read(s) && is_secret_store(self.res, def) => {
                Some(Intrinsic::StorageRead)
            }
            [PropPath::Def(def), PropPath::Static(ref s), ..] if is_storage_read(s) => {
                if let Some(api) = self.res.is_imported_from(def, "@forge/api") {
                    match api {
                        ImportKind::Named(name) if *name == *"storage" => {
                            Some(Intrinsic::StorageRead)
                        }
                        _ => None,
                    }
                } else if let Some(kvs) = self.res.is_imported_from(def, "@forge/kvs") {
                    match kvs {
                        ImportKind::Named(name) if *name == *"kvs" => Some(Intrinsic::StorageRead),
                        _ => None,
                    }
                } else {
                    None
                }
            }
            [PropPath::Def(def), PropPath::Static(ref method), ..]
            | [PropPath::Def(def), PropPath::MemberCall(ref method), ..]
                if (*method == *"fetch" || *method == *"forgeFetch")
                    && self
                        .res
                        .is_imported_from(def, "@forge/api")
                        .is_some_and(|imp| {
                            matches!(imp, ImportKind::Default | ImportKind::Star)
                        }) =>
            {
                Some(Intrinsic::Fetch)
            }
            // Double lookup? Really?
            [PropPath::Def(def), ..] if self.res.is_imported_from(def, "@forge/api").is_some() => {
                if let Some(ImportKind::Named(name)) = self.res.is_imported_from(def, "@forge/api")
                {
                    if *name == *"authorize" {
                        return Some(Intrinsic::Authorize(IntrinsicName::Other));
                    } else if *name == *"fetch" || *name == *"forgeFetch" {
                        return Some(Intrinsic::Fetch);
                    } else if *name == *"requestJira"
                        || *name == *"requestConfluence"
                        || *name == *"requestBitbucket"
                        || *name == *"invokeRemote"
                    {
                        let method_name: Atom = name.clone();
                        return get_intrinsic(
                            first_arg,
                            false,
                            &method_name,
                            self.suspicious_remotes,
                        );
                    }
                }
                None
            }
            // Direct calls to requestJira/requestConfluence/requestBitbucket imported from @forge/bridge
            // e.g. import { requestJira } from '@forge/bridge'; requestJira(route`/rest/api/3/issue`, opts)
            [PropPath::Def(def), ..]
                if self.res.is_imported_from(def, "@forge/bridge").is_some() =>
            {
                if let Some(ImportKind::Named(name)) =
                    self.res.is_imported_from(def, "@forge/bridge")
                    && (*name == *"requestJira"
                        || *name == *"requestConfluence"
                        || *name == *"requestBitbucket")
                {
                    let method_name: Atom = name.clone();
                    return get_intrinsic(first_arg, false, &method_name, self.suspicious_remotes);
                }
                None
            }
            //[PropPath::Def(def), PropPath::Static(a), PropPath::Static(b)]
            // 1. Star, identifier, method
            [
                PropPath::Def(def),
                PropPath::Static(ref identifier),
                PropPath::Static(ref method),
            ] => {
                // case where function requires object to be invoked first
                // example: import * as cryptoJS from 'crypto-js';
                // var aes = cryptoJS.AES.encrypt('Secret message', 'secret password');
                let (package_name, import_kind) = self.res.as_foreign_import(def)?;
                let package_found = self.secret_packages.iter().find(|&package_data| {
                    if let Some(package_method) = &package_data.method {
                        package_name == package_data.package_name
                            && import_kind == ImportKind::Star
                            && identifier == &package_data.identifier
                            && *method == *package_method
                    } else {
                        false
                    }
                });

                package_found.map(|package| Intrinsic::SecretFunction(package.clone()))
            }
            // [Def, Static]
            // [PropPath::Def(def), PropPath::Static(atom)]
            // 1. Star, identifier (NO METHOD)
            // 2. Named/Default => import kind matches idenntifier and static(atom) matches method
            [PropPath::Def(def), PropPath::Static(ref method_name)] => {
                let (package_name, import_kind) = self.res.as_foreign_import(def)?;
                // Star imports that don't have any object call to invoke function
                // import * as atlassian_jwt from "atlassian-jwt";
                // atlassian_jwt.encode(blah, blah);
                if import_kind == ImportKind::Star {
                    let package_found = self.secret_packages.iter().find(|&package_data| {
                        package_name == package_data.package_name
                            && *method_name == package_data.identifier
                            && package_data.method.is_none()
                    });
                    package_found.map(|package| Intrinsic::SecretFunction(package.clone()))
                } else {
                    // Named or default imports that
                    // import AES from "crypto-js";
                    // import {AES} from "crypto-js"
                    // Aes.encrypt(blah, blah);
                    let package_found = self.secret_packages.iter().find(|&package_data| {
                        if let Some(method) = &package_data.method {
                            package_name == package_data.package_name
                                && import_kind == *package_data.identifier
                                && *method_name == *method
                        } else {
                            package_name == package_data.package_name
                                && *method_name == *package_data.identifier
                                && import_kind == ImportKind::Default
                        }
                    });
                    package_found.map(|package| Intrinsic::SecretFunction(package.clone()))
                }
            }
            // [Def, .., Static] star
            // [Def, .., Static] named/default
            // [PropPath::Def(def)]
            // 1. Named/Default => package matches imported from and ident is the same, (NO METHOD)
            [PropPath::Def(def)] => {
                let (package_name, import_kind) = self.res.as_foreign_import(def)?;
                let package = self.secret_packages.iter().find(|&package_data| {
                    *package_name == *package_data.package_name
                        && import_kind == *package_data.identifier
                        && package_data.method.is_none()
                });
                package.cloned().map(Intrinsic::SecretFunction)
            }

            // graphqlGateway's compass
            // import graphqlGateway from "@atlassian/forge-graphql";
            // const { errors, data} = await graphqlGateway.compass.asApp().getComponent({ componentId });
            // [PropPath::Def(def), PropPath::Static(ref compass), ref auth
            [
                PropPath::Def(def),
                PropPath::Static(ref compass),
                PropPath::MemberCall(ref authn),
                PropPath::Static(ref function_name),
            ] if *compass == *"compass"
                && Some(&ImportKind::Default)
                    == self.res.is_imported_from(def, "@atlassian/forge-graphql") =>
            {
                match authn.as_str() {
                    "asApp" => Some(Intrinsic::ApiCall(IntrinsicName::RequestCompass(
                        function_name.to_string(),
                    ))),
                    "asUser" => Some(Intrinsic::SafeCall(IntrinsicName::RequestCompass(
                        function_name.to_string(),
                    ))),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Sets the current block to `block` and returns the previous block.
    #[inline]
    fn goto_block(&mut self, block: BasicBlockId) -> BasicBlockId {
        if self.get_curr_terminator().is_none() {
            self.set_curr_terminator(Terminator::Goto(block));
        }
        mem::replace(&mut self.block, block)
    }

    #[inline]
    fn push_curr_inst(&mut self, inst: Inst) {
        self.body.push_inst(self.block, inst);
    }

    fn lower_member(&mut self, obj: &Expr, prop: &MemberProp) -> Operand {
        if obj.as_ident().is_some_and(|ident| *ident.sym == *"process") && eq_prop_name(prop, "env")
        {
            // FIXME: Store the exact environment variable in the IR and don't create duplicate IR instructions.
            self.push_curr_inst(Inst::Expr(Rvalue::Intrinsic(
                Intrinsic::EnvRead,
                smallvec![],
            )));
        }

        let obj = self.lower_expr(obj, None);
        let Operand::Var(mut var) = obj else {
            // FIXME: handle literals
            return obj;
        };
        match prop {
            MemberProp::Ident(IdentName { sym: name, .. })
            | MemberProp::PrivateName(PrivateName { name, .. }) => {
                let id = name.trim_start();
                var.projections.push(Projection::Known(id.into()));
            }
            MemberProp::Computed(ComputedPropName { expr, .. }) => {
                let opnd = self.lower_expr(expr, None);
                var.projections
                    .push(self.body.resolve_prop(self.block, opnd));
            }
        }
        Operand::Var(var)
    }

    fn bind_pats_helper(&mut self, n: &Pat, rhs: Variable) {
        match n {
            Pat::Ident(BindingIdent { id, .. }) => {
                let id = id.to_id();
                let def = self.res.get_or_insert_sym(id, self.module);
                let var = self.body.get_or_insert_global(def);
                self.push_curr_inst(Inst::Assign(
                    Variable::new(var),
                    Rvalue::Read(Operand::Var(rhs)),
                ));
            }
            Pat::Array(ArrayPat { elems, .. }) => {
                for (i, elem) in elems.iter().enumerate() {
                    if let Some(elem) = elem {
                        let prop = Projection::Known(i.to_string().into());
                        let mut var = rhs.clone();
                        var.projections.push(prop);
                        self.bind_pats_helper(elem, var);
                    }
                }
            }
            Pat::Rest(RestPat { arg, .. }) => self.bind_pats_helper(arg, rhs),
            Pat::Object(obj) => {
                for prop in &obj.props {
                    let mut rhs = rhs.clone();
                    match prop {
                        ObjectPatProp::KeyValue(KeyValuePatProp { key, value }) => match key {
                            PropName::Ident(IdentName { sym: prop, .. })
                            | PropName::Str(Str { value: prop, .. }) => {
                                let prop = Projection::Known(prop.clone());
                                rhs.projections.push(prop);
                                self.bind_pats_helper(value, rhs);
                            }
                            PropName::Num(Number { value: num, .. }) => {
                                // FIXME: derive Eq and Hash for Projection so we can use floats
                                // (Yes, I know ^ is cringe, but it matches JS semantics)
                                let prop = Projection::Known(num.to_string().into());
                                rhs.projections.push(prop);
                                self.bind_pats_helper(value, rhs);
                            }
                            PropName::Computed(ComputedPropName { expr, .. }) => {
                                let opnd = self.lower_expr(expr, None);
                                let proj = self.body.resolve_prop(self.block, opnd);
                                rhs.projections.push(proj);
                                self.bind_pats_helper(value, rhs);
                            }
                            PropName::BigInt(bigint) => {
                                let proj = Projection::Known(bigint.value.to_string().into());
                                rhs.projections.push(proj);
                                self.bind_pats_helper(value, rhs);
                            }
                        },
                        ObjectPatProp::Assign(AssignPatProp { key, value, .. }) => {
                            let id = key.to_id();
                            rhs.projections.push(Projection::Known(id.0.clone()));
                            let def = self.res.get_or_insert_sym(id, self.module);
                            let var = self.body.get_or_insert_global(def);
                            self.push_curr_inst(Inst::Assign(
                                Variable::new(var),
                                Rvalue::Read(Operand::Var(rhs)),
                            ));
                        }
                        ObjectPatProp::Rest(rest) => self.bind_pats_helper(&rest.arg, rhs),
                    }
                }
            }
            Pat::Assign(AssignPat { left, right, .. }) => self.bind_pats_helper(left, rhs),
            Pat::Invalid(_) => {}
            Pat::Expr(_) => {}
        }
    }

    fn lower_jsx_member(&mut self, n: &JSXMemberExpr) -> Operand {
        let mut var = match &n.obj {
            JSXObject::JSXMemberExpr(obj) => self.lower_jsx_member(obj),
            JSXObject::Ident(ident) => self.lower_ident(ident),
        };
        if let Operand::Var(var) = &mut var {
            var.projections.push(Projection::Known(n.prop.sym.clone()));
        }
        var
    }

    fn resolve_class_prop(&self, ident: &Ident) -> Option<&Class> {
        if let Some(defid) = self.res.sym_to_id(ident.to_id(), self.module)
            && let Some(potential_class) = self.body.class_instantiations.get(&defid)
            && let Some(DefKind::Class(class_id)) = self.res.defs.defs.get(*potential_class)
        {
            return self.res.defs.classes.get(*class_id);
        }
        None
    }

    fn get_operand_for_call(&mut self, expr: &Expr) -> Operand {
        if let Expr::Ident(ident) = expr
            && let Some(DefKind::Class(class)) = self.res.sym_to_def(ident.to_id(), self.module)
        {
            let id = ident.to_id();
            if let Some((_, def_constructor)) = class
                .pub_members
                .iter()
                .find(|(name, defid)| name == "constructor")
            {
                let var = self.body.get_or_insert_global(*def_constructor);
                return Operand::with_var(var);
            }
        }
        if let Expr::Member(MemberExpr { obj, prop, .. }) = expr
            && let Expr::Ident(ident) = &**obj
            && let Some(class) = self.resolve_class_prop(ident)
            && let MemberProp::Ident(ident) = prop
            && let Some((_, def_constructor)) = class
                .pub_members
                .iter()
                .find(|(name, defid)| name == &ident.sym)
        {
            let var = self.body.get_or_insert_global(*def_constructor);
            return Operand::with_var(var);
        }
        self.lower_expr(expr, None)
    }

    fn lower_call(&mut self, callee: CalleeRef<'_>, args: &[ExprOrSpread], span: Span) -> Operand {
        // Model fulfillment as a call with the resolved value. Inlining the
        // callback's statements discarded its parameter and confused callback
        // returns with returns from the enclosing function.
        if let CalleeRef::Expr(Expr::Member(MemberExpr {
            obj,
            prop: MemberProp::Ident(method),
            ..
        })) = callee
            && method.sym == "then"
            && let [
                ExprOrSpread {
                    expr: callback,
                    spread: None,
                },
            ] = args
        {
            let value = self.lower_expr(obj, None);
            let callback_operand = match &**callback {
                Expr::Arrow(arrow) => self.lower_callback(&arrow.params, &arrow.body),
                Expr::Fn(function) if function.function.body.is_some() => {
                    let params = function
                        .function
                        .params
                        .iter()
                        .map(|param| param.pat.clone())
                        .collect::<Vec<_>>();
                    let body = BlockStmtOrExpr::BlockStmt(function.function.body.clone().unwrap());
                    self.lower_callback(&params, &body)
                }
                _ => self.get_operand_for_call(callback),
            };
            let props = normalize_callee_expr(callback.as_ref().into(), self.res, self.module);
            let args = smallvec::smallvec![value];
            let call = if let Some(intrinsic) = self.as_intrinsic(&props, None) {
                Rvalue::Intrinsic(intrinsic, args)
            } else {
                Rvalue::Call(callback_operand, args)
            };
            return Operand::with_var(self.body.push_tmp(self.block, call, None));
        }
        let props = normalize_callee_expr(callee, self.res, self.module);
        if let Some(&PropPath::Def(id)) = props.first()
            && (self.res.is_imported_from(id, "@forge/ui").is_some_and(|imp| matches!(imp, ImportKind::Named(s) if *s == *"useState" || *s == *"useEffect")) || calls_method(callee, "then")
                || calls_method(callee, "map")
                || calls_method(callee, "foreach")
                || calls_method(callee, "filter")
                || calls_method(callee, "catch"))
                && let [ExprOrSpread { expr, .. }] = args {
                    if let CalleeRef::Expr(Expr::Member(mem)) = callee
                        && let Expr::Call(inner_call) = &*mem.obj
                    {
                        let inner_callee = inner_call
                            .callee
                            .as_expr()
                            .map_or(CalleeRef::Import, |e| CalleeRef::Expr(e));
                        self.lower_call(inner_callee, &inner_call.args, inner_call.span);
                    }
                    match &**expr {
                        Expr::Arrow(ArrowExpr { body, .. }) => match &**body {
                            BlockStmtOrExpr::BlockStmt(stmt) => {
                                self.lower_stmts(&stmt.stmts);
                                return Operand::UNDEF;
                            }
                            BlockStmtOrExpr::Expr(expr) => {
                                return self.lower_expr(expr, None);
                            }
                        },
                        Expr::Fn(FnExpr { ident: _, function }) => {
                            if let Some(body) = &function.body {
                                self.lower_stmts(&body.stmts);

                                return Operand::UNDEF;
                            }
                        }
                        _ => {}
                    }
                }
        let lowered_args = args
            .iter()
            .enumerate()
            .map(|(i, arg)| {
                let defid =
                    self.res
                        .add_anonymous(format!("{i}argument"), AnonType::Unknown, self.module);
                self.lower_expr(&arg.expr, Some(defid))
            })
            .collect();

        let callee = match callee {
            CalleeRef::Super => Operand::Var(Variable::SUPER),
            CalleeRef::Import => Operand::UNDEF,
            CalleeRef::Expr(expr) => self.get_operand_for_call(expr),
        };
        let first_arg = args.first().map(|expr| &*expr.expr);
        let intrinsic = self.as_intrinsic(&props, first_arg);
        let call = match intrinsic {
            Some(int) => Rvalue::Intrinsic(int, lowered_args),
            None => Rvalue::Call(callee, lowered_args),
        };
        let root = props.iter().find_map(|part| match part {
            PropPath::Def(def) => Some(*def),
            _ => None,
        });
        let facts = CallFacts {
            recovered_import: Default::default(),
            import: root.and_then(|def| self.res.as_foreign_import(def)),
            root,
            path: props
                .into_iter()
                .map(|part| match part {
                    PropPath::Def(def) => CallPathPart::Binding(def),
                    PropPath::Static(name) => CallPathPart::Property(name),
                    PropPath::MemberCall(name) => CallPathPart::MemberCall(name),
                    PropPath::Unknown(id) => CallPathPart::Unresolved(id),
                    PropPath::Computed(id) => CallPathPart::Computed(id),
                    PropPath::Private(id) => CallPathPart::Private(id),
                    PropPath::Expr(_) => CallPathPart::Expression,
                    PropPath::This => CallPathPart::This,
                    PropPath::Super => CallPathPart::Super,
                })
                .collect(),
        };
        let location = Location::new(
            self.block,
            self.body.blockbuilders[self.block].insts.len() as u32,
        );
        self.body.set_call_facts(location, facts);
        let res = self.body.push_tmp_spanned(self.block, call, None, span);
        Operand::with_var(res)
    }

    fn lower_callback(&mut self, params: &[Pat], body: &BlockStmtOrExpr) -> Operand {
        let owner = self
            .res
            .add_anonymous("__FULFILLMENT", AnonType::Closure, self.module);
        let mut args = ArgDefiner {
            res: self.res,
            module: self.module,
            func: owner,
            body: Body::with_owner(owner),
            current_arg: Variable::default(),
        };
        args.visit_pats(params);
        let mut locals = LocalDefiner {
            res: args.res,
            module: self.module,
            func: owner,
            body: args.body,
        };
        body.visit_with(&mut locals);
        let mut analyzer = FunctionAnalyzer::new(
            locals.res,
            self.module,
            owner,
            self.secret_packages,
            locals.body,
            self.suspicious_remotes,
        );
        match body {
            BlockStmtOrExpr::BlockStmt(body) => analyzer.lower_stmts(&body.stmts),
            BlockStmtOrExpr::Expr(expr) => {
                let value = analyzer.lower_expr(expr, None);
                analyzer.push_curr_inst(Inst::Assign(RETURN_VAR, Rvalue::Read(value)));
            }
        }
        for bb in analyzer.body.iter_block_keys().collect::<Vec<_>>() {
            if !analyzer.body.block(bb).set_term_called {
                analyzer.body.set_terminator(bb, Terminator::Ret);
            }
        }
        *analyzer.res.def_mut(owner).expect_body() = analyzer.body;
        Operand::with_var(self.body.get_or_insert_global(owner))
    }

    fn bind_pats(&mut self, n: &Pat, val: Rvalue) {
        match n {
            Pat::Ident(BindingIdent { id, .. }) => {
                let id = id.to_id();
                let def = self.res.get_or_insert_sym(id, self.module);
                let var = self.body.get_or_insert_global(def);
                self.push_curr_inst(Inst::Assign(Variable::new(var), val));
            }
            Pat::Array(ArrayPat { elems, .. }) => {
                let lval = self.body.push_tmp(self.block, val, None);
                self.bind_pats_helper(n, Variable::new(lval));
            }
            Pat::Rest(RestPat { arg, .. }) => self.bind_pats(arg, val),
            Pat::Object(ObjectPat { props, .. }) => {
                let lval = self.body.push_tmp(self.block, val, None);
                self.bind_pats_helper(n, Variable::new(lval));
            }
            Pat::Assign(AssignPat { left, right, .. }) => {
                // TODO: handle default
                self.bind_pats(left, val);
            }
            Pat::Invalid(_) => {}
            Pat::Expr(expr) => {
                let opnd = self.lower_expr(expr, None);
                self.body.coerce_to_lval(self.block, opnd, None);
            }
        }
    }

    fn lower_tpl(&mut self, n: &Tpl) -> Template {
        let exprs = n
            .exprs
            .iter()
            .map(|expr| self.lower_expr(expr, None))
            .collect::<Vec<_>>();
        let quasis = n
            .quasis
            .iter()
            .map(|quasi| quasi.raw.clone())
            .collect::<Vec<_>>();
        Template {
            exprs,
            quasis,
            ..Default::default()
        }
    }

    fn lower_jsx_attr(&mut self, n: &JSXElement) {
        n.opening.attrs.iter().for_each(|attr| match attr {
            JSXAttrOrSpread::JSXAttr(jsx_attr) => {
                if let JSXAttrName::Ident(ident_value) = &jsx_attr.name
                    && let Some(JSXAttrValue::JSXExprContainer(jsx_expr)) = &jsx_attr.value
                {
                    self.lower_jsx_handler(jsx_expr, &ident_value.clone().into());
                }
            }
            JSXAttrOrSpread::SpreadElement(_) => {}
        });
    }

    fn lower_jsx_handler(&mut self, n: &JSXExprContainer, ident_value: &Ident) {
        if let JSXExpr::Expr(expr) = &n.expr {
            // FIXME: Add entry point for the functions that are called as part of the handlers
            self.lower_expr(expr, None);
            match &**expr {
                // JSX handler names should start with "on[A-Z]"
                _ if !matches!(ident_value.sym.as_bytes(), [b'o', b'n', b'A'..=b'Z', ..]) => {}
                Expr::Arrow(arrow_expr) => {
                    if let BlockStmtOrExpr::Expr(expr) = &*arrow_expr.body {
                        self.lower_expr(expr, None);
                    }
                }
                Expr::Ident(ident) => {
                    let defid = self.res.sym_to_id(ident.to_id(), self.module);
                    let varid = self.body.get_or_insert_global(defid.unwrap());
                    self.body.push_tmp(
                        self.block,
                        Rvalue::Call(Operand::Var(Variable::from(varid)), SmallVec::default()),
                        None,
                    );
                }
                _ => {}
            }
        }
    }

    fn lower_jsx_child(&mut self, n: &JSXElementChild) -> Operand {
        match n {
            JSXElementChild::JSXText(JSXText { value, .. }) => {
                Operand::Lit(Literal::Str(value.clone()))
            }
            JSXElementChild::JSXExprContainer(JSXExprContainer { expr, .. }) => match expr {
                JSXExpr::JSXEmptyExpr(_) => Operand::UNDEF,
                JSXExpr::Expr(expr) => self.lower_expr(expr, None),
            },
            JSXElementChild::JSXSpreadChild(JSXSpreadChild { expr, .. }) => {
                self.lower_expr(expr, None)
            }
            JSXElementChild::JSXElement(elem) => {
                self.lower_jsx_attr(elem);
                self.lower_jsx_elem(elem)
            }
            JSXElementChild::JSXFragment(JSXFragment { children, .. }) => {
                for child in children {
                    self.lower_jsx_child(child);
                }
                Operand::UNDEF
            }
        }
    }

    fn lower_ident(&mut self, ident: &Ident) -> Operand {
        let id = ident.to_id();
        let Some(def) = self.res.sym_to_id(id.clone(), self.module) else {
            warn!("unknown symbol: {}", id.0);
            return Literal::Undef.into();
        };
        let var = self.body.get_or_insert_global(def);
        Operand::with_var(var)
    }

    fn lower_jsx_elem(&mut self, n: &JSXElement) -> Operand {
        let args = n
            .children
            .iter()
            .map(|child| self.lower_jsx_child(child))
            .collect();

        self.lower_jsx_attr(n);

        let callee = match &n.opening.name {
            JSXElementName::Ident(ident) => {
                let id = ident.to_id();
                let Some(def) = self.res.sym_to_id(id.clone(), self.module) else {
                    warn!("unknown symbol: {}", id.0);
                    return Literal::Undef.into();
                };
                let var = self.body.get_or_insert_global(def);
                Operand::with_var(var)
            }
            JSXElementName::JSXMemberExpr(mem) => self.lower_jsx_member(mem),
            JSXElementName::JSXNamespacedName(JSXNamespacedName { ns, name, .. }) => {
                let ns = ns.sym.to_id();
                let Some(def) = self.res.sym_to_id(ns.clone(), self.module) else {
                    warn!("unknown symbol: {}", ns.0);
                    return Literal::Undef.into();
                };
                let var = self.body.get_or_insert_global(def);
                let mut var = Variable::new(var);
                var.projections.push(Projection::Known(name.sym.clone()));
                Operand::Var(var)
            }
        };
        let call = Rvalue::Call(callee, args);
        Operand::with_var(self.body.push_tmp(self.block, call, None))
    }

    // TODO: This can probably be made into a trait
    fn lower_expr(&mut self, n: &Expr, parent: Option<DefId>) -> Operand {
        match n {
            Expr::This(_) => Operand::Var(Variable::THIS),
            Expr::Array(ArrayLit { elems, .. }) => {
                // Keep array contents in the IR, just like object properties.
                // Discarding the aggregate loses dataflow into logging/calls.
                let def = self
                    .res
                    .add_anonymous("__ARRAY", AnonType::Obj, self.module);
                let id = self.body.add_var(VarKind::LocalDef(def));
                for (index, elem) in elems.iter().enumerate() {
                    if let Some(elem) = elem {
                        let value = self.lower_expr(&elem.expr, None);
                        let mut var = Variable::new(id);
                        var.projections
                            .push(Projection::Known(index.to_string().into()));
                        self.push_curr_inst(Inst::Assign(var, Rvalue::Read(value)));
                    }
                }
                Operand::with_var(id)
            }
            Expr::Object(ObjectLit { span, props }) => {
                let def_id = self
                    .res
                    .add_anonymous("__UNKNOWN", AnonType::Obj, self.module);
                let class_var_id = self.body.add_var(VarKind::LocalDef(def_id));
                if props.iter().any(|prop| {
                    !matches!(prop,
                        PropOrSpread::Prop(prop) if matches!(&**prop,
                            Prop::Shorthand(_) | Prop::KeyValue(KeyValueProp {
                                key: PropName::Ident(_) | PropName::Str(_), ..
                            })
                        )
                    )
                }) {
                    self.res.opaque_import_objects.insert(def_id);
                }
                if let DefKind::GlobalObj(class_id) = self.res.defs.defs[def_id] {
                    self.res.defs.classes[class_id].coerces_to_default_tag =
                        coerces_to_default_tag_lit(&ObjectLit {
                            span: *span,
                            props: props.clone(),
                        });
                    props.iter().for_each(|prop_or_spread| {
                        let mut var = Variable::new(class_var_id);
                        match prop_or_spread {
                            PropOrSpread::Prop(prop) => match &**prop {
                                Prop::Shorthand(ident) => {
                                    let id = ident.to_id();
                                    let new_def =
                                        self.res.get_or_insert_sym(id.clone(), self.module);
                                    let var_id = self.body.get_or_insert_global(new_def);
                                    var.projections.push(Projection::Known(ident.sym.clone()));
                                    self.res
                                        .def_mut(def_id)
                                        .expect_class()
                                        .pub_members
                                        .push((id.0, new_def));
                                    self.body.push_inst(
                                        self.block,
                                        Inst::Assign(var, Rvalue::Read(Operand::with_var(var_id))),
                                    );
                                }
                                Prop::KeyValue(KeyValueProp { key, value }) => {
                                    let lowered_value = self.lower_expr(value, None);
                                    let lowered_var = self.body.coerce_to_lval(
                                        self.block,
                                        lowered_value.clone(),
                                        None,
                                    );

                                    let rval = Rvalue::Read(lowered_value);
                                    if let Base::Var(var_id) = lowered_var.base {
                                        match key {
                                            PropName::Str(str) => {
                                                let def_id_prop = self.res.add_anonymous(
                                                    str.value.clone(),
                                                    AnonType::Unknown,
                                                    self.module,
                                                );
                                                let cls = self.res.def_mut(def_id).expect_class();
                                                cls.pub_members
                                                    .push((key.as_symbol().unwrap(), def_id_prop));
                                                var.projections
                                                    .push(Projection::Known(str.value.clone()));
                                            }
                                            PropName::Ident(ident) => {
                                                let def_id_prop = self.res.get_or_insert_sym(
                                                    ident.sym.to_id(),
                                                    self.module,
                                                );
                                                let cls = self.res.def_mut(def_id).expect_class();
                                                cls.pub_members
                                                    .push((key.as_symbol().unwrap(), def_id_prop));
                                                var.projections
                                                    .push(Projection::Known(ident.sym.clone()));
                                            }
                                            _ => {}
                                        }
                                        self.body.push_inst(self.block, Inst::Assign(var, rval));
                                    }
                                }
                                _ => {}
                            },
                            PropOrSpread::Spread(spread) => {}
                        }
                    })
                }
                Operand::Var(Variable::new(class_var_id))
            }
            Expr::Fn(_) => Operand::UNDEF,
            Expr::Unary(UnaryExpr { op, arg, .. }) => {
                let arg = self.lower_expr(arg, None);
                let tmp = self
                    .body
                    .push_tmp(self.block, Rvalue::Unary(op.into(), arg), None);
                Operand::with_var(tmp)
            }

            Expr::Update(UpdateExpr {
                op, prefix, arg, ..
            }) => {
                // FIXME: Handle op
                self.lower_expr(arg, None)
            }
            Expr::Bin(BinExpr {
                op, left, right, ..
            }) => {
                let left = self.lower_expr(left, None);
                let right = self.lower_expr(right, None);

                let tmp = self
                    .body
                    .push_tmp(self.block, Rvalue::Bin(op.into(), left, right), None);
                Operand::with_var(tmp)
            }

            Expr::SuperProp(SuperPropExpr { obj, prop, .. }) => {
                let mut super_var = Variable::SUPER;
                match prop {
                    SuperProp::Ident(id) => {
                        let id = id.sym.to_id().0;
                        super_var.projections.push(Projection::Known(id));
                    }
                    SuperProp::Computed(ComputedPropName { expr, .. }) => {
                        let opnd = self.lower_expr(expr, None);
                        let prop = self.body.resolve_prop(self.block, opnd);
                        super_var.projections.push(prop);
                    }
                }
                Operand::Var(super_var)
            }
            Expr::Assign(AssignExpr {
                op, left, right, ..
            }) => {
                let rhs = self.lower_expr(right, None);
                match left {
                    AssignTarget::Pat(pat) => {
                        self.bind_pats(&pat.clone().into(), Rvalue::Read(rhs.clone()));
                    }
                    AssignTarget::Simple(expr) => match expr {
                        SimpleAssignTarget::Ident(BindingIdent { id, .. }) => {
                            let lval = self.lower_ident(id);
                            let lval = self.body.coerce_to_lval(self.block, lval, None);
                            self.push_curr_inst(Inst::Assign(lval, Rvalue::Read(rhs.clone())));
                        }
                        SimpleAssignTarget::Member(MemberExpr { obj, prop, .. }) => {
                            let lval = self.lower_member(obj, prop);
                            let lval = self.body.coerce_to_lval(self.block, lval, None);
                            self.push_curr_inst(Inst::Assign(lval, Rvalue::Read(rhs.clone())));
                        }
                        SimpleAssignTarget::SuperProp(_) => {
                            // FIXME: handle super assignees
                        }
                        SimpleAssignTarget::Paren(ParenExpr { expr, .. }) => {
                            let lval = self.lower_expr(expr, None);
                            let lval = self.body.coerce_to_lval(self.block, lval, None);
                            self.push_curr_inst(Inst::Assign(lval, Rvalue::Read(rhs.clone())));
                        }
                        SimpleAssignTarget::OptChain(OptChainExpr { optional, base, .. }) => {
                            match &**base {
                                OptChainBase::Call(OptCall {
                                    callee, args, span, ..
                                }) => {
                                    let callee =
                                        self.lower_call(callee.as_ref().into(), args, *span);
                                    let lval = self.body.coerce_to_lval(self.block, callee, None);
                                    self.push_curr_inst(Inst::Assign(
                                        lval,
                                        Rvalue::Read(rhs.clone()),
                                    ));
                                }
                                OptChainBase::Member(MemberExpr { obj, prop, .. }) => {
                                    let lval = self.lower_member(obj, prop);
                                    let lval = self.body.coerce_to_lval(self.block, lval, None);
                                    self.push_curr_inst(Inst::Assign(
                                        lval,
                                        Rvalue::Read(rhs.clone()),
                                    ));
                                }
                            }
                        }
                        SimpleAssignTarget::TsAs(_)
                        | SimpleAssignTarget::TsSatisfies(_)
                        | SimpleAssignTarget::TsNonNull(_)
                        | SimpleAssignTarget::TsTypeAssertion(_)
                        | SimpleAssignTarget::TsInstantiation(_)
                        | SimpleAssignTarget::Invalid(_) => {}
                    },
                };
                rhs
            }
            Expr::Member(MemberExpr { obj, prop, .. }) => self.lower_member(obj, prop),
            Expr::Cond(CondExpr {
                test, cons, alt, ..
            }) => {
                let cond = self.lower_expr(test, None);
                let curr = self.block;
                let _: [_; 3] = self.body.new_blocks();
                let rest = self.body.new_blockbuilder();
                let cons_block = self.body.new_blockbuilder();
                let alt_block = self.body.new_blockbuilder();
                self.set_curr_terminator(Terminator::If {
                    // TODO: COME BACK TO?
                    cond,
                    cons: cons_block,
                    alt: alt_block,
                });
                self.block = cons_block;
                let cons = self.lower_expr(cons, None);
                let cons_phi = self.body.push_tmp(self.block, Rvalue::Read(cons), None);

                self.set_curr_terminator(Terminator::Goto(rest));
                self.block = alt_block;
                let alt = self.lower_expr(alt, None);
                let alt_phi = self.body.push_tmp(self.block, Rvalue::Read(alt), None);
                self.set_curr_terminator(Terminator::Goto(rest));
                self.block = rest;
                let phi = self.body.push_tmp(
                    self.block,
                    Rvalue::Phi(vec![(cons_phi, cons_block), (alt_phi, alt_block)]),
                    None,
                );
                Operand::with_var(phi)
            }

            Expr::Call(CallExpr {
                callee, args, span, ..
            }) => self.lower_call(callee.into(), args, *span),
            // `new` is lowered through `lower_call`, so a constructed value
            // keeps its callee binding and its arguments in the IR.
            Expr::New(NewExpr {
                callee, args, span, ..
            }) => self.lower_call(
                CalleeRef::Expr(callee),
                args.as_deref().unwrap_or_default(),
                *span,
            ),
            Expr::Seq(SeqExpr { exprs, .. }) => {
                if let Some((last, rest)) = exprs.split_last() {
                    for expr in rest {
                        let opnd = self.lower_expr(expr, None);
                        self.body.push_expr(self.block, Rvalue::Read(opnd));
                    }
                    self.lower_expr(last, None)
                } else {
                    Literal::Undef.into()
                }
            }
            Expr::Ident(id) => {
                let id = id.to_id();
                // Preserve unresolved globals as named references so policies
                // can classify builtins such as Boolean during call analysis.
                let def = self.res.get_or_insert_sym(id, self.module);
                let var = self.body.get_or_insert_global(def);
                Operand::with_var(var)
            }
            Expr::Lit(lit) => lit.clone().into(),
            Expr::Tpl(tpl) => {
                let tpl = self.lower_tpl(tpl);
                Operand::with_var(
                    self.body
                        .push_tmp(self.block, Rvalue::Template(tpl), parent),
                )
            }
            Expr::TaggedTpl(TaggedTpl { tag, tpl, .. }) => {
                let tag = Some(self.lower_expr(tag, parent));
                let tpl = Template {
                    tag,
                    ..self.lower_tpl(tpl)
                };
                Operand::with_var(
                    self.body
                        .push_tmp(self.block, Rvalue::Template(tpl), parent),
                )
            }
            Expr::Arrow(_) => Operand::UNDEF,
            Expr::Class(_) => Operand::UNDEF,
            Expr::Yield(YieldExpr { arg, .. }) => arg
                .as_deref()
                .map_or(Operand::UNDEF, |expr| self.lower_expr(expr, None)),
            Expr::MetaProp(_) => Operand::UNDEF,
            Expr::Await(AwaitExpr { arg, .. }) => self.lower_expr(arg, None),
            Expr::Paren(ParenExpr { expr, .. }) => self.lower_expr(expr, None),
            Expr::JSXMember(mem) => self.lower_jsx_member(mem),
            Expr::JSXNamespacedName(JSXNamespacedName { ns, name, .. }) => {
                let mut ident = self.lower_ident(&ns.clone().into());
                if let Operand::Var(var) = &mut ident {
                    var.projections.push(Projection::Known(name.sym.clone()));
                }
                ident
            }
            Expr::JSXEmpty(_) => Operand::UNDEF,
            Expr::JSXElement(elem) => self.lower_jsx_elem(elem),
            Expr::JSXFragment(JSXFragment {
                opening,
                children,
                closing,
                ..
            }) => {
                for child in children {
                    self.lower_jsx_child(child);
                }
                Operand::UNDEF
            }
            Expr::TsTypeAssertion(TsTypeAssertion { expr, .. })
            | Expr::TsConstAssertion(TsConstAssertion { expr, .. })
            | Expr::TsNonNull(TsNonNullExpr { expr, .. })
            | Expr::TsAs(TsAsExpr { expr, .. })
            | Expr::TsInstantiation(TsInstantiation { expr, .. })
            | Expr::TsSatisfies(TsSatisfiesExpr { expr, .. }) => self.lower_expr(expr, None),
            Expr::PrivateName(PrivateName { name, .. }) => todo!(),
            Expr::OptChain(OptChainExpr { base, .. }) => match &**base {
                OptChainBase::Call(OptCall {
                    callee, args, span, ..
                }) => self.lower_call(callee.as_ref().into(), args, *span),
                OptChainBase::Member(MemberExpr { obj, prop, .. }) => {
                    // TODO: create separate basic blocks
                    self.lower_member(obj, prop)
                }
            },
            Expr::Invalid(_) => Operand::UNDEF,
        }
    }

    // Lowers all statements from the given `stmts`.
    // If a return is encounted, return early to prevent
    //      unreachable statements that come afterwards from being lowered.
    fn lower_stmts(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            self.lower_stmt(stmt);
            if let Stmt::Return(_) = stmt {
                return;
            }
        }
    }

    // Lowers a single statement by pushing corresponding instruction(s)/expression(s)
    // onto self.body.blockbuilders[block].
    //
    // Corresponding instruction(s)/expression(s) are initially placed in
    // self.body.blockbuilders[block] and transferred to self.body.blocks[block]
    // once the block's terminator gets set.
    //
    // B/c of this, an empty block is pushed to self.body.blocks whenever
    // a new block is added to self.body.blockbuilders, to ensure space is allocated
    // on self.body.blocks for all blocks when instructions are moved.
    fn lower_stmt(&mut self, n: &Stmt) {
        match n {
            Stmt::Block(BlockStmt { stmts, .. }) => self.lower_stmts(stmts),
            Stmt::Empty(_) => {}
            Stmt::Debugger(_) => {}
            Stmt::With(WithStmt { obj, body, .. }) => {
                let opnd = self.lower_expr(obj, None);
                self.body.push_expr(self.block, Rvalue::Read(opnd));

                self.lower_stmt(body);
            }
            Stmt::Return(ReturnStmt { arg, .. }) => {
                if let Some(arg) = arg {
                    let opnd = self.lower_expr(arg, None);
                    self.body
                        .push_inst(self.block, Inst::Assign(RETURN_VAR, Rvalue::Read(opnd)));
                }
                self.body.set_terminator(self.block, Terminator::Ret);
            }
            Stmt::Labeled(LabeledStmt { label, body, .. }) => {
                self.lower_stmt(body);
            }
            Stmt::Break(BreakStmt { label, .. }) => {
                if label.is_some() {
                    warn!("Labeled breaks are still unsupported");
                    return;
                };

                if self.break_target == BasicBlockId(u32::MAX) {
                    warn!("Break target not set for this scope");
                    return;
                }

                self.body
                    .set_terminator(self.block, Terminator::Goto(self.break_target));
            }
            Stmt::Continue(ContinueStmt { label, .. }) => {
                if label.is_some() {
                    warn!("Labeled continues are still unsupported");
                    return;
                };

                if self.continue_target == BasicBlockId(u32::MAX) {
                    warn!("Continue target not set for this scope");
                    return;
                }

                self.body
                    .set_terminator(self.block, Terminator::Goto(self.continue_target));
            }
            Stmt::If(IfStmt {
                test, cons, alt, ..
            }) => {
                // Adds two blocks to the body:
                //  - cons_block: block to store insts that run if the test condition of the Stmt::If is true
                //  - cont:       block to store insts that run after the Stmt::If
                let [temp1, temp2] = self.body.new_blocks();
                let [cons_block, cont] = self.body.new_blockbuilders();

                // If an alt block (`else` case) is present, add another block to the body
                let alt_block = if let Some(alt) = alt {
                    let temp3 = self.body.new_block();
                    let alt_block = self.body.new_blockbuilder();
                    let old_block = mem::replace(&mut self.block, alt_block);
                    self.lower_stmt(alt);

                    if self.get_curr_terminator().is_none() {
                        self.set_curr_terminator(Terminator::Goto(cont));
                    }

                    self.block = old_block;
                    alt_block
                } else {
                    cont
                };
                let cond = self.lower_expr(test, None);
                self.set_curr_terminator(Terminator::If {
                    cond,
                    cons: cons_block,
                    alt: alt_block,
                });
                self.block = cons_block;
                self.lower_stmt(cons);
                self.goto_block(cont);
            }
            Stmt::Switch(stmt) => {
                self.lower_switch(stmt);
            }
            Stmt::Throw(ThrowStmt { arg, .. }) => {
                let opnd = self.lower_expr(arg, None);
                self.body.push_expr(self.block, Rvalue::Read(opnd));
                self.body.set_terminator(self.block, Terminator::Throw);
            }
            Stmt::Try(stmt) => {
                let TryStmt {
                    block: BlockStmt { stmts, .. },
                    handler,
                    finalizer,
                    ..
                } = &**stmt;
                self.lower_stmts(stmts);
                if let Some(BlockStmt { stmts, .. }) = finalizer {
                    self.lower_stmts(stmts);
                }
            }
            // needs break/continue
            Stmt::While(WhileStmt { test, body, .. }) => {
                let [temp1, temp2, temp3] = self.body.new_blocks();
                let [check, cont, body_id] = self.body.new_blockbuilders();

                let (old_break, old_continue) = (self.break_target, self.continue_target);
                self.break_target = cont;
                self.continue_target = check;

                self.set_curr_terminator(Terminator::Goto(check));
                self.block = check;
                let cond = self.lower_expr(test, None);
                self.set_curr_terminator(Terminator::If {
                    cond,
                    cons: body_id,
                    alt: cont,
                });
                let check = mem::replace(&mut self.block, body_id);
                self.lower_stmt(body);
                if self.get_curr_terminator().is_none() {
                    self.set_curr_terminator(Terminator::Goto(check));
                }

                self.block = cont;
                (self.break_target, self.continue_target) = (old_break, old_continue);
            }
            // needs break/continue
            Stmt::DoWhile(DoWhileStmt { test, body, .. }) => {
                let _: [_; 3] = self.body.new_blocks();
                let [check, cont, body_id] = self.body.new_blockbuilders();
                self.set_curr_terminator(Terminator::Goto(body_id));

                let (old_break, old_continue) = (self.break_target, self.continue_target);
                self.break_target = cont;
                self.continue_target = check;

                self.block = body_id;
                self.lower_stmt(body);
                if self.get_curr_terminator().is_none() {
                    self.set_curr_terminator(Terminator::Goto(check));
                }

                self.block = check;
                let cond = self.lower_expr(test, None);
                self.set_curr_terminator(Terminator::If {
                    cond,
                    cons: body_id,
                    alt: cont,
                });

                (self.break_target, self.continue_target) = (old_break, old_continue);
                self.block = cont;
            }
            // needs break/continue
            Stmt::For(node) => {
                self.lower_for(node);
            }
            // needs break/continue
            Stmt::ForIn(ForInStmt {
                left, right, body, ..
            }) => self.lower_loop(left, right, body),
            // needs break/continue
            Stmt::ForOf(ForOfStmt {
                left, right, body, ..
            }) => self.lower_loop(left, right, body),
            Stmt::Decl(decl) => match decl {
                Decl::Class(_) => {}
                Decl::Fn(_) => {}
                Decl::Var(var) => {
                    self.lower_var_decl(var);
                }
                Decl::Using(_) => {}
                Decl::TsInterface(_)
                | Decl::TsTypeAlias(_)
                | Decl::TsEnum(_)
                | Decl::TsModule(_) => {}
            },
            Stmt::Expr(ExprStmt { expr, .. }) => {
                let opnd = self.lower_expr(expr, None);
                self.body.push_expr(self.block, Rvalue::Read(opnd));
            }
        }
    }

    fn lower_loop(&mut self, left: &ForHead, right: &Expr, body: &Stmt) {
        // A workaround for the fact that these loops are not correctly lowered yet
        let (old_break, old_continue) = (self.break_target, self.continue_target);
        self.break_target = BasicBlockId(u32::MAX);
        self.continue_target = BasicBlockId(u32::MAX);

        // FIXME: don't assume loops are infinite
        let opnd = self.lower_expr(right, None);
        match left {
            ForHead::VarDecl(var) => self.lower_var_decl(var),
            ForHead::Pat(pat) => self.bind_pats(pat, Rvalue::Read(opnd)),
            ForHead::UsingDecl(_) => {
                //FIXME: investigate this case
            }
        }

        self.lower_stmt(body);

        (self.break_target, self.continue_target) = (old_break, old_continue);
    }

    fn lower_var_decl(&mut self, var: &VarDecl) {
        for decl in &var.decls {
            if let Pat::Ident(id) = &decl.name {
                let id = id.to_id();
                let def = self.res.get_or_insert_sym(id, self.module);
                if var.kind == swc_core::ecma::ast::VarDeclKind::Const {
                    self.body.const_bindings.insert(def);
                }
                let opnd = decl
                    .init
                    .as_deref()
                    .map_or(Operand::UNDEF, |init| self.lower_expr(init, Some(def)));
                self.bind_pats(&decl.name, Rvalue::Read(opnd));
            } else {
                let opnd = decl
                    .init
                    .as_deref()
                    .map_or(Operand::UNDEF, |init| self.lower_expr(init, None));
                self.bind_pats(&decl.name, Rvalue::Read(opnd));
            }
        }
    }
}

// Unsupported binding operations must not acquire an optimistic schema view.
fn supported_input_pattern(pat: &Pat) -> bool {
    match pat {
        Pat::Ident(_) => true,
        Pat::Object(object) => object.props.iter().all(|prop| match prop {
            ObjectPatProp::KeyValue(prop) => {
                !matches!(prop.key, PropName::Computed(_)) && supported_input_pattern(&prop.value)
            }
            ObjectPatProp::Assign(prop) => prop.value.is_none(),
            ObjectPatProp::Rest(_) => false,
        }),
        _ => false,
    }
}

struct ArgDefiner<'cx> {
    res: &'cx mut Environment,
    module: ModId,
    func: DefId,
    body: Body,
    current_arg: Variable,
}

impl Visit for ArgDefiner<'_> {
    noop_visit_type!();
    fn visit_ident(&mut self, n: &Ident) {
        let id = n.to_id();
        let defid = self
            .res
            .get_or_overwrite_sym(id.clone(), self.module, DefRes::Arg);
        self.res.add_parent(defid, self.func);
        self.body.argument_spans.entry(defid).or_insert(n.span);
        let var = self.body.get_or_insert_global(defid);
        self.body.push_assign(
            STARTING_BLOCK,
            var.into(),
            Rvalue::Read(Operand::Var(self.current_arg.clone())),
        );
    }

    fn visit_object_pat_prop(&mut self, n: &ObjectPatProp) {
        match n {
            ObjectPatProp::KeyValue(KeyValuePatProp { key, value }) => {
                match key {
                    PropName::Ident(ident) => {
                        self.current_arg
                            .projections
                            .push(Projection::Known(ident.sym.clone()));
                    }
                    PropName::Str(str) => {
                        self.current_arg
                            .projections
                            .push(Projection::Known(str.value.clone()));
                    }
                    PropName::Num(num) => {
                        self.current_arg
                            .projections
                            .push(Projection::Known(num.value.to_string().into()));
                    }
                    PropName::BigInt(bigint) => {
                        self.current_arg
                            .projections
                            .push(Projection::Known(bigint.value.to_string().into()));
                    }
                    PropName::Computed(ComputedPropName { expr, .. }) => {
                        // TODO: handle this case
                        return;
                    }
                }
                value.visit_with(self);
            }
            ObjectPatProp::Assign(AssignPatProp { key, .. }) => {
                self.current_arg
                    .projections
                    .push(Projection::Known(key.sym.clone()));
                key.visit_with(self);
            }
            ObjectPatProp::Rest(_) => return,
        }
        self.current_arg.projections.pop();
    }

    fn visit_pat(&mut self, n: &Pat) {
        match n {
            Pat::Ident(_) | Pat::Array(_) => n.visit_children_with(self),
            Pat::Object(ObjectPat { props, .. }) => props.visit_children_with(self),
            Pat::Assign(AssignPat { left, .. }) => left.visit_with(self),
            // This is syntactically invalid in arguments
            Pat::Expr(id) => {}
            Pat::Invalid(_) => {}
            Pat::Rest(_) => {}
        }
    }

    fn visit_pats(&mut self, n: &[Pat]) {
        for (pos, pat) in n.iter().enumerate() {
            let (defid, id) = if let Some(id) = pat.as_ident().map(BindingIdent::to_id) {
                let defid = self
                    .res
                    .get_or_overwrite_sym(id.clone(), self.module, DefRes::Arg);
                self.res.add_parent(defid, self.func);
                (defid, id)
            } else {
                //FIXME: clean up unnecessary allocations
                let id = format!("{pos}argument");
                let defid = self.res.add_anonymous(id, AnonType::Unknown, self.module);
                self.res.add_parent(defid, self.func);
                let id = Atom::from(self.res.def_name(defid)).to_id();
                (defid, id)
            };
            self.body.argument_defs.push(defid);
            self.body.argument_spans.insert(defid, pat.span());
            if !supported_input_pattern(pat) {
                self.body.unsupported_arguments.push(defid);
            }
            let var_id = self.body.add_arg(defid, id);
            // FIXME: use clone_from once we specialize
            self.current_arg = Variable::new(var_id);
            self.visit_pat(pat);
        }
    }

    fn visit_params(&mut self, n: &[Param]) {
        let pats = n.iter().map(|param| param.pat.clone()).collect::<Vec<_>>();
        self.visit_pats(&pats);
    }
}

struct LocalDefiner<'cx> {
    res: &'cx mut Environment,
    module: ModId,
    func: DefId,
    body: Body,
}

struct PermCheck<'cx> {
    res: &'cx mut Environment,
    env: &'cx mut dyn ScopeUsage,
}

impl Visit for PermCheck<'_> {
    noop_visit_type!();
    fn visit_call_expr(&mut self, n: &CallExpr) {
        if let Callee::Expr(expr) = &n.callee
            && let Expr::Member(ident) = &**expr
            && let Some(x) = ident.prop.as_ident()
            && (x.sym == "requestJira"
                || x.sym == "requestBitbucket"
                || x.sym == "requestConfluence")
            && let [arg, opts @ ..] = &n.args[..]
        {
            if opts.len() > 1 {
                n.visit_children_with(self);
                return;
            }
            let mut request_ty = Some(RequestType::Get);
            if let Some(ExprOrSpread { spread: _, expr }) = opts.first()
                && let Expr::Object(obj) = &**expr
            {
                for prop in &obj.props {
                    if let PropOrSpread::Prop(prop) = prop
                        && let Prop::KeyValue(KeyValueProp {
                            key: PropName::Ident(ident),
                            value,
                        }) = &**prop
                    {
                        {
                            if ident.sym == "method" {
                                if let Expr::Lit(Lit::Str(Str { value: str, .. })) = &**value {
                                    if *str == *"GET" {
                                        request_ty = Some(RequestType::Get);
                                    } else if *str == *"POST" {
                                        request_ty = Some(RequestType::Post);
                                    } else if *str == *"PUT" {
                                        request_ty = Some(RequestType::Put);
                                    } else if *str == *"DELETE" {
                                        request_ty = Some(RequestType::Delete);
                                    } else if *str == *"PATCH" {
                                        request_ty = Some(RequestType::Patch);
                                    }
                                } else {
                                    request_ty = None;
                                }
                                break;
                            }
                        }
                    }
                }
            }
            if let Expr::Lit(Lit::Str(str)) = &*arg.expr {
                if let Some(request_ty) = request_ty {
                    self.env.use_scope(str.value.to_string(), request_ty);
                } else {
                    self.env.use_all_scopes(str.value.to_string());
                }
            } else if let Expr::TaggedTpl(TaggedTpl { tpl, .. }) = &*arg.expr {
                let mut s = String::new();
                for elem in &tpl.quasis {
                    s.push_str(elem.raw.as_str());
                }
                if s.is_empty() {
                    if request_ty == Some(RequestType::Get) {
                        self.env.clear_readonly_scopes();
                    } else {
                        self.env.clear_scopes();
                    }
                } else if let Some(request_ty) = request_ty {
                    self.env.use_scope(s, request_ty);
                } else {
                    self.env.clear_scopes();
                }
            } else if request_ty == Some(RequestType::Get) {
                self.env.clear_readonly_scopes();
            } else {
                self.env.clear_scopes();
            }
        }
        n.visit_children_with(self);
    }
}

struct DeclarationOwner<'cx> {
    res: &'cx mut Environment,
    module: ModId,
    owner: DefId,
}

impl Visit for DeclarationOwner<'_> {
    noop_visit_type!();

    fn visit_binding_ident(&mut self, n: &BindingIdent) {
        let def = self.res.get_or_insert_sym(n.id.to_id(), self.module);
        // An earlier traversal may have encountered a nested reference first.
        self.res.add_parent(def, self.owner);
    }

    // Default values and computed keys do not declare pattern bindings.
    fn visit_expr(&mut self, _: &Expr) {}
}

impl Visit for LocalDefiner<'_> {
    fn visit_binding_ident(&mut self, n: &BindingIdent) {
        let def = self.res.get_or_insert_sym(n.id.to_id(), self.module);
        self.res.resolver.declared_bindings.insert(def);
        n.visit_children_with(self);
    }

    fn visit_ident(&mut self, n: &Ident) {
        let id = n.to_id();
        let defid = self.res.get_or_insert_sym(id.clone(), self.module);
        self.res.try_add_parent(defid, self.func);
        self.body.add_local_def(defid, id);
    }

    fn visit_var_declarator(&mut self, n: &VarDeclarator) {
        // A SimpleAssignTarget also contains a BindingIdent. Set ownership only
        // for declaration patterns, never for a write to an outer binding.
        let mut declarations = DeclarationOwner {
            res: self.res,
            module: self.module,
            owner: self.func,
        };
        n.name.visit_with(&mut declarations);
        n.name.visit_with(self);
        if let Some(Expr::New(new_expr)) = n.init.as_deref()
            && let Pat::Ident(ident) = &n.name
            && let Some(defid_variable) = self.res.sym_to_id(ident.to_id(), self.module)
            && let Expr::Ident(ident) = &*new_expr.callee
            && let Some(DefKind::Class(class)) = self.res.sym_to_def(ident.to_id(), self.module)
            && let Some(defid_class) = self.res.sym_to_id(ident.to_id(), self.module)
        {
            self.body
                .class_instantiations
                .insert(defid_variable, defid_class);
        }
    }

    fn visit_decl(&mut self, n: &Decl) {
        match n {
            Decl::Class(ClassDecl { ident, .. }) => {
                let def = self.res.get_or_insert_sym(ident.to_id(), self.module);
                self.res.resolver.declared_bindings.insert(def);
                ident.visit_with(self);
            }
            Decl::Fn(FnDecl { ident, .. }) => {
                ident.visit_with(self);
            }
            Decl::Var(vars) => vars.visit_children_with(self),
            Decl::Using(_)
            | Decl::TsInterface(_)
            | Decl::TsTypeAlias(_)
            | Decl::TsEnum(_)
            | Decl::TsModule(_) => {}
        }
    }

    fn visit_arrow_expr(&mut self, _: &ArrowExpr) {}
    fn visit_fn_decl(&mut self, _: &FnDecl) {}
}

impl Visit for FunctionCollector<'_> {
    fn visit_export_default_decl(&mut self, n: &ExportDefaultDecl) {
        let old_class = self.curr_class.take();
        let old_function = self.curr_function.take();

        if let Some(defid) = self.res.default_export(self.module) {
            match self.res.def_ref(defid) {
                DefKind::Class(_) => self.curr_class = Some(defid),
                DefKind::Function(_) | DefKind::Closure(_) => {
                    self.curr_function = Some(defid);
                }
                _ => {}
            }
        }

        n.visit_children_with(self);

        self.curr_class = old_class;
        self.curr_function = old_function;
    }

    fn visit_assign_expr(&mut self, n: &AssignExpr) {
        if let Some(ident) = ident_from_assign_expr(n) {
            if ident.sym == "module" {
                if let Some(mem_expr) = mem_expr_from_assign(n)
                    && let MemberProp::Ident(ident_property) = &mem_expr.prop
                    && ident_property.sym == "exports"
                {
                    match &*n.right {
                        Expr::Fn(FnExpr { ident, function }) => {
                            self.handle_function(function, self.res.default_export(self.module))
                        }
                        Expr::Class(ClassExpr { ident, class }) => {
                            self.curr_class = self.res.default_export(self.module)
                        }
                        // do not worry about idents here ...
                        _ => {}
                    }
                }
            } else if ident.sym == "exports"
                && let Some(mem_expr) = mem_expr_from_assign(n)
                && let MemberProp::Ident(ident_property) = &mem_expr.prop
            {
                match &*n.right {
                    Expr::Fn(n) => {
                        if let Some(defid) =
                            self.res.get_sym(ident_property.sym.to_id(), self.module)
                        {
                            self.handle_function(&n.function, Some(defid));
                        }
                    }
                    Expr::Class(class) => {
                        if let Some(defid) =
                            self.res.get_sym(ident_property.sym.to_id(), self.module)
                        {
                            self.curr_class = Some(defid);
                        }
                    }
                    _ => {}
                }
            }
        }
        n.visit_children_with(self);
    }

    fn visit_class_decl(&mut self, n: &ClassDecl) {
        if let Some(defid) = self
            .res
            .resolver
            .exported_names
            .get(&(n.ident.clone().sym, self.module))
            .cloned()
        {
            self.curr_class = Some(defid);
        } else if let Some(DefKind::Class(class)) =
            self.res.sym_to_def(n.ident.to_id(), self.module)
        {
            self.curr_class = Some(class.def); // sets the current class so that mehtods are assigned to the proper class
        }
        n.visit_children_with(self);
    }

    fn visit_constructor(&mut self, n: &Constructor) {
        let owner = self.curr_class.and_then(|class_def| {
            let DefKind::Class(class) = self.res.def_ref(class_def) else {
                return None;
            };
            class
                .pub_members
                .iter()
                .find(|(name, _)| name == "constructor")
                .map(|(_, owner)| *owner)
        });

        if let Some(owner) = owner {
            let mut argdef = ArgDefiner {
                res: self.res,
                module: self.module,
                func: owner,
                body: Body::with_owner(owner),
                current_arg: Default::default(),
            };
            n.params.visit_with(&mut argdef);
            let body = argdef.body;
            let mut localdef = LocalDefiner {
                res: self.res,
                module: self.module,
                func: owner,
                body,
            };
            n.body.visit_children_with(&mut localdef);
            let body = localdef.body;
            let mut analyzer = FunctionAnalyzer {
                res: self.res,
                module: self.module,
                current_def: owner,
                assigning_to: None,
                secret_packages: self.secret_packages,
                body,
                block: BasicBlockId::default(),
                operand_stack: vec![],
                in_lhs: false,
                break_target: BasicBlockId(u32::MAX),
                continue_target: BasicBlockId(u32::MAX),
                suspicious_remotes: self.suspicious_remotes,
            };
            if let Some(BlockStmt { stmts, .. }) = &n.body {
                analyzer.lower_stmts(stmts);
                let mut body = analyzer.body;

                let mut blocks_to_update: Vec<BasicBlockId> = Vec::new();
                for (id, block) in body.blocks.iter_enumerated() {
                    if !block.set_term_called {
                        blocks_to_update.push(id);
                    }
                }
                for id in blocks_to_update {
                    body.set_terminator(id, Terminator::Ret);
                }

                *self.res.def_mut(owner).expect_body() = body;
            }
        }
    }

    fn visit_class_method(&mut self, n: &ClassMethod) {
        let owner = self.curr_class.and_then(|class_def| {
            let DefKind::Class(class) = self.res.def_ref(class_def) else {
                return None;
            };
            class
                .pub_members
                .iter()
                .find(|(name, _)| matches!(&n.key, PropName::Ident(ident) if name == &ident.sym))
                .map(|(_, owner)| *owner)
        });

        if let Some(owner) = owner {
            let mut argdef = ArgDefiner {
                res: self.res,
                module: self.module,
                func: owner,
                body: Body::with_owner(owner),
                current_arg: Default::default(),
            };
            n.function.params.visit_with(&mut argdef);
            let body = argdef.body;
            let mut localdef = LocalDefiner {
                res: self.res,
                module: self.module,
                func: owner,
                body,
            };
            n.function.body.visit_children_with(&mut localdef);
            let body = localdef.body;
            let mut analyzer = FunctionAnalyzer::new(
                self.res,
                self.module,
                owner,
                self.secret_packages,
                body,
                self.suspicious_remotes,
            );

            if let Some(BlockStmt { stmts, .. }) = &n.function.body {
                analyzer.lower_stmts(stmts);
                let mut body = analyzer.body;

                let mut blocks_to_update: Vec<BasicBlockId> = Vec::new();
                for (id, block) in body.blocks.iter_enumerated() {
                    if !block.set_term_called {
                        blocks_to_update.push(id);
                    }
                }
                for id in blocks_to_update {
                    body.set_terminator(id, Terminator::Ret);
                }

                *self.res.def_mut(owner).expect_body() = body;
            }
        }
    }

    fn visit_arrow_expr(
        &mut self,
        ArrowExpr {
            body: func_body,
            params,
            ..
        }: &ArrowExpr,
    ) {
        let owner = self.parent.unwrap_or_else(|| {
            self.res
                .add_anonymous("__UNKNOWN", AnonType::Closure, self.module)
        });
        let old_parent = self.parent.replace(owner);
        func_body.visit_with(self);
        let mut argdef = ArgDefiner {
            res: self.res,
            module: self.module,
            func: owner,
            body: Body::with_owner(owner),
            current_arg: Default::default(),
        };
        params.visit_with(&mut argdef);
        let body = argdef.body;
        let mut localdef = LocalDefiner {
            res: self.res,
            module: self.module,
            func: owner,
            body,
        };
        func_body.visit_children_with(&mut localdef);
        let body = localdef.body;
        let mut analyzer = FunctionAnalyzer::new(
            self.res,
            self.module,
            owner,
            self.secret_packages,
            body,
            self.suspicious_remotes,
        );

        match &**func_body {
            BlockStmtOrExpr::BlockStmt(BlockStmt { stmts, .. }) => {
                analyzer.lower_stmts(stmts);
            }
            BlockStmtOrExpr::Expr(e) => {
                let opnd = analyzer.lower_expr(e, None);
                analyzer
                    .body
                    .push_inst(analyzer.block, Inst::Assign(RETURN_VAR, Rvalue::Read(opnd)));
            }
        }
        let mut body = analyzer.body;

        let mut blocks_to_update: Vec<BasicBlockId> = Vec::new();
        for (id, block) in body.blocks.iter_enumerated() {
            if !block.set_term_called {
                blocks_to_update.push(id);
            }
        }
        for id in blocks_to_update {
            body.set_terminator(id, Terminator::Ret);
        }

        *self.res.def_mut(owner).expect_body() = body;
        self.parent = old_parent;
    }

    fn visit_var_declarator(&mut self, n: &VarDeclarator) {
        if let Some(Expr::Call(call)) = n.init.as_deref()
            && is_make_resolver(call, self.res, self.module)
        {
            if let Some(binding) = n.name.as_ident()
                && let Some(handler) = self.res.sym_to_id(binding.to_id(), self.module)
                && let Some(properties) = make_resolver_properties(call)
            {
                let resolver = self.res.resolve_alias(handler);
                for (name, callback) in properties {
                    if let Some(def) = self.res.lookup_prop(resolver, &name) {
                        let old_parent = self.parent.replace(def);
                        match callback {
                            StaticCallback::Expression(Expr::Arrow(arrow)) => {
                                self.visit_arrow_expr(arrow)
                            }
                            StaticCallback::Expression(Expr::Fn(function)) => {
                                self.handle_function(&function.function, Some(def))
                            }
                            StaticCallback::Method(function) => {
                                self.handle_function(function, Some(def))
                            }
                            _ => {}
                        }
                        self.parent = old_parent;
                    }
                }
            }
            return;
        }
        n.visit_children_with(self);
        let Some(BindingIdent { id, .. }) = n.name.as_ident() else {
            return;
        };
        let id = id.to_id();
        match n.init.as_deref() {
            Some(Expr::Fn(f)) => {
                let defid = self
                    .res
                    .get_or_overwrite_sym(id, self.module, DefKind::Function(()));
                let old_parent = self.parent.replace(defid);
                f.visit_with(self);
                self.parent = old_parent;
            }
            Some(Expr::Arrow(arrow)) => {
                let owner = self
                    .res
                    .get_or_overwrite_sym(id, self.module, DefKind::Function(()));
                let old_parent = self.parent.replace(owner);
                self.visit_arrow_expr(arrow);
                self.parent = old_parent;
            }
            Some(Expr::Call(CallExpr {
                callee: Callee::Expr(expr),
                args,
                ..
            })) => {
                if let Expr::Ident(ident) = &**expr {
                    let callee_ident = ident.to_id();
                    if callee_ident.0 == "require"
                        && self.res.sym_to_id(callee_ident, self.module).is_none()
                        && args.len() == 1
                    {
                        match args.first() {
                            Some(ExprOrSpread { spread, expr: lit }) => {
                                // TODO: handle local module imports
                                if let Expr::Lit(Lit::Str(Str { value, .. })) = &**lit {
                                    let package_to_check = self
                                        .secret_packages
                                        .iter()
                                        .find(|package| package.package_name == **value);

                                    if let Some(package) = package_to_check {
                                        match self.file_resolver.resolve_import(
                                            self.module.into(),
                                            &package.package_name,
                                        ) {
                                            Ok(id) => {
                                                debug!("Imported package already tracked");
                                            }
                                            Err(_) => {
                                                let foreign_id =
                                                    self.res.defs.foreign.push_and_get_key(
                                                        ForeignItem {
                                                            kind: ImportKind::Star,
                                                            module_name: value.clone(),
                                                        },
                                                    );
                                                let lhs = self.res.get_or_overwrite_sym(
                                                    id,
                                                    self.module,
                                                    DefKind::Foreign(foreign_id),
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            None => debug!("No argument passed in"),
                        }
                    } else {
                        let ident_to_id = ident.to_id();
                        let Some(def) = self.res.sym_to_id(ident_to_id, self.module) else {
                            debug!("No id found for symbol");
                            return;
                        };
                        if matches!(self.res.is_imported_from(def, "@forge/ui"), Some(ImportKind::Named(imp)) if *imp == *"render")
                        {
                            let owner = self.res.get_or_overwrite_sym(
                                id,
                                self.module,
                                DefKind::Function(()),
                            );
                            let Some(ExprOrSpread { expr, .. }) = &args.first() else {
                                return;
                            };
                            let old_parent = self.parent.replace(owner);
                            let mut analyzer = FunctionAnalyzer::new(
                                self.res,
                                self.module,
                                owner,
                                self.secret_packages,
                                Body::with_owner(owner),
                                self.suspicious_remotes,
                            );

                            let opnd = analyzer.lower_expr(expr, None);
                            analyzer.body.push_inst(
                                analyzer.block,
                                Inst::Assign(RETURN_VAR, Rvalue::Read(opnd)),
                            );

                            analyzer
                                .body
                                .set_terminator(analyzer.block, Terminator::Ret);
                            *self.res.def_mut(owner).expect_body() = analyzer.body;
                            self.parent = old_parent;
                        }
                    }
                }
            }
            Some(Expr::Object(object_lit)) => {
                let Some(object) = self.res.sym_to_id(id, self.module) else {
                    return;
                };
                for property in &object_lit.props {
                    let PropOrSpread::Prop(property) = property else {
                        continue;
                    };
                    let (name, callback) = match &**property {
                        Prop::Method(property) => (
                            property.key.as_symbol(),
                            StaticCallback::Method(&property.function),
                        ),
                        Prop::KeyValue(property) => (
                            property.key.as_symbol(),
                            StaticCallback::Expression(&property.value),
                        ),
                        _ => continue,
                    };
                    let Some(def) = name.and_then(|name| self.res.lookup_prop(object, &name))
                    else {
                        continue;
                    };
                    let old_parent = self.parent.replace(def);
                    match callback {
                        StaticCallback::Method(function) => {
                            self.handle_function(function, Some(def))
                        }
                        StaticCallback::Expression(Expr::Fn(function)) => {
                            self.handle_function(&function.function, Some(def))
                        }
                        StaticCallback::Expression(Expr::Arrow(arrow)) => {
                            self.visit_arrow_expr(arrow)
                        }
                        _ => {}
                    }
                    self.parent = old_parent;
                }
            }
            _ => {}
        }
    }

    fn visit_call_expr(&mut self, n: &CallExpr) {
        n.visit_children_with(self);
        if let Some((def_id, propname, expr)) = as_resolver_def(n, self.res, self.module) {
            info!("found possible resolver: {propname}");
            match self.res.lookup_prop(def_id, propname) {
                Some(def) => {
                    //self.res.overwrite_def(def, DefKind::Function(()));
                    info!("analyzing resolver def: {def:?}");
                    let old_parent = self.parent.replace(def);
                    match expr {
                        Expr::Fn(f) => {
                            debug!("visitng this one for require!");
                            f.visit_with(self);
                        }
                        Expr::Arrow(arrow) => self.visit_arrow_expr(arrow),
                        _ => {}
                    }
                    self.parent = old_parent;
                }
                None => {
                    warn!("resolver def not found");
                }
            }
        }
    }

    fn visit_fn_decl(&mut self, n: &FnDecl) {
        let id = n.ident.to_id();
        if let Some(defid) = self
            .res
            .resolver
            .exported_names
            .get(&(n.ident.clone().sym, self.module))
            .cloned()
        {
            self.res.resolver.defs[defid] = DefRes::Function(());
            self.res.overwrite_def(defid, DefRes::Function(()));
            self.curr_function = Some(defid);
            self.handle_function(&n.function, Some(defid));
        } else {
            let def = self
                .res
                .get_or_overwrite_sym(id, self.module, DefKind::Function(()));

            let former_parent = self.parent;
            self.parent = Some(def);
            n.function.visit_with(self);
            self.parent = former_parent;
        }
    }

    fn visit_function(&mut self, n: &Function) {
        n.visit_children_with(self);
        self.handle_function(n, None);
    }
}

impl FunctionCollector<'_> {
    fn handle_function(&mut self, n: &Function, owner: Option<DefId>) {
        let owner = self.parent.unwrap_or_else(|| {
            if let Some(def_id) = owner {
                def_id
            } else if let Some(def_id) = self.curr_function {
                def_id
            } else {
                self.res
                    .add_anonymous("__UNKNOWN", AnonType::Closure, self.module)
            }
        });
        let mut argdef = ArgDefiner {
            res: self.res,
            module: self.module,
            func: owner,
            body: Body::with_owner(owner),
            current_arg: Default::default(),
        };
        n.params.visit_with(&mut argdef);
        let body = argdef.body;
        let mut localdef = LocalDefiner {
            res: self.res,
            module: self.module,
            func: owner,
            body,
        };
        n.body.visit_children_with(&mut localdef);
        let body = localdef.body;
        let mut analyzer = FunctionAnalyzer::new(
            self.res,
            self.module,
            owner,
            self.secret_packages,
            body,
            self.suspicious_remotes,
        );

        if let Some(BlockStmt { stmts, .. }) = &n.body {
            analyzer.lower_stmts(stmts);
            let mut body = analyzer.body;

            let mut blocks_to_update: Vec<BasicBlockId> = Vec::new();
            for (id, block) in body.blocks.iter_enumerated() {
                if !block.set_term_called {
                    blocks_to_update.push(id);
                }
            }

            // Ensures that instructions of all blocks from body.blockbuilders
            // are moved to body.blocks
            for id in blocks_to_update {
                body.set_terminator(id, Terminator::Ret);
            }

            *self.res.def_mut(owner).expect_body() = body;
        }
    }
}

impl Lowerer<'_> {
    #[inline]
    fn defid_from_ident(&self, id: Id) -> Option<DefId> {
        self.res.sym_to_id(id, self.curr_mod)
    }

    #[inline]
    fn get_or_insert_sym(&mut self, id: Id) -> DefId {
        self.res.get_or_insert_sym(id, self.curr_mod)
    }

    fn res_from_ident(&self, id: Id) -> Option<DefRef<'_>> {
        self.res.sym_to_def(id, self.curr_mod)
    }

    fn as_foreign_import(&self, imported_sym: Id, module: &str) -> Option<&ImportKind> {
        match self.res_from_ident(imported_sym) {
            Some(DefRef::Foreign(item)) if item.module_name == *module => Some(&item.kind),
            _ => None,
        }
    }

    fn def_function(&mut self, id: Id) -> DefId {
        self.res
            .get_or_overwrite_sym(id, self.curr_mod, DefRes::Function(()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ResolverDef {
    FnDef,
    Handler,
}

fn as_resolver(
    expr: &Expr,
    res_table: &Environment,
    module: ModId,
) -> Option<(DefId, ResolverDef)> {
    if let Expr::Member(MemberExpr {
        obj,
        prop: MemberProp::Ident(prop),
        ..
    }) = expr
    {
        let id = obj.as_ident()?;
        let def_id = res_table.sym_to_id(id.to_id(), module)?;
        let def = res_table.def_ref(def_id);
        if let DefKind::Resolver(obj) = def {
            match &*prop.sym {
                "getDefinitions" => return Some((def_id, ResolverDef::Handler)),
                "define" => return Some((def_id, ResolverDef::FnDef)),
                unknown => {
                    warn!("unknown prop: {unknown} on resolver: {}", &*id.sym);
                }
            }
        }
    }
    None
}

fn static_callback_member(member: &MemberExpr, env: &Environment, module: ModId) -> Option<DefId> {
    let object = member.obj.as_ident()?;
    let MemberProp::Ident(property) = &member.prop else {
        return None;
    };
    let object = env.sym_to_id(object.to_id(), module)?;
    env.lookup_prop(object, &property.sym)
}

fn is_make_resolver(call: &CallExpr, env: &Environment, module: ModId) -> bool {
    let Some(Expr::Ident(callee)) = call.callee.as_expr().map(|expr| &**expr) else {
        return false;
    };
    let Some(def) = env.sym_to_id(callee.to_id(), module) else {
        return false;
    };
    matches!(env.def_ref(env.resolve_alias(def)), DefKind::Foreign(item)
        if item.module_name == "@forge/resolver" && matches!(&item.kind, ImportKind::Named(name) if name == "makeResolver"))
}

enum StaticCallback<'a> {
    Expression(&'a Expr),
    Method(&'a Function),
    Binding(&'a Ident),
}
fn make_resolver_properties(call: &CallExpr) -> Option<Vec<(Atom, StaticCallback<'_>)>> {
    let [ExprOrSpread { spread: None, expr }] = call.args.as_slice() else {
        return None;
    };
    let Expr::Object(object) = &**expr else {
        return None;
    };
    object
        .props
        .iter()
        .map(|property| {
            let PropOrSpread::Prop(property) = property else {
                return None;
            };
            match &**property {
                Prop::KeyValue(property) => Some((
                    property.key.as_symbol()?,
                    StaticCallback::Expression(&property.value),
                )),
                Prop::Method(property) => Some((
                    property.key.as_symbol()?,
                    StaticCallback::Method(&property.function),
                )),
                Prop::Shorthand(binding) => {
                    Some((binding.sym.clone(), StaticCallback::Binding(binding)))
                }
                _ => None,
            }
        })
        .collect()
}

fn as_resolver_def<'a>(
    call: &'a CallExpr,
    res: &Environment,
    module: ModId,
) -> Option<(DefId, &'a Atom, &'a Expr)> {
    let Some((objid, ResolverDef::FnDef)) = call
        .callee
        .as_expr()
        .and_then(|expr| as_resolver(expr, res, module))
    else {
        return None;
    };
    let [
        ExprOrSpread { expr: name, .. },
        ExprOrSpread { expr: args, .. },
    ] = &*call.args
    else {
        return None;
    };
    if call.args.iter().any(|arg| arg.spread.is_some()) {
        return None;
    }
    match &**name {
        Expr::Lit(Lit::Str(Str { value, .. })) => Some((objid, value, args)),
        _ => None,
    }
}

impl Visit for Lowerer<'_> {
    noop_visit_type!();

    fn visit_export_default_decl(&mut self, n: &ExportDefaultDecl) {
        if let Some(defid) = self.res.default_export(self.curr_mod) {
            self.curr_class = Some(defid);
        }
        n.visit_children_with(self);
        self.curr_class = None;
    }

    fn visit_assign_expr(&mut self, n: &AssignExpr) {
        if let Some(ident) = ident_from_assign_expr(n)
            && ident.sym == "module"
            && let Some(mem_expr) = mem_expr_from_assign(n)
            && let MemberProp::Ident(ident_property) = &mem_expr.prop
            && ident_property.sym == "exports"
            && let Expr::Class(ClassExpr { ident, class }) = &*n.right
        {
            if let Some(defid) = self.res.default_export(self.curr_mod) {
                self.curr_class = Some(defid);
            }
            n.visit_children_with(self);
            self.curr_class = None;
        }
        n.visit_children_with(self);
    }

    fn visit_class_decl(&mut self, n: &ClassDecl) {
        if let Some(defid) = self
            .res
            .resolver
            .exported_names
            .get(&(n.ident.clone().sym, self.curr_mod))
            .cloned()
        {
            self.res.resolver.defs[defid] = DefRes::Class(());
            self.res.overwrite_def(defid, DefRes::Class(()));
            self.curr_class = Some(defid);
        } else if let Some(DefKind::Class(class)) =
            self.res.sym_to_def(n.ident.to_id(), self.curr_mod)
        {
            // sets the current class so that mehtods are assigned to the proper class
            self.curr_class = Some(class.def);
        }
        n.visit_children_with(self);
    }

    fn visit_constructor(&mut self, n: &Constructor) {
        n.visit_children_with(self);
        if let Some(class_def) = self.curr_class
            && let DefKind::Class(class) = self.res.def_mut(class_def)
            && let PropName::Ident(ident) = &n.key
        {
            let owner = self
                .res
                .add_anonymous("__CONSTRUCTOR", AnonType::Closure, self.curr_mod);
            self.res.add_class_method(n.key.clone(), class_def, owner);
        }
    }

    fn visit_class_method(&mut self, n: &ClassMethod) {
        n.visit_children_with(self);
        if let Some(class_def) = self.curr_class
            && let DefKind::Class(class) = self.res.def_mut(class_def)
            && let PropName::Ident(ident) = &n.key
        {
            let owner = self
                .res
                .add_anonymous("__CLASSMETHOD", AnonType::Closure, self.curr_mod);
            self.res.add_class_method(n.key.clone(), class_def, owner);
        }
    }

    fn visit_call_expr(&mut self, call: &CallExpr) {
        if let Some((objid, name, callback)) = as_resolver_def(call, self.res, self.curr_mod) {
            let member = match callback {
                Expr::Fn(_) | Expr::Arrow(_) => {
                    self.res
                        .add_anonymous(name.clone(), AnonType::Closure, self.curr_mod)
                }
                Expr::Ident(id) => self.res.get_or_insert_sym(id.to_id(), self.curr_mod),
                Expr::Member(member) => {
                    let Some(callback) = static_callback_member(member, self.res, self.curr_mod)
                    else {
                        warn!("unresolved resolver callback {name}");
                        return;
                    };
                    callback
                }
                _ => {
                    warn!("unsupported resolver callback for {name}");
                    return;
                }
            };
            self.res
                .def_mut(objid)
                .expect_class()
                .pub_members
                .push((name.clone(), member));
        } else if call
            .callee
            .as_expr()
            .and_then(|expr| as_resolver(expr, self.res, self.curr_mod))
            .is_some_and(|(_, kind)| kind == ResolverDef::FnDef)
        {
            warn!("unsupported resolver registration: expected a literal key and static callback");
        }
    }

    fn visit_var_declarator(&mut self, n: &VarDeclarator) {
        if let VarDeclarator {
            name: Pat::Ident(BindingIdent { id, .. }),
            init: Some(expr),
            ..
        } = n
        {
            let id = id.to_id();
            if let Expr::Call(call) = &**expr
                && is_make_resolver(call, self.res, self.curr_mod)
            {
                if let [ExprOrSpread { spread: None, expr }] = call.args.as_slice()
                    && let Expr::Ident(object) = &**expr
                {
                    // The object is only known to be a resolver here, and may be declared
                    // later or in another module. Register a resolver for it now and fill
                    // its members once every module is lowered; the object itself stays a
                    // plain object for everything else that reads it.
                    let object = self.get_or_insert_sym(object.to_id());
                    let resolver = self.res.add_anonymous(
                        "resolver definitions",
                        AnonType::Unknown,
                        self.curr_mod,
                    );
                    self.res.overwrite_def(resolver, DefKind::Resolver(()));
                    self.res.get_or_overwrite_sym(
                        id,
                        self.curr_mod,
                        DefKind::ResolverHandler(resolver),
                    );
                    self.res.resolver_configs.push((resolver, object));
                    return;
                }
                let resolver = self.res.add_anonymous(
                    "resolver definitions",
                    AnonType::Unknown,
                    self.curr_mod,
                );
                self.res.overwrite_def(resolver, DefKind::Resolver(()));
                self.res.get_or_overwrite_sym(
                    id,
                    self.curr_mod,
                    DefKind::ResolverHandler(resolver),
                );
                let Some(properties) = make_resolver_properties(call) else {
                    warn!("unsupported makeResolver object (dynamic key, spread, or wrapper)");
                    return;
                };
                for (name, callback) in properties {
                    let callback = match callback {
                        StaticCallback::Expression(Expr::Ident(id))
                        | StaticCallback::Binding(id) => self.get_or_insert_sym(id.to_id()),
                        StaticCallback::Expression(Expr::Member(member)) => {
                            let Some(callback) =
                                static_callback_member(member, self.res, self.curr_mod)
                            else {
                                warn!("unresolved resolver callback {name}");
                                continue;
                            };
                            callback
                        }
                        StaticCallback::Expression(Expr::Fn(_) | Expr::Arrow(_))
                        | StaticCallback::Method(_) => {
                            self.res
                                .add_anonymous(name.clone(), AnonType::Closure, self.curr_mod)
                        }
                        _ => {
                            warn!("unsupported makeResolver callback {name}");
                            continue;
                        }
                    };
                    self.res
                        .def_mut(resolver)
                        .expect_class()
                        .pub_members
                        .push((name, callback));
                }
                return;
            }
            match &**expr {
                Expr::Ident(source) => {
                    let target = self.get_or_insert_sym(id);
                    let source = self.get_or_insert_sym(source.to_id());
                    self.res.invocation_aliases.insert(target, source);
                }
                Expr::Lit(lit) => {}
                Expr::Arrow(expr) => {
                    let def_id = self.def_function(id);
                    let old_def = self.curr_def.replace(def_id);
                    expr.visit_children_with(self);
                    self.curr_def = old_def;
                }
                Expr::Fn(expr) => {
                    let def_id = self.def_function(id);
                    let old_def = self.curr_def.replace(def_id);
                    expr.visit_children_with(self);
                    self.curr_def = old_def;
                }
                Expr::Call(call) => {
                    if let Some((objid, kind)) = call
                        .callee
                        .as_expr()
                        .and_then(|expr| as_resolver(expr, self.res, self.curr_mod))
                    {
                        match kind {
                            ResolverDef::FnDef => self.visit_call_expr(call),
                            ResolverDef::Handler if call.args.is_empty() => {
                                self.res.get_or_overwrite_sym(
                                    id,
                                    self.curr_mod,
                                    DefKind::ResolverHandler(objid),
                                );
                            }
                            ResolverDef::Handler => warn!("unsupported getDefinitions invocation"),
                        }
                    }
                    // Registration reads the call's own arguments; the callee can still
                    // contain registrations, as in `(() => { resolver.define(...) })()`.
                    if let Callee::Expr(callee) = &call.callee {
                        callee.visit_children_with(self);
                    }
                }
                Expr::Object(lit @ ObjectLit { props, .. }) => {
                    let def_id =
                        self.res
                            .get_or_overwrite_sym(id, self.curr_mod, DefKind::GlobalObj(()));
                    let old_def = self.curr_def.replace(def_id);
                    let coerces = coerces_to_default_tag_lit(lit);
                    self.res
                        .def_mut(def_id)
                        .expect_class()
                        .coerces_to_default_tag = coerces;
                    if is_static_invocation_object(lit) {
                        self.res.static_invocation_objects.insert(def_id);
                    }
                    // TODO:add parent
                    for prop in props {
                        match prop {
                            // TODO: track 'spreaded' objects
                            PropOrSpread::Spread(_) => {}
                            PropOrSpread::Prop(prop) => match &**prop {
                                Prop::Shorthand(id) => {
                                    let id = id.to_id();
                                    let sym = id.0.clone();
                                    let new_def = self.get_or_insert_sym(id);
                                    self.res
                                        .def_mut(def_id)
                                        .expect_class()
                                        .pub_members
                                        .push((sym, new_def));
                                }
                                Prop::KeyValue(KeyValueProp { key, value }) => {
                                    if let sym @ Some(_) = key.as_symbol() {
                                        let defid = match &**value {
                                            Expr::Ident(id) => Some(
                                                self.res
                                                    .get_or_insert_sym(id.to_id(), self.curr_mod),
                                            ),
                                            Expr::Fn(_) | Expr::Arrow(_) => {
                                                Some(self.res.add_anonymous(
                                                    key.expect_symbol(),
                                                    AnonType::Closure,
                                                    self.curr_mod,
                                                ))
                                            }
                                            Expr::Member(member) => static_callback_member(
                                                member,
                                                self.res,
                                                self.curr_mod,
                                            ),
                                            _ => None,
                                        };
                                        let cls = self.res.def_mut(def_id).expect_class();
                                        cls.pub_members.extend(sym.zip(defid));
                                    }
                                }
                                Prop::Assign(AssignProp { key, .. }) => {
                                    let obj_sym = self.res.def_name(def_id);
                                    warn!("object {obj_sym} invalid assign prop {:?}", &key.sym);
                                }
                                // TODO: track these
                                Prop::Getter(_) | Prop::Setter(_) => {}
                                Prop::Method(MethodProp { key, function }) => {
                                    if let Some(sym) = key.as_symbol() {
                                        let def_id_function = self.res.add_anonymous(
                                            sym.clone(),
                                            AnonType::Closure,
                                            self.curr_mod,
                                        );
                                        self.res
                                            .def_mut(def_id)
                                            .expect_class()
                                            .pub_members
                                            .push((sym, def_id_function));
                                    }
                                    self.visit_function(function);
                                }
                            },
                        }
                    }
                }
                Expr::New(NewExpr { callee, .. }) => {
                    let Some(callee_id) = callee.as_ident() else {
                        expr.visit_children_with(self);
                        return;
                    };
                    let callee_id = callee_id.to_id();
                    if Some(&ImportKind::Default)
                        == self.as_foreign_import(callee_id, "@forge/resolver")
                    {
                        self.res
                            .get_or_overwrite_sym(id, self.curr_mod, DefKind::Resolver(()));
                    }
                    expr.visit_children_with(self);
                }
                _ => {}
            }
        }
    }

    fn visit_fn_decl(&mut self, n: &FnDecl) {
        let id = n.ident.to_id();
        let _defid = self.def_function(id);
    }
}

impl ExportCollector<'_> {
    fn add_export(&mut self, def: DefRes, id: Id) -> DefId {
        let exported_sym = id.0.clone();
        let defid = self.res_table.add_sym(def, id, self.curr_mod);
        self.exports.push((exported_sym, defid));
        defid
    }

    /// Exports the module-scope binding `local` as `name`. The binding is keyed by `Id`, so a
    /// same-named variable in an inner scope is never picked up, and the declaration may come
    /// after the export.
    fn export_binding(&mut self, name: Atom, local: Id) -> DefId {
        let defid = self.res_table.get_or_insert_sym(local, self.curr_mod);
        self.exports.push((name, defid));
        defid
    }

    /// `{ a, b: c }` exports `a` and `b`, naming the bindings `a` and `c`.
    fn export_object_members(&mut self, object: &ObjectLit) {
        for prop in &object.props {
            let PropOrSpread::Prop(prop) = prop else {
                continue;
            };
            match &**prop {
                Prop::Shorthand(ident) if !self.imported.contains(&ident.to_id()) => {
                    self.export_binding(ident.sym.clone(), ident.to_id());
                }
                Prop::KeyValue(KeyValueProp { key, value }) => {
                    if let (Some(name), Expr::Ident(local)) = (key.as_symbol(), &**value)
                        && !self.imported.contains(&local.to_id())
                    {
                        self.export_binding(name, local.to_id());
                    }
                }
                _ => {}
            }
        }
    }

    /// `exports.name = local`. An imported `local` stays an opaque export.
    fn export_local_as(&mut self, name: Atom, local: &Ident) {
        if self.imported.contains(&local.to_id()) {
            self.add_export(DefRes::Undefined, name.to_id());
        } else {
            self.export_binding(name, local.to_id());
        }
    }

    fn add_default(&mut self, def: DefRes, id: Option<Id>) -> DefId {
        let defid = match id {
            Some(id) => self.res_table.add_sym(def, id, self.curr_mod),
            None => {
                self.res_table.names.push("default".into());
                self.res_table.owning_module.push(self.curr_mod);
                self.res_table.defs.push_and_get_key(def)
            }
        };
        self.default = Some(defid);
        defid
    }

    fn add_default_with_id(&mut self, def: DefRes, defid: DefId) {
        self.res_table.names.push("default".into());
        self.res_table.owning_module.push(self.curr_mod);
        self.default = Some(defid);
    }
}

// Import collector for run_resolver
impl Visit for ImportCollector<'_> {
    noop_visit_type!();

    fn visit_import_decl(&mut self, n: &ImportDecl) {
        let Str { value, .. } = &*n.src;
        let old_import = mem::replace(&mut self.current_import, value.clone());
        n.visit_children_with(self);
        self.current_import = old_import;
    }

    fn visit_import_named_specifier(&mut self, n: &ImportNamedSpecifier) {
        if n.is_type_only {
            return;
        }
        let ImportNamedSpecifier {
            local, imported, ..
        } = n;
        let local = local.to_id();
        let import_name = imported
            .as_ref()
            .map_or_else(|| local.0.clone(), export_name_to_jsword);
        match self
            .file_resolver
            .resolve_import(self.curr_mod.into(), &*self.current_import)
        {
            Ok(id) => {
                // TODO: find exported symbols
                if let Some(def_id) = self
                    .resolver
                    .resolve_local_export(ModId::from(id), &import_name)
                {
                    self.resolver.resolver.symbol_to_id.insert(
                        Symbol {
                            module: self.curr_mod,
                            id: local,
                        },
                        def_id,
                    );
                }
            }
            Err(_) => {
                let foreign_id = self.foreign_defs.push_and_get_key(ForeignItem {
                    kind: ImportKind::Named(import_name),
                    module_name: self.current_import.clone(),
                });
                self.resolver
                    .resolver
                    .add_sym(DefRes::Foreign(foreign_id), local, self.curr_mod);
            }
        }
    }

    fn visit_import_default_specifier(&mut self, n: &ImportDefaultSpecifier) {
        let local = n.local.to_id();
        match self
            .file_resolver
            .resolve_import(self.curr_mod.into(), &*self.current_import)
        {
            Ok(id) => {
                let mod_id = ModId::from(id);
                match self.resolver.default_export(mod_id) {
                    Some(def) => {
                        self.resolver.resolver.symbol_to_id.insert(
                            Symbol {
                                module: self.curr_mod,
                                id: local,
                            },
                            def,
                        );
                    }
                    None => warn!("unable to find default import for {}", &self.current_import),
                }
            }
            Err(_) => {
                let foreign_id = self.foreign_defs.push_and_get_key(ForeignItem {
                    kind: ImportKind::Default,
                    module_name: self.current_import.clone(),
                });

                self.resolver
                    .resolver
                    .add_sym(DefRes::Foreign(foreign_id), local, self.curr_mod);
            }
        };
    }

    fn visit_import_star_as_specifier(&mut self, n: &ImportStarAsSpecifier) {
        let local = n.local.to_id();
        let defkind = match self
            .file_resolver
            .resolve_import(self.curr_mod.into(), &*self.current_import)
        {
            Ok(id) => {
                let mod_id = ModId::from(id);
                DefRes::ModuleNs(mod_id)
            }
            Err(_) => {
                let foreign_id = self.foreign_defs.push_and_get_key(ForeignItem {
                    kind: ImportKind::Star,
                    module_name: self.current_import.clone(),
                });
                DefRes::Foreign(foreign_id)
            }
        };
        self.resolver
            .resolver
            .add_sym(defkind, local, self.curr_mod);
    }

    fn visit_module_item(&mut self, n: &ModuleItem) {
        if let ModuleItem::ModuleDecl(ModuleDecl::Import(n)) = n {
            n.visit_with(self);
        }
    }
}

impl Visit for GlobalCollector<'_> {
    fn visit_function(&mut self, _: &Function) {}

    fn visit_class(&mut self, _: &swc_core::ecma::ast::Class) {}

    fn visit_module(&mut self, n: &Module) {
        // we encouter 2 statements, so the defid gets reassigned every time

        let owner = self.global_id;
        let mut localdef = LocalDefiner {
            res: self.res,
            module: self.module,
            func: owner,
            body: Body::with_owner(owner),
        };
        n.visit_children_with(&mut localdef);
        let body = localdef.body;
        let mut analyzer = FunctionAnalyzer::new(
            self.res,
            self.module,
            owner,
            self.secret_packages,
            body,
            self.suspicious_remotes,
        );

        let mut all_module_items = Vec::new();

        for item in &n.body {
            match item {
                // TODO handle all cases
                ModuleItem::Stmt(stmt) => all_module_items.push(stmt.clone()),
                ModuleItem::ModuleDecl(mod_decl) => match mod_decl {
                    ModuleDecl::ExportDecl(export_decl) => {
                        all_module_items.push(Stmt::Decl(export_decl.decl.clone()))
                    }
                    ModuleDecl::ExportAll(_)
                    | ModuleDecl::ExportDefaultDecl(_)
                    | ModuleDecl::ExportDefaultExpr(_)
                    | ModuleDecl::ExportNamed(_)
                    | ModuleDecl::TsExportAssignment(_)
                    | ModuleDecl::Import(_)
                    | ModuleDecl::TsImportEquals(_)
                    | ModuleDecl::TsNamespaceExport(_) => {}
                },
            }
        }
        analyzer.lower_stmts(all_module_items.as_slice());
        let mut body = analyzer.body;

        let mut blocks_to_update: Vec<BasicBlockId> = Vec::new();
        for (id, block) in body.blocks.iter_enumerated() {
            if !block.set_term_called {
                blocks_to_update.push(id);
            }
        }
        for id in blocks_to_update {
            body.set_terminator(id, Terminator::Ret);
        }

        *self.res.def_mut(owner).expect_body() = body;
    }
}

struct StringCollector {
    strings: Vec<String>,
}

impl Visit for StringCollector {
    fn visit_str(&mut self, n: &Str) {
        self.add_str(n.value.as_str().to_string());
    }

    fn visit_tpl(&mut self, n: &Tpl) {
        self.add_str(n.quasis.iter().map(|val| val.raw.as_str()).collect());
    }
}

impl StringCollector {
    pub fn add_str(&mut self, n: String) {
        self.strings.push(n);
    }
}

impl Visit for ExportCollector<'_> {
    noop_visit_type!();
    fn visit_export_decl(&mut self, n: &ExportDecl) {
        match &n.decl {
            Decl::Class(ClassDecl { ident, .. }) => {
                let ident = ident.to_id();
                self.add_export(DefRes::Class(()), ident);
            }
            Decl::Fn(FnDecl { ident, .. }) => {
                let ident = ident.to_id();
                self.add_export(DefRes::Function(()), ident);
            }
            Decl::Var(vardecls) => {
                // TODO: handle other kinds of destructuring patterns
                for decl in &vardecls.decls {
                    if let Pat::Ident(BindingIdent { id, .. }) = &decl.name {
                        self.add_export(DefRes::Undefined, id.to_id());
                    }
                }
            }
            Decl::Using(_)
            | Decl::TsInterface(_)
            | Decl::TsTypeAlias(_)
            | Decl::TsEnum(_)
            | Decl::TsModule(_) => {}
        };
        n.visit_children_with(self);
    }

    fn visit_assign_expr(&mut self, n: &AssignExpr) {
        if let Some(ident) = ident_from_assign_expr(n) {
            if ident.sym == "module" {
                if let Some(mem_expr) = mem_expr_from_assign(n)
                    && let MemberProp::Ident(ident_property) = &mem_expr.prop
                    && ident_property.sym == "exports"
                {
                    match &*n.right {
                        Expr::Fn(FnExpr { ident, function }) => {
                            self.add_default(
                                DefRes::Function(()),
                                ident.as_ref().map(Ident::to_id),
                            );
                        }
                        Expr::Class(ClassExpr { ident, class }) => {
                            self.add_default(DefRes::Class(()), ident.as_ref().map(Ident::to_id));
                        }
                        Expr::Ident(ident) => {
                            let default_id = self.add_default(DefRes::Undefined, None);
                            // adding the default export, so we can resolve it during the lowering
                            self.res_table
                                .exported_names
                                .insert((ident.sym.clone(), self.curr_mod), default_id);
                        }
                        Expr::Object(object) => self.export_object_members(object),
                        _ => {}
                    }
                }
            } else if ident.sym == "exports"
                && let Some(mem_expr) = mem_expr_from_assign(n)
                && let MemberProp::Ident(ident_property) = &mem_expr.prop
            {
                match &*n.right {
                    Expr::Fn(FnExpr { ident, function }) => {
                        self.add_export(DefRes::Function(()), ident_property.sym.to_id());
                    }
                    Expr::Class(_) => {
                        self.add_export(DefRes::Class(()), ident_property.sym.to_id());
                    }
                    Expr::Ident(local) => self.export_local_as(ident_property.sym.clone(), local),
                    _ => {}
                }
            }
        } else if let Some((name, local)) = module_exports_member_assign(n) {
            // `module.exports.x = local`
            self.export_local_as(name, local);
        }
        n.visit_children_with(self);
    }

    fn visit_named_export(&mut self, n: &NamedExport) {
        // `export { x } from './m'` is a re-export, followed by `collect_reexports`
        if n.type_only || n.src.is_some() {
            return;
        }
        for export in &n.specifiers {
            let ExportSpecifier::Named(ExportNamedSpecifier {
                orig,
                exported,
                is_type_only: false,
                ..
            }) = export
            else {
                continue;
            };
            let ModuleExportName::Ident(local) = orig else {
                continue;
            };
            if self.imported.contains(&local.to_id()) {
                continue;
            }
            let name = export_name_to_jsword(exported.as_ref().unwrap_or(orig));
            if &*name == "default" {
                continue;
            }
            self.export_binding(name, local.to_id());
        }
    }

    fn visit_module_items(&mut self, items: &[ModuleItem]) {
        // imports are hoisted, so they may follow the export that names them
        for item in items {
            if let ModuleItem::ModuleDecl(ModuleDecl::Import(import)) = item {
                for specifier in &import.specifiers {
                    let local = match specifier {
                        ImportSpecifier::Named(s) => &s.local,
                        ImportSpecifier::Default(s) => &s.local,
                        ImportSpecifier::Namespace(s) => &s.local,
                    };
                    self.imported.insert(local.to_id());
                }
            }
        }
        items.visit_children_with(self);
    }

    fn visit_ts_export_assignment(&mut self, n: &TsExportAssignment) {
        if let Expr::Object(object) = &*n.expr {
            self.export_object_members(object);
        }
        n.visit_children_with(self);
    }

    fn visit_export_all(&mut self, _: &ExportAll) {}

    fn visit_export_default_decl(&mut self, n: &ExportDefaultDecl) {
        match &n.decl {
            DefaultDecl::Class(ClassExpr { ident, .. }) => {
                self.add_default(DefRes::Class(()), ident.as_ref().map(Ident::to_id));
            }
            DefaultDecl::Fn(FnExpr { ident, .. }) => {
                self.add_default(DefRes::Function(()), ident.as_ref().map(Ident::to_id));
            }
            DefaultDecl::TsInterfaceDecl(_) => {}
        }
        n.decl.visit_children_with(self);
    }

    fn visit_export_default_expr(&mut self, n: &ExportDefaultExpr) {
        if let Expr::Ident(ident) = &*n.expr {
            let default_id = self.add_default(DefRes::Undefined, None);
            // adding the default export, so we can resolve it during the lowering
            self.res_table
                .exported_names
                .insert((ident.sym.clone(), self.curr_mod), default_id);
        }
    }
}

fn ident_from_assign_expr(n: &AssignExpr) -> Option<Ident> {
    if let Some(mem_expr) = mem_expr_from_assign(n)
        && let Expr::Ident(ident) = &*mem_expr.obj
    {
        return Some(ident.clone());
    }
    None
}

/// `module.exports.name = local`, as `(name, local)`.
fn module_exports_member_assign(n: &AssignExpr) -> Option<(Atom, &Ident)> {
    let member = mem_expr_from_assign(n)?;
    let MemberProp::Ident(name) = &member.prop else {
        return None;
    };
    let Expr::Member(object) = &*member.obj else {
        return None;
    };
    let (Expr::Ident(module), MemberProp::Ident(exports)) = (&*object.obj, &object.prop) else {
        return None;
    };
    let Expr::Ident(local) = &*n.right else {
        return None;
    };
    (module.sym == "module" && exports.sym == "exports").then(|| (name.sym.clone(), local))
}

fn mem_expr_from_assign(n: &AssignExpr) -> Option<&MemberExpr> {
    n.left.as_simple()?.as_member()
}
