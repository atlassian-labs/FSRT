#![allow(dead_code, unused)]

mod facts;
mod imports;

use std::borrow::BorrowMut;
use std::hash::Hash;
use std::iter::Zip;
use std::{borrow::Borrow, fmt, mem};
use std::{env, string};

use forge_file_resolver::{FileResolver, ForgeResolver};
use forge_utils::{FxHashMap, RequestType, ScopeUsage, create_newtype};
use std::collections::{HashMap, HashSet};

use itertools::Itertools;
use serde::{Deserialize, Serialize};
use smallvec::{SmallVec, smallvec};
use swc_core::ecma::ast::{MethodKind, PrivateMethod};
use swc_core::{
    common::{DUMMY_SP, Span, Spanned, SyntaxContext},
    ecma::{
        ast::{
            ArrayLit, ArrayPat, ArrowExpr, AssignExpr, AssignOp, AssignPat, AssignPatProp,
            AssignProp, AssignTarget, AwaitExpr, BinExpr, BindingIdent, BlockStmt, BlockStmtOrExpr,
            Bool, BreakStmt, CallExpr, Callee, ClassDecl, ClassExpr, ClassMethod, ComputedPropName,
            CondExpr, Constructor, ContinueStmt, Decl, DefaultDecl, DoWhileStmt, ExportAll,
            ExportDecl, ExportDefaultDecl, ExportDefaultExpr, ExportNamedSpecifier,
            ExportSpecifier, Expr, ExprOrSpread, ExprStmt, FnDecl, FnExpr, ForHead, ForInStmt,
            ForOfStmt, ForStmt, Function, Id, Ident, IdentName, IfStmt, Import, ImportDecl,
            ImportDefaultSpecifier, ImportNamedSpecifier, ImportStarAsSpecifier, JSXAttrName,
            JSXAttrOrSpread, JSXAttrValue, JSXElement, JSXElementChild, JSXElementName, JSXExpr,
            JSXExprContainer, JSXFragment, JSXMemberExpr, JSXNamespacedName, JSXObject,
            JSXSpreadChild, JSXText, KeyValuePatProp, KeyValueProp, LabeledStmt, Lit, MemberExpr,
            MemberProp, MetaPropExpr, MethodProp, Module, ModuleDecl, ModuleExportName, ModuleItem,
            NamedExport, NewExpr, Number, ObjectLit, ObjectPat, ObjectPatProp, OptCall,
            OptChainBase, OptChainExpr, Param, ParenExpr, Pat, PrivateName, Prop, PropName,
            PropOrSpread, RestPat, ReturnStmt, SeqExpr, SimpleAssignTarget, Stmt, Str, Super,
            SuperProp, SuperPropExpr, SwitchStmt, TaggedTpl, ThisExpr, ThrowStmt, Tpl, TplElement,
            TryStmt, TsAsExpr, TsConstAssertion, TsInstantiation, TsNonNullExpr, TsSatisfiesExpr,
            TsTypeAssertion, UnaryExpr, UpdateExpr, VarDecl, VarDeclOrExpr, VarDeclarator,
            WhileStmt, WithStmt, YieldExpr,
        },
        atoms::Atom,
        utils::ident::IdentLike,
    },
};
use tracing::{debug, field::debug, info, instrument, warn};
use typed_index_collections::{TiSlice, TiVec};

use crate::ir::VarId;
use crate::{
    ctx::ModId,
    ir::{
        Base, BasicBlockId, Body, CallFacts, CallPathPart, ConsoleMethod, Inst, Intrinsic, Literal,
        Location, Operand, Projection, RETURN_VAR, Rvalue, STARTING_BLOCK, Template, Terminator,
        VarKind, Variable,
    },
};

create_newtype! {
    pub struct FuncId(u32);
}

create_newtype! {
    pub struct ObjId(u32);
}

create_newtype! {
    pub struct DefId(u32);
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Const {
    Literal(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Value {
    Uninit,
    Unknown,
    Object(VarId),
    Const(Const),
    Phi(Vec<Const>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjKind {
    Class(ObjId),
    Lit(ObjId),
    Resolver(ObjId),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Symbol {
    pub module: ModId,
    pub id: Id,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SymbolExport {
    pub module: ModId,
    pub name: Atom,
}

#[derive(Debug, Clone, Default)]
pub struct ResolverTable {
    pub defs: TiVec<DefId, DefRes>,
    pub names: TiVec<DefId, Atom>,
    pub global: TiVec<ModId, DefId>,
    recent_names: FxHashMap<(Atom, ModId), DefId>,
    pub exported_names: FxHashMap<(Atom, ModId), DefId>,
    default_export_names: FxHashMap<(Atom, ModId), DefId>,
    pub symbol_to_id: FxHashMap<Symbol, DefId>,
    global_defid_to_value: FxHashMap<DefId, Value>,
    parent: FxHashMap<DefId, DefId>,
    pub declared_bindings: HashSet<DefId>,
    pub owning_module: TiVec<DefId, ModId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnonType {
    Obj,
    Closure,
    Unknown,
}

/// this struct is a bit of a hack, because we also use it for
/// the definition of "global" scoped object literals, i.e.
///
/// ```javascript
/// const glbl = {
///   foo: () => { ... },
///   ...
/// }
///
/// export default {
///   f1, f2, f3
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Class {
    pub def: DefId,
    pub pub_members: Vec<(Atom, DefId)>,
    constructor: Option<DefId>,
    /// Set only for an object literal that is guaranteed to coerce to `"[object Object]"`
    /// when concatenated: no spread, accessor, method, computed key, or
    /// `toString`/`valueOf`/`__proto__` key. Defaults to `false` for anything unclassified.
    pub coerces_to_default_tag: bool,
}

impl Class {
    pub fn new(def: DefId) -> Self {
        Self {
            def,
            pub_members: vec![],
            constructor: None,
            coerces_to_default_tag: false,
        }
    }

    /// Locate a property on this object.
    ///
    /// Note that this does not look up the prototype chain.
    ///
    /// # Example
    ///
    /// ```javascript
    /// const obj = {
    ///   foo: 1,
    /// };
    /// ```
    ///
    /// ```rust
    /// use forge_ir::definitions::{Class, DefId};
    ///
    /// # fn foo(obj_id: DefId) {
    /// let obj = Class::new(obj_id);
    /// obj.find_member("foo");
    /// # }
    /// ```
    pub fn find_member<N: ?Sized>(&self, name: &N) -> Option<DefId>
    where
        Atom: PartialEq<N>,
    {
        self.pub_members
            .iter()
            .find_map(|(n, d)| (*n == *name).then_some(*d))
    }
}

create_newtype! {
    pub struct ForeignId(u32);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportKind {
    Star,
    Default,
    Named(Atom),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignItem {
    pub kind: ImportKind,
    pub module_name: Atom,
}

pub type DefKey = DefKind<FuncId, ObjId, ForeignId>;
pub type DefRef<'a> = DefKind<&'a Body, &'a Class, &'a ForeignItem>;
pub type DefMut<'a> = DefKind<&'a mut Body, &'a mut Class, &'a mut ForeignItem>;
pub type DefRes<I = ForeignId> = DefKind<(), (), I>;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DefKind<F, O, I> {
    Arg,
    Function(F),
    /// The renamed [`DefId`]
    ///
    /// # Example
    ///
    /// ```javascript
    /// function foo() {}
    /// // The [`DefId`] of `foo` will be the field in [`ExportAlias`]
    /// // The [`DefKind`] of bar will be [`ExportAlias`]
    /// export { foo as bar };
    /// ```
    ExportAlias(DefId),
    GlobalObj(O),
    Class(O),
    /// any imports that are not from the current project
    Foreign(I),
    /// exported(usual) handler to the actual resolver definitions
    ///
    /// [`DefId`] should point to [`DefKind::Resolver`]
    ///
    /// # Example
    ///
    /// ```javascript
    /// import Resolver from '@forge/resolver';
    ///
    /// const resolver = new Resolver();
    ///
    /// resolver.define('handlerFunc' ({ payload, context }) => {
    ///   console.log(`payload: ${payload}, ctx: ${context}`);
    /// });
    /// // the `handler` symbol resolves to a DefId for [`DefKind::ResolverHandler`]
    /// export const handler = resolver.getDefinitions();
    /// ```
    ResolverHandler(DefId),
    /// the actual resolver object
    ///
    /// # Example
    ///
    /// ```javascript
    /// import Resolver from '@forge/resolver';
    ///
    /// const resolver = new Resolver();
    /// // `resolver` resolves to a DefId pointing to [`DefKind::Resolver`]
    /// ```
    Resolver(O),
    /// function defined on a resolver object
    ///
    /// # Example
    ///
    /// ```javascript
    /// // the `handler` symbol resolves to a DefId for [`DefKind::ResolverHandler`]
    /// resolver.define('handlerFunc', ({ payload, context }) => {}
    /// ```
    ResolverDef(DefId),
    Closure(F),
    // Example: `module` in import * as 'foo' from 'module'
    // Local modules only.
    ModuleNs(ModId),
    #[default]
    Undefined,
}

impl<F, O, I> DefKind<F, O, I> {
    pub fn expect_body(self) -> F {
        match self {
            Self::Function(f) | Self::Closure(f) => f,
            k => panic!("expected function"),
        }
    }

    pub fn expect_class(self) -> O {
        match self {
            Self::Class(c) | Self::GlobalObj(c) | Self::Resolver(c) => c,
            _ => panic!("expected class"),
        }
    }

    pub fn as_body(&self) -> Option<&F> {
        match self {
            Self::Function(f) | Self::Closure(f) => Some(f),
            _ => None,
        }
    }

    pub fn to_body(self) -> Option<F> {
        match self {
            Self::Function(f) | Self::Closure(f) => Some(f),
            _ => None,
        }
    }

    pub fn as_handler(&self) -> Option<DefId> {
        match *self {
            Self::ResolverHandler(id) => Some(id),
            _ => None,
        }
    }

    pub fn as_resolver(&self) -> Option<&O> {
        match self {
            Self::Resolver(id) => Some(id),
            _ => None,
        }
    }

    pub fn as_resolver_def(&self) -> Option<DefId> {
        match *self {
            Self::ResolverDef(id) => Some(id),
            _ => None,
        }
    }

    pub fn is_resolver_handler(&self) -> bool {
        matches!(self, Self::ResolverHandler(_))
    }
}

impl PartialEq<DefKey> for DefRes {
    fn eq(&self, other: &DefKey) -> bool {
        *other == *self
    }
}

impl PartialEq<DefRes> for DefKey {
    fn eq(&self, other: &DefRes) -> bool {
        match (*self, *other) {
            (DefKind::Function(_), DefKind::Function(())) => true,
            (DefKind::ExportAlias(l0), DefKind::ExportAlias(r0)) => l0 == r0,
            (DefKind::GlobalObj(_), DefKind::GlobalObj(())) => true,
            (DefKind::Class(_), DefKind::Class(())) => true,
            (DefKind::Foreign(l0), DefKind::Foreign(r0)) => l0 == r0,
            (DefKind::ResolverHandler(l0), DefKind::ResolverHandler(r0)) => l0 == r0,
            (DefKind::Resolver(_), DefKind::Resolver(())) => true,
            (DefKind::ResolverDef(l0), DefKind::ResolverDef(r0)) => l0 == r0,
            (DefKind::Closure(_), DefKind::Closure(())) => true,
            (DefKind::ModuleNs(l0), DefKind::ModuleNs(r0)) => l0 == r0,
            (DefKind::Arg, DefKind::Arg) => true,
            (DefKind::Undefined, DefKind::Undefined) => true,
            (
                DefKind::Function(_)
                | DefKind::Arg
                | DefKind::Undefined
                | DefKind::ExportAlias(_)
                | DefKind::GlobalObj(_)
                | DefKind::Class(_)
                | DefKind::Foreign(_)
                | DefKind::Resolver(_)
                | DefKind::ResolverHandler(_)
                | DefKind::ResolverDef(_)
                | DefKind::Closure(_)
                | DefKind::ModuleNs(_),
                _,
            ) => false,
        }
    }
}

impl Copy for DefKey {}
impl Copy for DefRes {}
impl Copy for DefRef<'_> {}

#[derive(Debug, Clone, Default)]
pub struct Definitions {
    pub defs: TiVec<DefId, DefKey>,
    funcs: TiVec<FuncId, Body>,
    pub classes: TiVec<ObjId, Class>,
    pub foreign: TiVec<ForeignId, ForeignItem>,
}

#[derive(Debug, Clone, Default)]
pub struct Environment {
    immutable_facts: facts::ImmutableFacts,
    /// Object literals whose omitted properties prevent an import proof.
    pub opaque_import_objects: HashSet<DefId>,
    pub unstable_invocation_bindings: HashSet<DefId>,
    pub invocation_aliases: HashMap<DefId, DefId>,
    /// Object literals whose properties are all identifier, shorthand, function, arrow,
    /// static member or method entries: the only registry shape whose members can be read
    /// off the literal.
    pub static_invocation_objects: HashSet<DefId>,
    /// `resolver -> object` for each `makeResolver(object)` whose members were copied from
    /// the object, which later code can still change.
    resolver_objects: HashMap<DefId, DefId>,
    pub exports: TiVec<ModId, Vec<(Atom, DefId)>>,
    pub global: TiVec<ModId, DefId>,
    pub defs: Definitions,
    pub default_exports: FxHashMap<ModId, DefId>,
    pub reexports: TiVec<ModId, ReExports>,
    pub resolver: ResolverTable,
    pub all_strings: Vec<String>,
    /// `(resolver, object)` for each `makeResolver(object)` call, whose members are
    /// copied once all modules have been lowered.
    pub resolver_configs: Vec<(DefId, DefId)>,
}

/// How deep [`Environment::resolve_export`] follows re-exports before giving up.
/// This is what keeps a circular `export { x } from` chain from looping forever.
const MAX_REEXPORT_DEPTH: u8 = 8;

/// The re-exports a module declares, with the module each one forwards to already resolved
/// through the file resolver. Specifiers whose source file is unknown are dropped.
#[derive(Debug, Clone, Default)]
pub struct ReExports {
    /// `export { orig as exported } from './m'` and `import { orig as l } from './m'; export { l as exported }`
    pub named: Vec<ReExportedName>,
    /// `export * from './m'`
    pub star: Vec<ModId>,
}

#[derive(Debug, Clone)]
pub struct ReExportedName {
    pub exported: Atom,
    pub target: ModId,
    pub orig: Atom,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntrinsicName {
    RequestJiraAny,
    RequestJiraSoftware,
    RequestJiraServiceManagement,
    RequestConfluence,
    RequestJira,
    RequestBitbucket,
    RequestGraph,
    RequestCompass(String),
    InvokeRemote(Option<String>),
    Other,
}

#[derive(Serialize, Deserialize, PartialEq, Debug, Clone, Eq)]
pub struct PackageData {
    pub package_name: String,
    pub identifier: String,
    pub method: Option<String>,
    pub secret_position: u8,
}

impl PackageData {
    /// Parses the YAML list in `secretdata.yaml`.
    pub fn parse_list(yaml: &str) -> Result<Vec<Self>, serde_yaml::Error> {
        serde_yaml::from_str(yaml)
    }
}

impl ResolverTable {
    #[inline]
    fn sym_id(&self, id: Id, module: ModId) -> Option<DefId> {
        self.symbol_to_id.get(&Symbol { module, id }).copied()
    }

    #[inline]
    fn recent_sym(&self, sym: Atom, module: ModId) -> Option<DefId> {
        self.recent_names.get(&(sym, module)).copied()
    }

    #[inline]
    fn get_default(&self, module: ModId) -> Option<DefId> {
        for (defid, sym) in self.names.iter_enumerated() {
            if sym == "default" && self.owning_module.contains(&module) {
                return Some(defid);
            }
        }
        None
    }

    #[inline]
    fn sym_kind(&self, id: Id, module: ModId) -> Option<DefRes> {
        let def = self.sym_id(id, module)?;
        self.defs.get(def).copied()
    }

    #[inline]
    fn reserve_symbol(&mut self, id: Id, module: ModId) -> DefId {
        self.add_sym(DefRes::default(), id, module)
    }

    #[inline]
    pub fn get_or_insert_sym(&mut self, id: Id, module: ModId) -> DefId {
        let defid = self
            .sym_id(id.clone(), module)
            .unwrap_or_else(|| self.reserve_symbol(id.clone(), module));
        self.recent_names.insert((id.0, module), defid);
        defid
    }

    #[inline]
    fn get_sym(&mut self, id: Id, module: ModId) -> Option<DefId> {
        self.sym_id(id.clone(), module)
    }

    fn reserve_def(&mut self, name: Atom, module: ModId) -> DefId {
        self.defs.push_and_get_key(DefRes::default());
        self.names.push_and_get_key(name);
        self.owning_module.push_and_get_key(module)
    }

    fn add_anon(&mut self, def: DefRes, name: Atom, module: ModId) -> DefId {
        let defid = self.defs.push_and_get_key(def);
        let defid2 = self.owning_module.push_and_get_key(module);
        debug_assert_eq!(
            defid, defid2,
            "inconsistent state while inserting 1 {}",
            &*name
        );
        let defid3 = self.names.push_and_get_key(name);
        debug_assert_eq!(
            defid,
            defid3,
            "inconsistent state while inserting 2 {}",
            self.names.last().unwrap()
        );
        defid
    }

    pub fn add_sym(&mut self, def: DefRes, id: Id, module: ModId) -> DefId {
        let defid = self.defs.push_and_get_key(def);
        let defid2 = self.owning_module.push_and_get_key(module);
        debug_assert_eq!(
            defid, defid2,
            "inconsistent state while inserting 3 {}",
            id.0
        );
        let sym = id.0.clone();
        self.symbol_to_id.insert(Symbol { id, module }, defid2);
        self.recent_names.insert((sym.clone(), module), defid2);
        let defid3 = self.names.push_and_get_key(sym);
        debug_assert_eq!(
            defid,
            defid3,
            "inconsistent state while inserting 4 {}",
            self.names.last().unwrap()
        );
        defid
    }
}

pub trait AsSymbol {
    fn expect_symbol(&self) -> Atom {
        self.as_symbol().unwrap()
    }
    fn as_symbol(&self) -> Option<Atom>;
}

impl AsSymbol for PropName {
    fn as_symbol(&self) -> Option<Atom> {
        match self {
            PropName::Str(Str { value: sym, .. }) | PropName::Ident(IdentName { sym, .. }) => {
                Some(sym.clone())
            }
            PropName::Num(_) | PropName::Computed(_) | PropName::BigInt(_) => None,
        }
    }
}

impl Environment {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn next_key(&self) -> DefId {
        self.resolver.defs.next_key()
    }

    #[inline]
    pub fn try_add_parent(&mut self, child: DefId, parent: DefId) {
        self.resolver.parent.entry(child).or_insert(parent);
    }

    #[inline]
    pub fn add_parent(&mut self, child: DefId, parent: DefId) {
        self.resolver.parent.insert(child, parent);
    }

    /// The lexical body that declares a binding, independent of its writes.
    pub fn binding_owner(&self, binding: DefId) -> Option<DefId> {
        self.resolver.parent.get(&binding).copied()
    }

    pub fn overwrite_def(&mut self, def: DefId, res: DefRes) {
        let key = self.new_key_from_res(def, res);
        self.defs.defs[def] = key;
    }

    #[inline]
    pub fn bodies(&self) -> impl Iterator<Item = &Body> + '_ {
        self.defs.funcs.iter()
    }

    // Mutable iterator for bodies of the environment
    #[inline]
    pub fn bodies_mut(&mut self) -> impl Iterator<Item = &mut Body> + '_ {
        self.defs.funcs.iter_mut()
    }

    /// Simplify obvious boolean branches after scanning for hardcoded secrets.
    pub fn simplify_constant_branches(&mut self) {
        for body in self.bodies_mut() {
            body.simplify_constant_branches();
        }
    }

    #[inline]
    pub fn get_object(&self, mod_id: ModId, object_id: Id) -> Option<&Class> {
        let def_id = self.get_sym(object_id, mod_id)?;
        let def_key = self.defs.defs[def_id];
        if let DefKey::Class(class) = def_key {
            return Some(&self.defs.classes[class]);
        } else if let DefKind::GlobalObj(global_obj) = def_key {
            return Some(&self.defs.classes[global_obj]);
        }
        None
    }

    #[inline]
    pub fn get_prop_from_ident(
        &self,
        mod_id: ModId,
        class_id: Id,
        method_name_ident: &Ident,
    ) -> Option<DefId> {
        let class = self.get_object(mod_id, class_id.to_id())?;
        Some(
            class
                .pub_members
                .iter()
                .find(|(name, defid)| *name == method_name_ident.sym)?
                .1,
        )
    }

    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub fn get_or_insert_sym(&mut self, id: Id, module: ModId) -> DefId {
        let def_id = self.resolver.get_or_insert_sym(id, module);
        let def_id2 = self.defs.defs.get(def_id).copied().map_or_else(
            || self.defs.defs.push_and_get_key(DefKey::default()),
            |_| def_id,
        );
        debug_assert_eq!(def_id, def_id2, "resolver and defs out of sync");
        def_id
    }

    #[inline]
    pub fn get_sym(&self, id: Id, module: ModId) -> Option<DefId> {
        self.resolver.sym_id(id, module)
    }

    #[inline]
    fn recent_sym(&self, sym: Atom, module: ModId) -> Option<DefId> {
        self.resolver.recent_sym(sym, module)
    }

    #[inline]
    pub fn get_all_functions(&self) -> Vec<DefId> {
        self.defs.get_all_functions()
    }

    #[inline]
    pub fn get_all_functions_and_closures(&self) -> Vec<DefId> {
        self.defs.get_all_functions_and_closures()
    }

    #[inline]
    fn reserve_global_scope(&mut self, module: ModId) -> DefId {
        let defid = self.add_anonymous("__GLOBAL", AnonType::Closure, module);
        self.global.insert(module, defid);
        defid
    }

    #[inline]
    pub fn get_or_reserve_global_scope(&mut self, module: ModId) -> DefId {
        if let Some(defid) = self.global.get(module) {
            *defid
        } else {
            self.reserve_global_scope(module)
        }
    }

    fn new_key_from_res(&mut self, id: DefId, res: DefRes) -> DefKey {
        match res {
            DefKind::Arg => DefKind::Arg,
            DefKind::Function(_) => {
                let func_id = self.defs.funcs.push_and_get_key(Body::with_owner(id));
                DefKind::Function(func_id)
            }
            DefKind::Closure(_) => {
                let closure_id = self.defs.funcs.push_and_get_key(Body::with_owner(id));
                DefKind::Closure(closure_id)
            }
            DefKind::GlobalObj(_) => {
                let obj_id = self.defs.classes.push_and_get_key(Class::new(id));
                DefKind::GlobalObj(obj_id)
            }
            DefKind::Class(_) => {
                let class_id = self.defs.classes.push_and_get_key(Class::new(id));
                DefKind::Class(class_id)
            }
            DefKind::Resolver(_) => {
                let obj_id = self.defs.classes.push_and_get_key(Class::new(id));
                DefKind::Resolver(obj_id)
            }
            DefKind::ExportAlias(i) => DefKind::ExportAlias(i),
            DefKind::Foreign(i) => DefKind::Foreign(i),
            DefKind::ResolverHandler(i) => DefKind::ResolverHandler(i),
            DefKind::ResolverDef(i) => DefKind::ResolverDef(i),
            DefKind::ModuleNs(i) => DefKind::ModuleNs(i),
            DefKind::Undefined => DefKind::Undefined,
        }
    }

    pub fn add_class_method(&mut self, n: PropName, class_def: DefId, owner: DefId) {
        if let DefKind::Class(class) = self.def_mut(class_def)
            && let PropName::Ident(ident) = &n
        {
            class.pub_members.push((ident.sym.to_owned(), owner));
        }
    }

    pub fn add_anonymous(&mut self, name: impl Into<Atom>, kind: AnonType, module: ModId) -> DefId {
        match kind {
            AnonType::Obj => {
                let id = self
                    .resolver
                    .add_anon(DefRes::GlobalObj(()), name.into(), module);
                let obj_id = self.defs.classes.push_and_get_key(Class::new(id));
                let id2 = self.defs.defs.push_and_get_key(DefKind::GlobalObj(obj_id));
                debug_assert_eq!(id, id2);
                id
            }
            AnonType::Closure => {
                let name = name.into();
                let id = self.resolver.add_anon(DefRes::Closure(()), name, module);
                let func_id = self.defs.funcs.push_and_get_key(Body::with_owner(id));
                let id2 = self.defs.defs.push_and_get_key(DefKind::Closure(func_id));
                debug_assert_eq!(id, id2);
                id
            }
            AnonType::Unknown => {
                let id = self
                    .resolver
                    .add_anon(DefRes::Undefined, name.into(), module);
                let id2 = self.defs.defs.push_and_get_key(DefKind::Undefined);
                debug_assert_eq!(id, id2);
                id
            }
        }
    }

    pub fn module_export<I: PartialEq<str> + ?Sized>(
        &self,
        module: ModId,
        export_name: &I,
    ) -> Option<DefId> {
        if *export_name == *"default" {
            self.default_export(module)
        } else {
            self.exports[module]
                .iter()
                .find_map(|(ident, defid)| (*export_name == **ident).then_some(*defid))
        }
    }

    #[inline]
    pub fn get_or_overwrite_sym(&mut self, id: Id, module: ModId, kind: DefRes) -> DefId {
        let defid = self.resolver.get_or_insert_sym(id, module);
        self.resolver.defs[defid] = kind;
        match self.defs.defs.get(defid).copied() {
            Some(key) if key == kind => return defid,
            Some(_) => {
                let key = self.new_key_from_res(defid, kind);
                self.defs.defs[defid] = key;
            }
            None => {
                let key = self.new_key_from_res(defid, kind);
                let def2 = self.defs.defs.push_and_get_key(key);
                debug_assert_eq!(defid, def2);
            }
        }
        defid
    }

    /// Finds what `module` exports as `name`, following `export { x } from`, `export *` and
    /// `import { x } from; export { x }` into other modules.
    ///
    /// Mirrors ES module semantics where it matters for picking the right definition:
    /// a module's own export wins over `export *`, `export *` never forwards `default`, and a
    /// name supplied by two different `export *` sources is ambiguous and so resolves to nothing.
    /// Following stops at [`MAX_REEXPORT_DEPTH`] and on cycles.
    pub fn resolve_export(&self, module: ModId, name: &str) -> Option<DefId> {
        self.resolve_export_inner(module, name, 0, &mut Vec::new())
    }

    fn resolve_export_inner(
        &self,
        module: ModId,
        name: &str,
        depth: u8,
        visiting: &mut Vec<(ModId, String)>,
    ) -> Option<DefId> {
        if depth > MAX_REEXPORT_DEPTH || visiting.iter().any(|(m, n)| *m == module && n == name) {
            return None;
        }
        // a module's own export always wins over `export *`, whatever its value
        if let Some(def) = self.module_export(module, name) {
            return Some(def);
        }
        let reexports = self.reexports.get(module)?;
        visiting.push((module, name.to_owned()));
        let resolved = self.resolve_forwarded_export(reexports, name, depth, visiting);
        visiting.pop();
        resolved
    }

    fn resolve_forwarded_export(
        &self,
        reexports: &ReExports,
        name: &str,
        depth: u8,
        visiting: &mut Vec<(ModId, String)>,
    ) -> Option<DefId> {
        for forwarded in reexports.named.iter().filter(|r| *r.exported == *name) {
            if let Some(def) =
                self.resolve_export_inner(forwarded.target, &forwarded.orig, depth + 1, visiting)
            {
                return Some(def);
            }
        }
        if name == "default" {
            return None;
        }
        let mut found: Option<DefId> = None;
        for &target in &reexports.star {
            let Some(def) = self.resolve_export_inner(target, name, depth + 1, visiting) else {
                continue;
            };
            match found {
                None => found = Some(def),
                Some(prev) if self.resolve_alias(prev) == self.resolve_alias(def) => {}
                Some(_) => return None,
            }
        }
        found
    }

    /// Whether a checker can start from `def`: it is a function body, or a resolver
    /// with at least one registered callback.
    pub fn is_analyzable_entry(&self, def: DefId) -> bool {
        let def = self.resolve_alias(def);
        self.def_ref(def).as_body().is_some() || !self.resolver_defs(def).is_empty()
    }

    /// Whether `def` is a value the definitions cannot see through, such as
    /// `const renamed = registry.getDefinitions()`.
    pub fn is_unresolved(&self, def: DefId) -> bool {
        matches!(self.def_ref(self.resolve_alias(def)), DefKind::Undefined)
    }

    #[inline]
    pub fn default_export(&self, module: ModId) -> Option<DefId> {
        self.default_exports.get(&module).copied()
    }

    #[inline]
    pub fn is_undeclared_global(&self, def: DefId) -> bool {
        matches!(self.def_ref(def), DefKind::Undefined)
            && !self.resolver.declared_bindings.contains(&def)
    }

    pub fn def_name(&self, def: DefId) -> &str {
        &self.resolver.names[def]
    }

    #[inline]
    pub fn module_exports(&self, module: ModId) -> impl Iterator<Item = (&str, DefId)> + '_ {
        self.exports[module].iter().map(|(k, v)| (&**k, *v))
    }

    #[inline]
    pub fn def_ref(&self, def: DefId) -> DefRef<'_> {
        match self.defs.defs[def] {
            DefKind::Arg => DefKind::Arg,
            DefKind::Function(f) => {
                let body = &self.defs.funcs[f];
                DefKind::Function(body)
            }
            DefKind::ExportAlias(d) => DefKind::ExportAlias(d),
            DefKind::GlobalObj(id) => {
                let class = &self.defs.classes[id];
                DefKind::GlobalObj(class)
            }
            DefKind::Class(id) => {
                let class = &self.defs.classes[id];
                DefKind::Class(class)
            }
            DefKind::Foreign(id) => {
                let foreign = &self.defs.foreign[id];
                DefKind::Foreign(foreign)
            }
            DefKind::ResolverHandler(id) => DefKind::ResolverHandler(id),
            DefKind::Resolver(id) => {
                let class = &self.defs.classes[id];
                DefKind::Resolver(class)
            }
            DefKind::ResolverDef(id) => DefKind::ResolverDef(id),
            DefKind::Closure(id) => {
                let body = &self.defs.funcs[id];
                DefKind::Closure(body)
            }
            DefKind::ModuleNs(id) => DefKind::ModuleNs(id),
            DefKind::Undefined => DefKind::Undefined,
        }
    }

    pub fn lookup_prop(&self, obj: DefId, prop: &Atom) -> Option<DefId> {
        match self.def_ref(obj) {
            DefKind::GlobalObj(obj) | DefKind::Class(obj) | DefKind::Resolver(obj) => {
                obj.find_member(prop)
            }
            DefKind::ExportAlias(def) | DefKind::ResolverHandler(def) => {
                self.lookup_prop(def, prop)
            }
            DefKind::ModuleNs(mid) => self.module_export(mid, prop),
            // FIXME: fully resolve foreign items here as well
            DefKind::Foreign(_)
            | DefKind::Arg
            | DefKind::Function(_)
            | DefKind::Closure(_)
            | DefKind::ResolverDef(_)
            | DefKind::Undefined => None,
        }
    }

    #[inline]
    pub fn sym_to_id(&self, id: Id, module: ModId) -> Option<DefId> {
        let sym = Symbol { module, id };
        self.resolver.symbol_to_id.get(&sym).copied()
    }

    #[inline]
    pub fn sym_to_def(&self, id: Id, module: ModId) -> Option<DefRef<'_>> {
        self.resolver.sym_id(id, module).map(|id| self.def_ref(id))
    }

    #[inline]
    fn sym_to_def_mut(&mut self, id: Id, module: ModId) -> Option<DefMut<'_>> {
        self.resolver.sym_id(id, module).map(|id| self.def_mut(id))
    }

    #[inline]
    pub fn def_mut(&mut self, def: DefId) -> DefMut<'_> {
        match self.defs.defs[def] {
            DefKind::Arg => DefKind::Arg,
            DefKind::Function(f) => {
                let body = &mut self.defs.funcs[f];
                DefKind::Function(body)
            }
            DefKind::ExportAlias(d) => DefKind::ExportAlias(d),
            DefKind::GlobalObj(id) => {
                let class = &mut self.defs.classes[id];
                DefKind::GlobalObj(class)
            }
            DefKind::Class(id) => {
                let class = &mut self.defs.classes[id];
                DefKind::Class(class)
            }
            DefKind::Foreign(id) => {
                let foreign = &mut self.defs.foreign[id];
                DefKind::Foreign(foreign)
            }
            DefKind::ResolverHandler(id) => DefKind::ResolverHandler(id),
            DefKind::Resolver(id) => {
                let class = &mut self.defs.classes[id];
                DefKind::Resolver(class)
            }
            DefKind::ResolverDef(id) => DefKind::ResolverDef(id),
            DefKind::Closure(id) => {
                let body = &mut self.defs.funcs[id];
                DefKind::Closure(body)
            }
            DefKind::ModuleNs(id) => DefKind::ModuleNs(id),
            DefKind::Undefined => DefKind::Undefined,
        }
    }

    // takes in Definition ID and returns tuple with import module and type of import
    pub fn as_foreign_import(&self, def: DefId) -> Option<(Atom, ImportKind)> {
        let DefKind::Foreign(f) = self.def_ref(def) else {
            return None;
        };
        Some((f.module_name.clone(), f.kind.clone()))
    }

    /// Check if def is exported from the foreign module specified in `module_name`.
    pub fn is_imported_from(&self, def: DefId, module_name: &str) -> Option<&ImportKind> {
        match self.def_ref(def) {
            DefKind::Foreign(f) if f.module_name == *module_name => Some(&f.kind),
            _ => None,
        }
    }

    /// The module and import form of a binding imported from an unresolved package.
    pub fn foreign_import(&self, def: DefId) -> Option<(&str, &ImportKind)> {
        match self.def_ref(def) {
            DefKind::Foreign(f) => Some((&f.module_name, &f.kind)),
            _ => None,
        }
    }

    pub fn is_expr_imported_from(&self, n: &Expr, module: ModId) -> Option<&ImportKind> {
        if let Expr::Call(CallExpr {
            callee: Callee::Expr(expr),
            ..
        }) = n
            && let Expr::Ident(id) = &**expr
            && let Some(defid) = self.recent_sym(id.sym.clone(), module)
        {
            return self.is_imported_from(defid, "@forge/api");
        }
        None
    }

    /// An exported resolver instance alone is not an invocation adapter.
    pub fn invocation_target(&self, mut def: DefId) -> Option<DefId> {
        let mut seen = HashSet::new();
        while seen.insert(def) {
            if self.unstable_invocation_bindings.contains(&def) {
                return None;
            }
            if let Some(target) = self.invocation_aliases.get(&def) {
                def = *target;
                continue;
            }
            let target = self.resolve_alias(def);
            if target == def {
                return Some(def);
            }
            def = target;
        }
        None
    }

    pub fn invocation_binding_is_stable(&self, def: DefId) -> bool {
        self.invocation_target(def).is_some()
    }

    pub fn verified_resolver_defs(&self, def: DefId) -> Vec<(Atom, DefId)> {
        let Some(target) = self.invocation_target(def) else {
            warn!("mutated resolver handler");
            return vec![];
        };
        if !self.is_resolver_handler(def) {
            return vec![];
        }
        let DefKind::Resolver(class) = self.def_ref(target) else {
            warn!("unsupported resolver object");
            return vec![];
        };
        // A `makeResolver(object)` registry was copied from the object, and later code can
        // still change the object: it must be a literal that was never written or passed on.
        if let Some(&object) = self.resolver_objects.get(&target)
            && !(self.static_invocation_objects.contains(&object)
                && self.invocation_target(object).is_some())
        {
            warn!("unsupported or mutated makeResolver object");
            return vec![];
        }
        let members = &class.pub_members;
        members
            .iter()
            .filter_map(|(name, callback)| {
                if let Some(callback) = self.invocation_target(*callback)
                    && self.def_ref(callback).as_body().is_some()
                {
                    return Some((name.clone(), callback));
                }
                warn!("unresolved or mutated resolver callback {name}");
                None
            })
            .collect()
    }

    /// Whether `def` is an object some `makeResolver(object)` copied its members from.
    pub fn is_resolver_object(&self, def: DefId) -> bool {
        self.resolver_objects.values().any(|object| *object == def)
    }

    pub fn is_resolver_handler(&self, mut def: DefId) -> bool {
        let mut seen = HashSet::new();
        while seen.insert(def) {
            if let Some(target) = self.invocation_aliases.get(&def) {
                def = *target;
                continue;
            }
            match self.def_ref(def) {
                DefKind::ResolverHandler(_) => return true,
                DefKind::ExportAlias(next) => def = next,
                _ => return false,
            }
        }
        false
    }

    pub fn resolve_alias(&self, def: DefId) -> DefId {
        match self.def_ref(def) {
            DefKind::Arg
            | DefKind::GlobalObj(_)
            | DefKind::Class(_)
            | DefKind::Foreign(_)
            | DefKind::Resolver(_)
            | DefKind::ModuleNs(_)
            | DefKind::Undefined
            | DefKind::Closure(_)
            | DefKind::Function(_) => def,
            DefKind::ExportAlias(def)
            | DefKind::ResolverDef(def)
            | DefKind::ResolverHandler(def) => self.resolve_alias(def),
        }
    }

    /// Gives each resolver created for `makeResolver(object)` the members of the object
    /// literal the identifier resolves to. An identifier that does not resolve to an
    /// object literal registers nothing.
    pub fn register_resolver_configs(&mut self) {
        for (resolver, object) in std::mem::take(&mut self.resolver_configs) {
            let object = self.resolve_alias(object);
            let DefKind::GlobalObj(config) = self.def_ref(object) else {
                warn!("unsupported makeResolver object (not a static object literal)");
                continue;
            };
            let members = config.pub_members.clone();
            self.resolver_objects.insert(resolver, object);
            self.def_mut(resolver).expect_class().pub_members = members;
        }
    }

    #[instrument(level = "debug", skip(self))]
    pub fn resolver_defs(&self, def: DefId) -> Vec<(Atom, DefId)> {
        let def = {
            let new_def = self.resolve_alias(def);
            #[cfg(debug_assertions)]
            if new_def != def {
                debug!(new = ?new_def, old = ?def, "resolved alias");
            }
            new_def
        };
        // TODO: return an iterator instead of a Vec
        let defkind = self.def_ref(def);
        if let DefKind::Resolver(class) = defkind {
            class
                .pub_members
                .iter()
                .map(|(k, v)| (k.clone(), self.resolve_alias(*v)))
                .collect()
        } else {
            debug!(?defkind, "not a resolver");
            vec![]
        }
    }

    pub fn resolve_local_export(&self, module: ModId, name: &Atom) -> Option<DefId> {
        match &**name {
            "default" => self.default_exports.get(&module).copied(),
            _ => self.exports.get(module).and_then(|exports| {
                exports
                    .iter()
                    .find_map(|&(ref export, def_id)| (*export == *name).then_some(def_id))
            }),
        }
    }
}

impl Definitions {
    pub fn new(
        res: impl IntoIterator<Item = (DefId, DefRes)>,
        foreign: TiVec<ForeignId, ForeignItem>,
    ) -> Self {
        let mut funcs = TiVec::new();
        let mut classes = TiVec::new();
        let defs: TiVec<_, _> = res
            .into_iter()
            .map(|(id, def)| match def {
                DefKind::Arg => DefKind::Arg,
                DefKind::Function(_) => {
                    let fid = funcs.push_and_get_key(Body::with_owner(id));
                    DefKind::Function(fid)
                }
                DefKind::ExportAlias(d) => DefKind::ExportAlias(d),
                DefKind::GlobalObj(_) => {
                    let objid = classes.push_and_get_key(Class::new(id));
                    DefKind::GlobalObj(objid)
                }
                DefKind::Class(_) => {
                    let objid = classes.push_and_get_key(Class::new(id));
                    DefKind::Class(objid)
                }
                DefKind::Foreign(d) => DefKind::Foreign(d),
                DefKind::ResolverHandler(d) => DefKind::ResolverHandler(d),
                DefKind::Resolver(_) => {
                    let objid = classes.push_and_get_key(Class::new(id));
                    DefKind::Resolver(objid)
                }
                DefKind::ResolverDef(d) => DefKind::ResolverDef(d),
                DefKind::Closure(_) => {
                    let fid = funcs.push_and_get_key(Body::with_owner(id));
                    DefKind::Closure(fid)
                }
                DefKind::ModuleNs(d) => DefKind::ModuleNs(d),
                DefKind::Undefined => DefKind::Undefined,
            })
            .collect();
        Self {
            defs,
            funcs,
            classes,
            foreign,
        }
    }

    pub fn get_all_functions(&self) -> Vec<DefId> {
        self.defs
            .iter_enumerated()
            .filter(|(defid, defkind)| defkind == &&DefKind::Function(()))
            .map(|(defid, defkind)| defid)
            .collect_vec()
    }

    /// Returns all `DefId`s with function bodies, including closures (class methods, arrow fns).
    pub fn get_all_functions_and_closures(&self) -> Vec<DefId> {
        self.defs
            .iter_enumerated()
            .filter(|(_defid, defkind)| {
                defkind == &&DefKind::Function(()) || defkind == &&DefKind::Closure(())
            })
            .map(|(defid, _defkind)| defid)
            .collect_vec()
    }
}

pub trait Database<K> {
    type Value;
    fn get(&self, key: K) -> Option<&Self::Value>;
    fn get_mut(&mut self, key: K) -> Option<&mut Self::Value>;
}

impl Database<ForeignId> for Definitions {
    type Value = ForeignItem;
    fn get(&self, key: ForeignId) -> Option<&Self::Value> {
        self.foreign.get(key)
    }

    fn get_mut(&mut self, key: ForeignId) -> Option<&mut Self::Value> {
        self.foreign.get_mut(key)
    }
}

pub trait AsId {
    fn as_id(&self) -> Id;
}

pub fn export_name_to_jsword(expname: &ModuleExportName) -> Atom {
    match expname {
        ModuleExportName::Ident(ident) => ident.to_id().0,
        ModuleExportName::Str(str) => str.value.clone(),
    }
}

impl ObjKind {
    #[inline]
    fn into_inner(self) -> ObjId {
        match self {
            ObjKind::Lit(id) | ObjKind::Resolver(id) | ObjKind::Class(id) => id,
        }
    }

    #[inline]
    fn as_defkind(&self) -> DefKey {
        match *self {
            ObjKind::Class(id) => DefKey::Class(id),
            ObjKind::Lit(id) => DefKey::GlobalObj(id),
            ObjKind::Resolver(id) => DefKey::Resolver(id),
        }
    }
}

impl DefKey {
    #[inline]
    fn as_objkind(&self) -> Option<ObjKind> {
        match *self {
            DefKey::Class(id) => Some(ObjKind::Class(id)),
            DefKey::Resolver(id) => Some(ObjKind::Resolver(id)),
            DefKey::GlobalObj(id) => Some(ObjKind::Lit(id)),
            DefKey::Function(_)
            | DefKey::ResolverDef(_)
            | DefKey::Closure(_)
            | DefKey::Arg
            | DefKey::ExportAlias(_)
            | DefKey::ResolverHandler(_)
            | DefKey::ModuleNs(_)
            | DefKey::Foreign(_)
            | DefKey::Undefined => None,
        }
    }
}

impl<F, O, I> fmt::Display for DefKind<F, O, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DefKind::Class(_) => write!(f, "class"),
            DefKind::ResolverDef(_) => write!(f, "resolver def"),
            DefKind::Resolver(_) => write!(f, "resolver"),
            DefKind::Arg => write!(f, "argument"),
            DefKind::GlobalObj(_) => write!(f, "object literal"),
            DefKind::Function(_) => write!(f, "function"),
            DefKind::Closure(_) => write!(f, "closure"),
            DefKind::ExportAlias(_) => write!(f, "export alias"),
            DefKind::ResolverHandler(_) => write!(f, "resolver handler"),
            DefKind::ModuleNs(_) => write!(f, "module namespace"),
            DefKind::Foreign(_) => write!(f, "foreign"),
            DefKind::Undefined => write!(f, "undefined"),
        }
    }
}

impl fmt::Display for ImportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportKind::Star => write!(f, "*"),
            ImportKind::Default => write!(f, "default"),
            ImportKind::Named(sym) => write!(f, "{}", &**sym),
        }
    }
}

impl fmt::Display for ForeignItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "import {} from {}", self.kind, &*self.module_name)
    }
}

impl From<ObjKind> for DefKey {
    #[inline]
    fn from(value: ObjKind) -> Self {
        value.as_defkind()
    }
}

impl AsId for ModuleExportName {
    fn as_id(&self) -> Id {
        match self {
            ModuleExportName::Ident(ident) => ident.to_id(),
            ModuleExportName::Str(str) => (str.value.clone(), SyntaxContext::empty()),
        }
    }
}

impl DefId {
    #[inline]
    pub fn new(raw: u32) -> Self {
        Self(raw)
    }
}

impl PartialEq<str> for ImportKind {
    fn eq(&self, other: &str) -> bool {
        match self {
            ImportKind::Star => false,
            ImportKind::Default => other == "default",
            ImportKind::Named(name) => name == other,
        }
    }
}

impl PartialEq<str> for Value {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        match self {
            Self::Const(Const::Literal(s)) => **s == *other,
            Self::Phi(v) if !v.is_empty() => v.iter().all(|x| *x == *other),
            Self::Uninit | Self::Unknown | Self::Object(_) | Self::Phi(_) => false,
        }
    }
}

impl PartialEq<Value> for str {
    #[inline]
    fn eq(&self, other: &Value) -> bool {
        *other == *self
    }
}

impl PartialEq<str> for Const {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        match self {
            Self::Literal(s) => **s == *other,
        }
    }
}

impl PartialEq<Const> for str {
    #[inline]
    fn eq(&self, other: &Const) -> bool {
        *other == *self
    }
}
