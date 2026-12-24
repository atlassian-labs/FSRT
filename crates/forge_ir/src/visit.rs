//! AST visitors that share one compiled traversal.
//!
//! swc's `Visit` is generic: every implementation compiles its own walk over the whole AST, about
//! 560 functions each. The [`Visit`] here has the same shape, but its implementations are called
//! through `dyn` by a single [`Walker`], so a visitor only costs the methods it overrides.
//!
//! To override a node type that is not listed yet, add it to `visitor!` below.

use swc_core::ecma::{
    ast::*,
    visit::{Visit as SwcVisit, VisitWith as SwcVisitWith},
};

/// Same names and meaning as swc's `VisitWith`, for the visitors of this module.
pub(crate) trait VisitWith {
    /// Calls the visitor's method for this node.
    fn visit_with(&self, visitor: &mut dyn DynVisit);
    /// Visits the children of this node.
    fn visit_children_with(&self, visitor: &mut dyn DynVisit);
}

impl<T: ?Sized + for<'v> SwcVisitWith<Walker<'v>>> VisitWith for T {
    fn visit_with(&self, visitor: &mut dyn DynVisit) {
        SwcVisitWith::visit_with(self, &mut Walker(visitor));
    }

    fn visit_children_with(&self, visitor: &mut dyn DynVisit) {
        SwcVisitWith::visit_children_with(self, &mut Walker(visitor));
    }
}

/// The only swc visitor in the crate: forwards the overridable nodes and walks everything else.
pub(crate) struct Walker<'v>(&'v mut dyn DynVisit);

/// Skips TypeScript types, like swc's macro of the same name.
macro_rules! noop_visit_type {
    () => {
        fn skips_types(&self) -> bool {
            true
        }
    };
}
pub(crate) use noop_visit_type;

macro_rules! visitor {
    (
        nodes { $($method:ident: $node:ty,)* }
        types { $($ts_method:ident: $ts_node:ty,)* }
    ) => {
        /// Each method visits the node's children unless it is overridden.
        pub(crate) trait Visit: Sized {
            /// Whether to leave out TypeScript types; see [`noop_visit_type`].
            fn skips_types(&self) -> bool {
                false
            }

            $(fn $method(&mut self, n: &$node) {
                VisitWith::visit_children_with(n, self);
            })*
        }

        /// Object-safe form of [`Visit`], implemented for every visitor.
        pub(crate) trait DynVisit {
            fn dyn_skips_types(&self) -> bool;
            $(fn $method(&mut self, n: &$node);)*
        }

        impl<V: Visit> DynVisit for V {
            fn dyn_skips_types(&self) -> bool {
                self.skips_types()
            }

            $(fn $method(&mut self, n: &$node) {
                Visit::$method(self, n);
            })*
        }

        impl SwcVisit for Walker<'_> {
            $(fn $method(&mut self, n: &$node) {
                self.0.$method(n);
            })*

            $(fn $ts_method(&mut self, n: &$ts_node) {
                if !self.0.dyn_skips_types() {
                    SwcVisitWith::visit_children_with(n, self);
                }
            })*
        }
    };
}

visitor! {
    nodes {
        visit_arrow_expr: ArrowExpr,
        visit_assign_expr: AssignExpr,
        visit_binding_ident: BindingIdent,
        visit_call_expr: CallExpr,
        visit_class: Class,
        visit_class_decl: ClassDecl,
        visit_class_method: ClassMethod,
        visit_constructor: Constructor,
        visit_decl: Decl,
        visit_export_all: ExportAll,
        visit_export_decl: ExportDecl,
        visit_export_default_decl: ExportDefaultDecl,
        visit_export_default_expr: ExportDefaultExpr,
        visit_expr: Expr,
        visit_fn_decl: FnDecl,
        visit_function: Function,
        visit_ident: Ident,
        visit_import_decl: ImportDecl,
        visit_import_default_specifier: ImportDefaultSpecifier,
        visit_import_named_specifier: ImportNamedSpecifier,
        visit_import_star_as_specifier: ImportStarAsSpecifier,
        visit_lit: Lit,
        visit_member_prop: MemberProp,
        visit_module: Module,
        visit_module_item: ModuleItem,
        visit_module_items: [ModuleItem],
        visit_named_export: NamedExport,
        visit_object_pat_prop: ObjectPatProp,
        visit_params: [Param],
        visit_pat: Pat,
        visit_pats: [Pat],
        visit_str: Str,
        visit_tpl: Tpl,
        visit_tpl_element: TplElement,
        visit_ts_export_assignment: TsExportAssignment,
        visit_var_declarator: VarDeclarator,
    }
    types {
        visit_accessibility: Accessibility,
        visit_true_plus_minus: TruePlusMinus,
        visit_ts_array_type: TsArrayType,
        visit_ts_call_signature_decl: TsCallSignatureDecl,
        visit_ts_conditional_type: TsConditionalType,
        visit_ts_construct_signature_decl: TsConstructSignatureDecl,
        visit_ts_constructor_type: TsConstructorType,
        visit_ts_entity_name: TsEntityName,
        visit_ts_expr_with_type_args: TsExprWithTypeArgs,
        visit_ts_fn_or_constructor_type: TsFnOrConstructorType,
        visit_ts_fn_param: TsFnParam,
        visit_ts_fn_type: TsFnType,
        visit_ts_import_type: TsImportType,
        visit_ts_index_signature: TsIndexSignature,
        visit_ts_indexed_access_type: TsIndexedAccessType,
        visit_ts_infer_type: TsInferType,
        visit_ts_interface_body: TsInterfaceBody,
        visit_ts_interface_decl: TsInterfaceDecl,
        visit_ts_intersection_type: TsIntersectionType,
        visit_ts_keyword_type: TsKeywordType,
        visit_ts_keyword_type_kind: TsKeywordTypeKind,
        visit_ts_mapped_type: TsMappedType,
        visit_ts_method_signature: TsMethodSignature,
        visit_ts_optional_type: TsOptionalType,
        visit_ts_parenthesized_type: TsParenthesizedType,
        visit_ts_property_signature: TsPropertySignature,
        visit_ts_qualified_name: TsQualifiedName,
        visit_ts_rest_type: TsRestType,
        visit_ts_this_type: TsThisType,
        visit_ts_this_type_or_ident: TsThisTypeOrIdent,
        visit_ts_tuple_type: TsTupleType,
        visit_ts_type: TsType,
        visit_ts_type_alias_decl: TsTypeAliasDecl,
        visit_ts_type_ann: TsTypeAnn,
        visit_ts_type_element: TsTypeElement,
        visit_ts_type_lit: TsTypeLit,
        visit_ts_type_operator: TsTypeOperator,
        visit_ts_type_operator_op: TsTypeOperatorOp,
        visit_ts_type_param: TsTypeParam,
        visit_ts_type_param_decl: TsTypeParamDecl,
        visit_ts_type_param_instantiation: TsTypeParamInstantiation,
        visit_ts_type_predicate: TsTypePredicate,
        visit_ts_type_query: TsTypeQuery,
        visit_ts_type_query_expr: TsTypeQueryExpr,
        visit_ts_type_ref: TsTypeRef,
        visit_ts_union_or_intersection_type: TsUnionOrIntersectionType,
        visit_ts_union_type: TsUnionType,
    }
}
