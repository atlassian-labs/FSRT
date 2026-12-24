use super::*;
use crate::ir::{CallFacts, CallPathPart, STARTING_BLOCK};
use smallvec::SmallVec;

fn define(env: &mut Environment, name: &str) -> DefId {
    let def = env.defs.defs.push_and_get_key(DefKind::Undefined);
    assert_eq!(env.resolver.names.push_and_get_key(name.into()), def);
    def
}

fn at(body: &mut Body, inst: Inst) -> Location {
    let insts = &mut body.blocks[STARTING_BLOCK].insts;
    insts.push(inst);
    Location::new(STARTING_BLOCK, insts.len() as u32 - 1)
}

fn only_body(env: &Environment) -> &Body {
    env.defs.funcs.iter().next().unwrap()
}

fn project(variable: Variable, name: &str) -> Variable {
    let mut variable = variable;
    variable.projections.push(Projection::Known(name.into()));
    variable
}

/// `const { sql } = require('@forge/sql'); <extra>; sql.prepare(query)`,
/// returning the environment, the body's index and the call's location.
fn commonjs_call(extra: impl FnOnce(&mut Body, Variable)) -> (Environment, Location) {
    let mut env = Environment::default();
    let owner = define(&mut env, "run");
    let require = define(&mut env, "require");
    let sql = define(&mut env, "sql");
    let mut body = Body::with_owner(owner);
    let require_ref = Variable::new(body.vars.push_and_get_key(VarKind::GlobalRef(require)));
    let loaded = Variable::new(body.vars.push_and_get_key(VarKind::Temp { parent: None }));
    at(
        &mut body,
        Inst::Assign(
            loaded.clone(),
            Rvalue::Call(
                Operand::Var(require_ref),
                SmallVec::from_vec(vec![Operand::Lit(Literal::Str("@forge/sql".into()))]),
            ),
        ),
    );
    let sql_var = Variable::new(body.vars.push_and_get_key(VarKind::LocalDef(sql)));
    at(
        &mut body,
        Inst::Assign(
            sql_var.clone(),
            Rvalue::Read(Operand::Var(project(loaded, "sql"))),
        ),
    );
    extra(&mut body, sql_var.clone());
    let callee = project(sql_var, "prepare");
    let result = Variable::new(body.vars.push_and_get_key(VarKind::Temp { parent: None }));
    let location = at(
        &mut body,
        Inst::Assign(
            result,
            Rvalue::Call(
                Operand::Var(callee),
                SmallVec::from_vec(vec![Operand::Lit(Literal::Str("SELECT 1".into()))]),
            ),
        ),
    );
    body.set_call_facts(
        location,
        CallFacts {
            path: vec![
                CallPathPart::Binding(sql),
                CallPathPart::Property("prepare".into()),
            ],
            root: Some(sql),
            import: None,
            recovered_import: Default::default(),
        },
    );
    env.defs.funcs.push(body);
    (env, location)
}

#[test]
fn imports_project_through_namespaces_and_join_only_when_they_agree() {
    let namespace = ("@forge/sql".into(), ImportKind::Star);
    assert_eq!(
        project_import(namespace.clone(), &[Projection::Known("default".into())]),
        Ok(Some(("@forge/sql".into(), ImportKind::Default)))
    );
    assert_eq!(
        project_import(namespace.clone(), &[Projection::Known("sql".into())]),
        Ok(Some(("@forge/sql".into(), ImportKind::Named("sql".into()))))
    );
    assert_eq!(
        project_import(namespace.clone(), &[]),
        Ok(Some(namespace.clone()))
    );
    assert_eq!(
        project_import(namespace.clone(), &[Projection::Computed(Base::This)]),
        Err(())
    );
    let other = ("other".into(), ImportKind::Default);
    assert_eq!(join_import(None, None), Ok(None));
    assert_eq!(
        join_import(Some(namespace.clone()), None),
        Ok(Some(namespace.clone()))
    );
    assert_eq!(
        join_import(Some(namespace.clone()), Some(namespace.clone())),
        Ok(Some(namespace.clone()))
    );
    assert_eq!(join_import(Some(namespace), Some(other)), Err(()));
}

#[test]
fn destructured_commonjs_require_recovers_the_import() {
    let (env, location) = commonjs_call(|_, _| {});
    let body = only_body(&env);
    assert_eq!(
        env.call_import(body, location),
        Some(("@forge/sql".into(), ImportKind::Named("sql".into())))
    );
    // The proof is cached on the call's facts and does not change.
    assert_eq!(
        env.call_import(body, location),
        Some(("@forge/sql".into(), ImportKind::Named("sql".into())))
    );
}

#[test]
fn writing_to_the_loaded_binding_invalidates_the_proof() {
    let (env, location) = commonjs_call(|body, sql| {
        at(
            body,
            Inst::Assign(
                project(sql, "prepare"),
                Rvalue::Read(Operand::Lit(Literal::Null)),
            ),
        );
    });
    assert_eq!(env.call_import(only_body(&env), location), None);
}

#[test]
fn passing_the_loaded_binding_to_a_call_invalidates_the_proof() {
    let (env, location) = commonjs_call(|body, sql| {
        let other = Variable::new(body.vars.push_and_get_key(VarKind::Temp { parent: None }));
        at(
            body,
            Inst::Assign(
                other,
                Rvalue::Call(Operand::UNDEF, SmallVec::from_vec(vec![Operand::Var(sql)])),
            ),
        );
    });
    assert_eq!(env.call_import(only_body(&env), location), None);
}
