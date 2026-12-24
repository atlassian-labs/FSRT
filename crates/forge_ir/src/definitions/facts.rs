//! Facts derived only from finalized IR. These lazy caches belong to the
//! environment, so resetting a resolver's taint state does not rebuild them.
//! Like Body's assignment index, they must not be queried during lowering or SSA
//! rewriting. No scanner policy, incoming arguments, or mutable flow facts belong
//! here. Index storage is linear in assignments; constant results are bounded by
//! the number of queried definitions.

use super::{Environment, FuncId};
use crate::{
    definitions::DefId,
    ir::{Base, Body, Inst, Location, Operand, Rvalue, VarId, VarKind, Variable},
};
use forge_utils::FxHashMap;
use std::{
    cell::{OnceCell, RefCell},
    collections::HashSet,
};

#[derive(Debug, Clone, Default)]
pub(crate) struct ImmutableFacts {
    assignments: OnceCell<FxHashMap<DefId, Vec<(FuncId, Location)>>>,
    constants: RefCell<FxHashMap<DefId, bool>>,
    pub(crate) import_mutations: OnceCell<super::imports::ImportMutations>,
}

impl Environment {
    /// Index all writes to each resolved definition, including projected writes
    /// and writes in other bodies, in the same order as the original IR walk.
    fn definition_assignments(&self, def: DefId) -> impl Iterator<Item = (&Body, &Rvalue)> {
        self.definition_writes(def)
            .map(|(body, _, rvalue)| (body, rvalue))
    }

    pub(crate) fn definition_writes(
        &self,
        def: DefId,
    ) -> impl Iterator<Item = (&Body, &Variable, &Rvalue)> {
        let index = self.immutable_facts.assignments.get_or_init(|| {
            let mut index = FxHashMap::<DefId, Vec<(FuncId, Location)>>::default();
            for (function, body) in self.defs.funcs.iter_enumerated() {
                for (block, data) in body.iter_blocks_enumerated() {
                    for (stmt, inst) in data.iter().enumerate() {
                        let Inst::Assign(target, _) = inst else {
                            continue;
                        };
                        let Base::Var(var) = target.base else {
                            continue;
                        };
                        let binding = match body.vars.get(var) {
                            Some(VarKind::GlobalRef(binding) | VarKind::LocalDef(binding)) => {
                                self.resolve_alias(*binding)
                            }
                            _ => continue,
                        };
                        index
                            .entry(binding)
                            .or_default()
                            .push((function, Location::new(block, stmt as u32)));
                    }
                }
            }
            index
        });
        index
            .get(&def)
            .into_iter()
            .flatten()
            .map(|(function, location)| {
                let body = &self.defs.funcs[*function];
                let Inst::Assign(target, rvalue) =
                    &body.block(location.block).insts[location.stmt as usize]
                else {
                    unreachable!("assignment index contains only writes")
                };
                (body, target, rvalue)
            })
    }

    /// A conservative constant proof over finalized IR, independent of entrypoint state.
    /// Only completed top-level queries are cached; recursion guards are never
    /// published as intermediate results. Failed proofs are cached as well.
    pub fn global_is_proven_constant(&self, def: DefId) -> bool {
        fn operand_is_constant(
            env: &Environment,
            body: &crate::ir::Body,
            operand: &Operand,
            visiting_vars: &mut HashSet<VarId>,
            visiting_defs: &mut HashSet<DefId>,
        ) -> bool {
            match operand {
                Operand::Lit(_) => true,
                Operand::Var(variable) => {
                    let Base::Var(var) = variable.base else {
                        return false;
                    };
                    if !visiting_vars.insert(var) {
                        return false;
                    }
                    let mut definitions = body.assignments_to(variable).peekable();
                    let mut root = variable.clone();
                    root.projections.clear();
                    let definitions =
                        if definitions.peek().is_none() && !variable.projections.is_empty() {
                            body.assignments_to(&root).collect::<Vec<_>>()
                        } else {
                            definitions.collect::<Vec<_>>()
                        };
                    let result = if definitions.is_empty() {
                        match body.vars.get(var) {
                            Some(VarKind::GlobalRef(global) | VarKind::LocalDef(global)) => {
                                definition_is_constant(
                                    env,
                                    env.resolve_alias(*global),
                                    visiting_defs,
                                )
                            }
                            _ => false,
                        }
                    } else {
                        definitions.into_iter().all(|(_, rvalue)| {
                            rvalue_is_constant(env, body, rvalue, visiting_vars, visiting_defs)
                        })
                    };
                    visiting_vars.remove(&var);
                    result
                }
            }
        }

        fn rvalue_is_constant(
            env: &Environment,
            body: &crate::ir::Body,
            rvalue: &Rvalue,
            visiting_vars: &mut HashSet<VarId>,
            visiting_defs: &mut HashSet<DefId>,
        ) -> bool {
            match rvalue {
                Rvalue::Read(operand) | Rvalue::Unary(_, operand) => {
                    operand_is_constant(env, body, operand, visiting_vars, visiting_defs)
                }
                Rvalue::Bin(_, left, right) => {
                    operand_is_constant(env, body, left, visiting_vars, visiting_defs)
                        && operand_is_constant(env, body, right, visiting_vars, visiting_defs)
                }
                Rvalue::Template(template) => template.exprs.iter().all(|operand| {
                    operand_is_constant(env, body, operand, visiting_vars, visiting_defs)
                }),
                Rvalue::Phi(values) => values.iter().all(|(var, _)| {
                    operand_is_constant(
                        env,
                        body,
                        &Operand::Var(Variable::new(*var)),
                        visiting_vars,
                        visiting_defs,
                    )
                }),
                Rvalue::Call(_, _) | Rvalue::Intrinsic(_, _) => false,
            }
        }

        fn definition_is_constant(
            env: &Environment,
            def: DefId,
            visiting_defs: &mut HashSet<DefId>,
        ) -> bool {
            if !visiting_defs.insert(def) {
                return false;
            }
            let mut found = false;
            let result = env.definition_assignments(def).all(|(body, rvalue)| {
                found = true;
                rvalue_is_constant(env, body, rvalue, &mut HashSet::new(), visiting_defs)
            });
            visiting_defs.remove(&def);
            found && result
        }

        let def = self.resolve_alias(def);
        if let Some(result) = self.immutable_facts.constants.borrow().get(&def).copied() {
            return result;
        }
        let result = definition_is_constant(self, def, &mut HashSet::new());
        self.immutable_facts
            .constants
            .borrow_mut()
            .insert(def, result);
        result
    }
}

#[cfg(test)]
mod tests;
