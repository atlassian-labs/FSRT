//! Values keep source provenance separate from a scanner's safety facts.

use super::Taint;
use crate::interp::JoinSemiLattice;

/// A finite-height domain. `join` merges alternative executions; `combine`
/// constructs a value containing both inputs (for example a template string).
/// Transfers must be monotone. Guarantees must hold on every joined alternative.
pub trait FlowFacts: JoinSemiLattice + Clone + Eq + Ord + std::fmt::Debug {
    fn from_taint(taint: Taint) -> Self;

    fn combine(&self, other: &Self) -> Self {
        self.join(other)
    }
}

impl FlowFacts for Taint {
    fn from_taint(taint: Taint) -> Self {
        taint
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlowValue<F> {
    pub provenance: Taint,
    pub facts: F,
    // Bottom is absence of an execution/value, not a public or unknown value.
    pub reachable: bool,
}

impl<F: FlowFacts> FlowValue<F> {
    pub fn from_taint(taint: Taint) -> Self {
        Self {
            provenance: taint,
            facts: F::from_taint(taint),
            reachable: true,
        }
    }

    pub fn with_facts(&self, facts: F) -> Self {
        Self {
            provenance: self.provenance,
            facts,
            reachable: self.reachable,
        }
    }

    pub fn combine(&self, other: &Self) -> Self {
        if !self.reachable || !other.reachable {
            return Self::BOTTOM;
        }
        Self {
            provenance: self.provenance.join(&other.provenance),
            facts: self.facts.combine(&other.facts),
            reachable: true,
        }
    }
}

impl<F: FlowFacts> Default for FlowValue<F> {
    fn default() -> Self {
        Self::from_taint(Taint::No)
    }
}

impl<F: FlowFacts> JoinSemiLattice for FlowValue<F> {
    const BOTTOM: Self = Self {
        provenance: Taint::No,
        facts: F::BOTTOM,
        reachable: false,
    };

    fn join(&self, other: &Self) -> Self {
        if !self.reachable {
            return other.clone();
        }
        if !other.reachable {
            return self.clone();
        }
        Self {
            provenance: self.provenance.join(&other.provenance),
            facts: self.facts.join(&other.facts),
            reachable: true,
        }
    }

    fn join_changed(&mut self, other: &Self) -> bool {
        let next = self.join(other);
        let changed = *self != next;
        *self = next;
        changed
    }
}

#[cfg(test)]
mod tests;
