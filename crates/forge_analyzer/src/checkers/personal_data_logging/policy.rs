//! The taint policy of the personal-data scanner.
//!
//! A value carries two things. Its **shapes** say what kind of object it is
//! (a resolver context, a Jira user event) and come from where the value was
//! read. Its **rows** say which catalogue rows put personal data in it, and are
//! added only by a property read the catalogue lists. A console call reports
//! when a logged argument carries a row that may not have been masked; a value
//! that has a shape and no row, such as a whole payload, never reports.
//!
//! The scanner does no masking analysis. A row stays *raw* while the value
//! passes through only calls known to return their content unchanged. Through
//! any other call it becomes *masked*, and a masked row is not reported. A
//! value cut to at most 12 characters, a one-way digest, and a boolean or count
//! carry no row at all.

use std::collections::BTreeSet;

use super::{
    SinkEvidence,
    catalogue::{CATALOGUE, Catalogue, RowId, Seed, ShapeId, Target, shapes_in},
};
use crate::{
    interp::{InputCategory, InvocationContract, JoinSemiLattice},
    ir::{BinOp, Inst, Intrinsic, Projection, Rvalue},
    taint::{
        EntryInput, FlowFacts, FlowValue, InstSite, Taint, TaintPolicy, TaintReader, TrackedValue,
        UnresolvedCall, binary_taint,
    },
};

/// The longest value a cut can leave, in characters, and still count as not
/// the personal data it was cut from.
const MAX_CUT_CHARS: f64 = 12.0;

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct PersonalFacts {
    /// The shapes the value may have, as a bit set over the catalogue's shapes.
    shapes: u64,
    /// Rows whose personal data the value may hold in the clear.
    raw: BTreeSet<RowId>,
    /// Rows whose personal data the value holds only after a call that may
    /// have masked it.
    masked: BTreeSet<RowId>,
}

impl PersonalFacts {
    fn is_empty(&self) -> bool {
        self.shapes == 0 && self.raw.is_empty() && self.masked.is_empty()
    }

    fn of_shapes(shapes: u64) -> Self {
        Self {
            shapes,
            ..Self::default()
        }
    }

    /// The same data after a call that may have masked it: nothing is raw and
    /// the shapes are gone.
    fn maybe_masked(&self) -> Self {
        Self {
            shapes: 0,
            raw: BTreeSet::new(),
            masked: self.raw.union(&self.masked).copied().collect(),
        }
    }

    fn union(&self, other: &Self) -> Self {
        Self {
            shapes: self.shapes | other.shapes,
            raw: self.raw.union(&other.raw).copied().collect(),
            masked: self.masked.union(&other.masked).copied().collect(),
        }
    }
}

impl JoinSemiLattice for PersonalFacts {
    const BOTTOM: Self = Self {
        shapes: 0,
        raw: BTreeSet::new(),
        masked: BTreeSet::new(),
    };

    fn join(&self, other: &Self) -> Self {
        self.union(other)
    }

    fn join_changed(&mut self, other: &Self) -> bool {
        let next = self.union(other);
        let changed = *self != next;
        *self = next;
        changed
    }
}

impl FlowFacts for PersonalFacts {
    /// Every value starts with no shape and no personal data, so a clean value
    /// is the same whatever its provenance.
    fn from_taint(_taint: Taint) -> Self {
        Self::BOTTOM
    }
}

type Value = FlowValue<PersonalFacts>;

/// A value with these facts. Provenance follows the facts, so a value that
/// loses them is the clean value again.
fn value(facts: PersonalFacts) -> Value {
    let provenance = if facts.is_empty() {
        Taint::No
    } else {
        Taint::Yes
    };
    FlowValue::from_taint(provenance).with_facts(facts)
}

fn clean() -> Value {
    value(PersonalFacts::default())
}

/// Methods and functions that return their receiver's or arguments' content
/// unchanged, whatever they are called on.
const CONTENT_PRESERVING_METHODS: &[&str] = &[
    "json",
    "text",
    "flat",
    "concat",
    "join",
    "valueOf",
    "trim",
    "trimStart",
    "trimEnd",
    "trimLeft",
    "trimRight",
    "toLowerCase",
    "toUpperCase",
    "toLocaleLowerCase",
    "toLocaleUpperCase",
    "normalize",
    // Collection plumbing.
    "push",
    "unshift",
    "add",
    "set",
    "reverse",
    "sort",
];

/// Functions on a well-known global that return their arguments' content.
const CONTENT_PRESERVING_GLOBALS: &[(&str, &str)] = &[
    ("JSON", "stringify"),
    ("JSON", "parse"),
    ("Array", "from"),
    ("Array", "of"),
    ("Object", "assign"),
    ("Object", "values"),
    ("Object", "entries"),
    ("Promise", "all"),
    ("Promise", "resolve"),
];

/// Bare global functions that return their argument's content.
const CONTENT_PRESERVING_FUNCTIONS: &[&str] = &["String", "structuredClone"];

/// Methods and functions that return a boolean or a number: whatever they were
/// given, the result holds none of it.
const METADATA_RESULTS: &[&str] = &[
    "includes",
    "startsWith",
    "endsWith",
    "has",
    "some",
    "every",
    "test",
    "indexOf",
    "lastIndexOf",
    "search",
    "localeCompare",
    "isArray",
    "isNaN",
    "isFinite",
    "isInteger",
    "Boolean",
    "Number",
    "parseInt",
    "parseFloat",
    "keys",
    // `array.push` returns the new length and `queue.push` a job id. The
    // arguments still join the receiver (`adds_arguments_to_receiver`).
    "push",
    "unshift",
];

/// One-way digests: the result discloses nothing of the input.
const ONE_WAY: &[&str] = &["digest", "sign"];

/// A literal array index such as `0`.
fn is_index(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit())
}

#[derive(Clone, Debug)]
pub struct PersonalDataPolicy {
    catalogue: &'static Catalogue,
    evidence: SinkEvidence,
}

impl PersonalDataPolicy {
    pub(super) fn new(evidence: SinkEvidence) -> Self {
        Self {
            catalogue: &CATALOGUE,
            evidence,
        }
    }

    /// The facts after reading property `name` (`None` when it is computed).
    fn read(&self, facts: &PersonalFacts, name: Option<&str>) -> PersonalFacts {
        // An element of an array has the array's shape and content, whether the
        // index is computed or a literal such as `users[0]`.
        let Some(name) = name.filter(|name| !is_index(name)) else {
            return facts.clone();
        };
        let mut next = PersonalFacts::default();
        // Reading a property of data keeps the data, except the size of it.
        if name != "length" {
            next.raw = facts.raw.clone();
            next.masked = facts.masked.clone();
        }
        for shape in shapes_in(facts.shapes) {
            let Some((id, row)) = self.catalogue.row(shape, name) else {
                continue;
            };
            match row.target {
                Target::Child(child) => next.shapes |= child.bit(),
                Target::Kind(_) => {
                    next.raw.insert(id);
                }
            }
        }
        next
    }

    /// The shape an entrypoint argument starts with.
    fn seed_shape(&self, seed: Seed) -> Option<ShapeId> {
        self.catalogue.seed(seed)
    }

    fn is_preserving(call: &UnresolvedCall<'_, PersonalFacts>) -> bool {
        match call.global_callee() {
            Some((global, [])) => CONTENT_PRESERVING_FUNCTIONS.contains(&global),
            Some((global, [Projection::Known(method)])) => {
                CONTENT_PRESERVING_GLOBALS.contains(&(global, &**method))
            }
            Some(_) => false,
            None => {
                CONTENT_PRESERVING_METHODS.contains(&call.method)
                    // `toString()` with no argument; `toString('base64')` encodes.
                    || (call.method == "toString" && call.args.is_empty())
            }
        }
    }
}

impl Default for PersonalDataPolicy {
    fn default() -> Self {
        Self::new(SinkEvidence::default())
    }
}

impl TaintPolicy for PersonalDataPolicy {
    type Facts = PersonalFacts;

    fn intrinsic_value(&self, _intrinsic: &Intrinsic) -> Value {
        clean()
    }

    fn is_violation(&self, _inst: &Inst, _values: &TaintReader<'_, Self>) -> bool {
        false
    }

    /// A console call reports when a logged argument may hold a row in the
    /// clear. What it found is kept for the checker, which also needs where.
    fn is_violation_at(
        &self,
        site: &InstSite<'_>,
        inst: &Inst,
        values: &TaintReader<'_, Self>,
    ) -> bool {
        let (Inst::Assign(_, Rvalue::Intrinsic(Intrinsic::ConsoleLog(_), args))
        | Inst::Expr(Rvalue::Intrinsic(Intrinsic::ConsoleLog(_), args))) = inst
        else {
            return false;
        };
        // Arguments are judged one by one: a masked argument never hides a raw
        // one beside it, and a raw argument never un-masks another.
        let rows: BTreeSet<RowId> = args
            .iter()
            .flat_map(|arg| values.operand(arg).facts.raw)
            .collect();
        if rows.is_empty() {
            return false;
        }
        let mut evidence = self.evidence.borrow_mut();
        let found = evidence.entry((site.def, site.location)).or_default();
        for id in rows {
            if let Some(kind) = self.catalogue.kind_of(id) {
                found
                    .entry(kind)
                    .or_default()
                    .insert(self.catalogue.describe(id));
            }
        }
        true
    }

    fn tracks_fields(&self) -> bool {
        true
    }

    fn property_value(&self, base: Value, name: Option<&str>) -> Value {
        self.property_value_path(base, &[name])
    }

    fn property_value_path(&self, base: Value, path: &[Option<&str>]) -> Value {
        let facts = path
            .iter()
            .fold(base.facts.clone(), |facts, name| self.read(&facts, *name));
        value(facts)
    }

    fn selects_operand(&self, op: BinOp) -> bool {
        matches!(op, BinOp::Or | BinOp::NullishCoalesce)
    }

    fn binary_value(&self, op: BinOp, left: Value, right: Value) -> Value {
        match op {
            // A falsy left operand is an absence, not its content.
            BinOp::And => {
                let mut result = right;
                result.provenance = result.provenance.join(&left.provenance);
                result
            }
            BinOp::Or | BinOp::NullishCoalesce => left.join(&right),
            _ if binary_taint(op, Taint::Yes, Taint::Yes) == Taint::No => left
                .combine(&right)
                .with_facts(PersonalFacts::from_taint(Taint::No)),
            _ => left.combine(&right),
        }
    }

    fn method_value(&self, call: &UnresolvedCall<'_, PersonalFacts>) -> Option<Value> {
        // A value cut to a few characters is no longer the personal data.
        if call
            .max_substring_len()
            .is_some_and(|len| len <= MAX_CUT_CHARS)
        {
            return Some(clean());
        }
        let metadata = match call.global_callee() {
            Some((_, [Projection::Known(method)])) => &**method,
            _ => call.method,
        };
        if METADATA_RESULTS.contains(&metadata) || ONE_WAY.contains(&call.method) {
            return Some(clean());
        }
        if Self::is_preserving(call) {
            return None;
        }
        // Any other call, including an imported or unresolved helper, may have
        // masked what it was given.
        let inputs = call
            .args
            .iter()
            .fold(call.receiver.clone(), |value, arg| value.combine(arg));
        Some(value(inputs.facts.maybe_masked()))
    }

    fn adds_arguments_to_receiver(&self, method: &str) -> bool {
        matches!(method, "push" | "unshift" | "add" | "set")
    }

    fn entry_argument(&self, input: &EntryInput<'_>) -> Option<TrackedValue<PersonalFacts>> {
        // A pattern the IR does not model may bind anything the argument holds.
        if !input.supported {
            return None;
        }
        let shape = |seed| {
            Some(value(PersonalFacts::of_shapes(
                self.seed_shape(seed)?.bit(),
            )))
        };
        match (input.contract, input.position, input.category) {
            (InvocationContract::ResolverCallback, 0, _) => {
                // The envelope itself is nothing; its two fields are shapes.
                let request = self.seed_shape(Seed::ResolverCallback0)?;
                let mut seeded = TrackedValue::default();
                for name in ["context", "payload"] {
                    let (_, row) = self.catalogue.row(request, name)?;
                    let Target::Child(child) = row.target else {
                        return None;
                    };
                    let field = value(PersonalFacts::of_shapes(child.bit()));
                    seeded = seeded.with_field(&[name], field);
                }
                Some(seeded)
            }
            (InvocationContract::ForgeFunction, 0, InputCategory::WebRequest) => {
                Some(shape(Seed::WebTrigger0)?.into())
            }
            (InvocationContract::ForgeFunction, 0, InputCategory::ProductEvent) => {
                let shapes = input.events.iter().fold(0, |shapes, event| {
                    shapes | self.catalogue.event_shapes(event)
                });
                (shapes != 0).then(|| value(PersonalFacts::of_shapes(shapes)).into())
            }
            (InvocationContract::ForgeFunction, 1, _) => Some(shape(Seed::Function1)?.into()),
            _ => None,
        }
    }
}
