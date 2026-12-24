//! The interpreter that runs checkers over the IR, and the taint tracker they share.
//!
//! Both are generic over the checker. Generating their code is most of the work of building a
//! checker, so independent checkers live in crates of their own, which cargo builds in parallel.

pub use forge_ir::{ctx, definitions, ir, pretty, utils};
pub use forge_report as reporter;

pub mod interp;
pub mod taint;
pub mod worklist;
