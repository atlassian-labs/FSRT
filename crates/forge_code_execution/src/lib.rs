//! The arbitrary code execution scanner.

pub(crate) use forge_engine::{definitions, interp, ir, reporter, taint};

mod arbitrary_code_execution;
pub use arbitrary_code_execution::*;

forge_engine::instantiate_interpreters!(ArbitraryCodeExecutionChecker);
