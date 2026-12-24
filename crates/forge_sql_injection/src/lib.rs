//! The SQL injection scanner.

pub(crate) use forge_engine::{definitions, interp, ir, reporter, taint};

mod sql_injection;
pub use sql_injection::*;

forge_engine::instantiate_interpreters!(SqlInjectionChecker);
