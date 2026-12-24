//! The secret logging scanner.

pub(crate) use forge_engine::{definitions, interp, ir, reporter, taint};

mod secret_logging;
pub use secret_logging::*;

forge_engine::instantiate_interpreters!(SecretLoggingChecker);
