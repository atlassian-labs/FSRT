pub use forge_engine::{ctx, definitions, interp, ir, pretty, reporter, taint, utils, worklist};

pub mod checkers;
#[cfg(test)]
mod interp_tests;

forge_engine::instantiate_interpreters!(
    checkers::AuthHeaderChecker,
    checkers::AuthZChecker,
    checkers::AuthenticateChecker,
    checkers::PermissionChecker<'cx>,
    checkers::SecretChecker,
    checkers::SecretLoggingChecker,
);
