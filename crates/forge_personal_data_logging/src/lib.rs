//! The personal data logging scanner.

pub(crate) use forge_engine::{definitions, interp, ir, reporter, taint};

mod personal_data_logging;
pub use personal_data_logging::{PersonalDataKind, PersonalDataLoggingChecker, PersonalDataVuln};

forge_engine::instantiate_interpreters!(PersonalDataLoggingChecker);
