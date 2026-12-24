//! Finds, parses and lowers the source files of an app, and resolves its entrypoints.
//!
//! Nothing here depends on a checker, so it builds at the same time as them.

mod imports;
mod project;
mod secret_packages;
mod sources;

pub use imports::MAX_FILES_OUTSIDE_SRC;
pub use project::{
    ForgeProject, ForgeProjectFromDir, ForgeProjectTrait, ResolvedEntryPoint, load_project,
};
pub use secret_packages::parse_secret_packages;
pub use sources::{
    collect_sourcefiles, contains_transpiled_async, without_transpiled_async_outside_src,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
