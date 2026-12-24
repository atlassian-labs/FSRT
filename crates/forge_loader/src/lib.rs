pub mod error;
pub mod forgepermissions;
pub mod manifest;

pub use self::error::{Error, Result};
pub use serde_yaml::Error as ManifestError;

use std::{
    io,
    path::{Path, PathBuf},
};

/// The manifest of the app in `app_dir`.
pub fn find_manifest_path(app_dir: &Path) -> io::Result<PathBuf> {
    ["manifest.yaml", "manifest.yml"]
        .into_iter()
        .map(|name| app_dir.join(name))
        .find(|path| path.exists())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "Could not find manifest.yml or manifest.yaml in {}",
                    app_dir.display()
                ),
            )
        })
}
