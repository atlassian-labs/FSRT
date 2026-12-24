//! Which files of an app the scan reads.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

use tracing::warn;
use walkdir::WalkDir;

pub fn contains_transpiled_async(source: &str) -> bool {
    const TRANSPILED_ASYNC_MARKERS: [&str; 4] = [
        "__awaiter",
        "__generator",
        "_asyncToGenerator",
        "regeneratorRuntime",
    ];

    TRANSPILED_ASYNC_MARKERS
        .iter()
        .any(|marker| source.contains(marker))
}

fn is_js_file<P: AsRef<Path>>(path: P) -> bool {
    path.as_ref()
        .extension()
        .is_some_and(|ext| ext == "jsx" || ext == "js" || ext == "tsx" || ext == "ts")
}

/// Deepest directory level scanned below `src/`.
const MAX_SOURCE_DEPTH: usize = 5;

/// Whether a walked entry is a source file the scan may read. A regular file with a JS/TS name
/// is; so is a symlink whose fully resolved target is a regular file inside `app_root` (the
/// module keeps the path of the link, which is the one the app imports). A directory named like
/// a source file, a link to a directory, to a file outside the app, a broken link and a link
/// loop are not. `app_root` is the canonical app directory; without it no link is followed.
fn is_source_file(entry: &walkdir::DirEntry, app_root: Option<&Path>) -> bool {
    if !is_js_file(entry.path()) {
        return false;
    }
    let file_type = entry.file_type();
    if file_type.is_file() {
        return true;
    }
    file_type.is_symlink()
        && app_root.is_some_and(|app_root| {
            fs::canonicalize(entry.path())
                .is_ok_and(|target| target.is_file() && target.starts_with(app_root))
        })
}

pub fn collect_sourcefiles(app_dir: &Path, src_dir: &Path) -> impl Iterator<Item = PathBuf> {
    let app_root = fs::canonicalize(app_dir).ok();
    WalkDir::new(src_dir)
        .min_depth(1)
        .max_depth(MAX_SOURCE_DEPTH)
        .into_iter()
        .filter_map(move |e| {
            let entry = e.ok()?;
            is_source_file(&entry, app_root.as_deref()).then(|| entry.into_path())
        })
}

/// Transpiled async in `src/` fails the scan. A file outside `src/` only gets left out: it is
/// often build output (`dist/`, `build/`) that a scan used to ignore completely.
pub fn without_transpiled_async_outside_src(
    paths: HashSet<PathBuf>,
    src_dir: &Path,
) -> HashSet<PathBuf> {
    paths
        .into_iter()
        .filter(|path| {
            let transpiled = !path.starts_with(src_dir)
                && fs::read_to_string(path).is_ok_and(|source| contains_transpiled_async(&source));
            if transpiled {
                warn!(
                    "skipping {} because it contains transpiled async",
                    path.display()
                );
            }
            !transpiled
        })
        .collect()
}
