use std::{
    collections::HashSet,
    error,
    ffi::OsStr,
    fmt,
    hash::Hash,
    path::{Component, Path, PathBuf},
};

pub trait FileResolver: Sized {
    type Id: Copy + Eq + Into<usize> + Hash;
    type Error;

    fn with_sourceroot<P: AsRef<Path>>(src: P) -> Self;

    fn get_module_path(&self, id: Self::Id) -> Result<&Path, Self::Error>;

    fn add_module<P: AsRef<Path>>(&mut self, path: P) -> Self::Id;

    fn resolve_import<P: AsRef<Path>>(
        &self,
        module: Self::Id,
        import: P,
    ) -> Result<Self::Id, Self::Error>;
}

#[derive(Debug)]
pub enum Error {
    InvalidId(usize),
    UnknownModule {
        base: usize,
        path: PathBuf,
        attempts: Vec<PathBuf>,
    },
}

#[derive(Debug, Clone)]
pub struct ForgeResolver {
    modules: Vec<PathBuf>,
    src: PathBuf,
    declared_packages: HashSet<String>,
}

impl FileResolver for ForgeResolver {
    type Id = usize;
    type Error = Error;

    fn with_sourceroot<P: AsRef<Path>>(src: P) -> Self {
        let src = src.as_ref();
        assert!(src.ends_with("src"));
        Self {
            src: normalize_path(src),
            modules: Default::default(),
            declared_packages: Default::default(),
        }
    }

    fn get_module_path(&self, id: Self::Id) -> Result<&Path, Self::Error> {
        self.modules
            .get(id)
            .map(PathBuf::as_path)
            .ok_or(Error::InvalidId(id))
    }

    #[inline]
    fn add_module<P: AsRef<Path>>(&mut self, path: P) -> usize {
        let path = path.as_ref();
        self.add_module_inner(path)
    }

    #[inline]
    fn resolve_import<P: AsRef<Path>>(&self, module: Self::Id, import: P) -> Result<usize, Error> {
        let import = import.as_ref();
        self.resolve_import_path(module, import)
    }
}

fn normalize_path(p: &Path) -> PathBuf {
    let mut comps = p.components().peekable();
    let mut normalized = match comps.peek() {
        Some(c @ Component::Prefix(_)) => {
            let path = PathBuf::from(c.as_os_str());
            comps.next();
            path
        }
        _ => PathBuf::new(),
    };

    for comp in comps {
        match comp {
            Component::Prefix(_) => unreachable!("prefix path should be stripped"),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(c) => normalized.push(c),
        }
    }
    normalized
}

const JS_EXTENSIONS: [&str; 4] = ["js", "jsx", "ts", "tsx"];

/// Whether `specifier` names a file relative to its importer (`./x`, `../x`, `.` or `..`).
/// Anything else is a package or project-rooted path and must not pick up directory indexes or
/// dotted file names.
pub fn is_relative_specifier(specifier: &str) -> bool {
    matches!(specifier, "." | "..") || specifier.starts_with("./") || specifier.starts_with("../")
}

fn is_jslike(path: &Path) -> bool {
    path.extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| matches!(ext, "js" | "ts" | "jsx" | "tsx"))
}

impl ForgeResolver {
    /// Names of the packages the app declares (`package.json` dependencies).
    pub fn set_declared_packages(&mut self, packages: impl IntoIterator<Item = String>) {
        self.declared_packages = packages.into_iter().collect();
    }

    fn add_module_inner(&mut self, path: &Path) -> usize {
        let path = normalize_path(path);
        self.modules.push(path);
        self.modules.len() - 1
    }

    /// The first of [`module_candidates`] for `path` that is a known module. A module may be
    /// its own match: importing oneself is legal JavaScript.
    fn search_normalized(&self, path: &Path, relative: bool) -> Option<usize> {
        module_candidates(&normalize_path(path), relative)
            .iter()
            .find_map(|candidate| self.modules.iter().position(|module| module == candidate))
    }

    fn resolve_import_path(&self, module: usize, import: &Path) -> Result<usize, Error> {
        let current_file = self.modules.get(module).ok_or(Error::InvalidId(module))?;
        let specifier = import.to_str().unwrap_or_default();
        let relative = is_relative_specifier(specifier);
        let target = import_target(current_file, specifier, &self.src, &self.declared_packages);
        let unknown = |attempts: Vec<PathBuf>| Error::UnknownModule {
            base: module,
            path: import.to_owned(),
            attempts,
        };
        match target {
            Some(target) => self
                .search_normalized(&target, relative)
                .ok_or_else(|| unknown(vec![target])),
            None => Err(unknown(vec![])),
        }
    }
}

/// Whether a bare specifier names a package (npm, scoped, or Node builtin) that can never be a
/// file of the app, so the project-relative fallback must not look for it.
fn is_package_specifier(specifier: &str, declared_packages: &HashSet<String>) -> bool {
    if specifier.starts_with('@') || specifier.starts_with("node:") {
        return true;
    }
    let first_segment = specifier.split('/').next().unwrap_or(specifier);
    NODE_BUILTINS.contains(&first_segment) || declared_packages.contains(first_segment)
}

/// The path `specifier`, imported by the file `importer`, names, before a file extension is
/// matched, or `None` when it names a package. This is the one place that decides what an
/// import points at; [`ForgeResolver`] and the scan's reachability pre-pass both use it.
///
/// - `./x` and `../x` name a file relative to the importing file, and only there;
/// - `/x` names a file relative to the app root, the parent of `src`;
/// - any other specifier names a package and never a file next to the importer. Only a
///   `baseUrl`-style import (`utils/db`) of something that is not a known package is looked up
///   under the source root `src`.
pub fn import_target(
    importer: &Path,
    specifier: &str,
    src: &Path,
    declared_packages: &HashSet<String>,
) -> Option<PathBuf> {
    let import = Path::new(specifier);
    if is_relative_specifier(specifier) {
        let importer = normalize_path(importer);
        return Some(importer.parent().map_or_else(
            || normalize_path(import),
            |dir| normalize_path(&dir.join(import)),
        ));
    }
    if import.is_absolute() {
        let src = normalize_path(src);
        let app_root = src.parent().unwrap_or(Path::new(""));
        return Some(normalize_path(
            &app_root.join(specifier.trim_start_matches('/')),
        ));
    }
    if is_package_specifier(specifier, declared_packages) {
        return None;
    }
    Some(normalize_path(&normalize_path(src).join(import)))
}

/// The files an [`import_target`] can be found as, in the order the resolver prefers them, so
/// that a file always wins over a directory of the same name:
///
/// 1. the same stem with each JS/TS extension (`./a`, `./a.js` -> `a.js`, `a.jsx`, `a.ts`,
///    `a.tsx`), only when the import spells no extension or a JS/TS one;
/// 2. for a `relative` import only, the target with each JS/TS extension appended, which
///    reaches dotted file names (`./a.service` -> `a.service.ts`);
/// 3. for a `relative` import only, the target's directory index (`./resolvers` ->
///    `resolvers/index.js`).
///
/// [`ForgeResolver`] picks the first candidate that is a loaded module; the scan's
/// reachability pre-pass picks the first that exists on disk.
pub fn module_candidates(target: &Path, relative: bool) -> Vec<PathBuf> {
    let with_extension = |base: &Path, ext: &str| {
        let mut name = base.as_os_str().to_owned();
        name.push(".");
        name.push(ext);
        PathBuf::from(name)
    };
    let mut candidates = Vec::new();
    if target.extension().is_none() || is_jslike(target) {
        let stem = target.with_extension("");
        candidates.extend(JS_EXTENSIONS.iter().map(|ext| with_extension(&stem, ext)));
    }
    if relative {
        for candidate in JS_EXTENSIONS.iter().map(|ext| with_extension(target, ext)) {
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
        candidates.extend(
            JS_EXTENSIONS
                .iter()
                .map(|ext| target.join(format!("index.{ext}"))),
        );
    }
    candidates
}

/// Node.js core modules, which `import "fs"` names even when the app has a file called `fs.js`.
const NODE_BUILTINS: &[&str] = &[
    "assert",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "domain",
    "events",
    "fs",
    "http",
    "http2",
    "https",
    "inspector",
    "module",
    "net",
    "os",
    "path",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "repl",
    "stream",
    "string_decoder",
    "sys",
    "timers",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
];

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidId(modid) => write!(f, "module id {modid} does not exist"),
            Error::UnknownModule {
                base,
                path,
                attempts,
            } => write!(
                f,
                "could not find import {path:?} from {base}, tried searching: {attempts:?}"
            ),
        }
    }
}

impl error::Error for Error {}

#[cfg(test)]
mod tests;
