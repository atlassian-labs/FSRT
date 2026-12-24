use crate::imports::collect_imported_files_outside_src;
use crate::sources::collect_sourcefiles;
use forge_ir::ctx::{AppCtx, ModId};
use forge_ir::definitions::{DefId, Environment, PackageData};
use forge_loader::ManifestError;
use forge_loader::manifest::{
    BindingKind, Entrypoint, ForgeManifest, ForgeModules, ModuleBinding, Resolved,
};
use forge_lowering::run_resolver;
use forge_report::CoverageNote;
use forge_utils::ScopeUsage;
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use swc_core::common::sync::Lrc;
use swc_core::common::{GLOBALS, Globals, Mark, SourceFile, SourceMap};
use swc_core::ecma::ast::EsVersion;
use swc_core::ecma::parser::{Syntax, TsSyntax, parse_file_as_module};
use swc_core::ecma::transforms::base::resolver;
use swc_core::ecma::visit::VisitMutWith;
use tracing::{debug, warn};

/// Names under `dependencies`, `devDependencies`, `peerDependencies` and `optionalDependencies`
/// of `<app_dir>/package.json`; `None` when there is no readable `package.json`.
fn declared_packages(app_dir: &Path) -> Option<HashSet<String>> {
    let package_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(app_dir.join("package.json")).ok()?).ok()?;
    Some(
        [
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ]
        .into_iter()
        .filter_map(|section| package_json.get(section)?.as_object())
        .flat_map(|section| section.keys().cloned())
        .collect(),
    )
}

pub trait ForgeProjectTrait: std::fmt::Debug {
    fn load_file(&self, path: &Path, _: Lrc<SourceMap>) -> io::Result<Lrc<SourceFile>>;

    fn get_paths(&self) -> HashSet<PathBuf>;

    /// Packages the app declares in its `package.json`, or `None` when it has none.
    fn get_declared_packages(&self) -> Option<HashSet<String>> {
        None
    }

    fn get_manifest(&self) -> Result<ForgeManifest<'_>, ManifestError>;
}
/// Parses `paths` and lowers them into one environment.
///
/// A read or parse failure fails the scan, or only skips the file when `is_best_effort` says so.
pub fn load_project<'a>(
    project: &dyn ForgeProjectTrait,
    source_root: &Path,
    paths: Vec<PathBuf>,
    is_best_effort: &dyn Fn(&Path) -> bool,
    secret_packages: &[PackageData],
    perm_map: &mut dyn ScopeUsage,
    suspicious_remotes: &HashSet<String>,
) -> crate::Result<ForgeProject<'a>> {
    let sm = Lrc::<SourceMap>::default();
    let target = EsVersion::latest();
    let globals = Globals::new();
    let mut ctx = AppCtx::new(source_root);
    if let Some(packages) = project.get_declared_packages() {
        ctx.set_declared_packages(packages);
    }
    let ctx = paths.into_iter().try_fold(ctx, |mut ctx, p| {
        let sourcemap = Lrc::clone(&sm);
        GLOBALS.set(&globals, || -> crate::Result<_> {
            debug!(file = %p.display(), "parsing");
            let parsed = (|| -> io::Result<_> {
                let src = project.load_file(&p, sourcemap)?;
                debug!("loaded sourcemap");
                let mut recovered_errors = vec![];
                let mut module = parse_file_as_module(
                    src.as_ref(),
                    Syntax::Typescript(TsSyntax {
                        tsx: p.extension().and_then(|extension| extension.to_str()) != Some("ts"),
                        decorators: true,
                        ..Default::default()
                    }),
                    target,
                    None,
                    &mut recovered_errors,
                )
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Could not parse {}: {error:?}", p.display()),
                    )
                })?;
                debug!("finished parsing");
                let mut hygeine = resolver(Mark::new(), Mark::new(), true);
                module.visit_mut_with(&mut hygeine);
                Ok(module)
            })();
            match parsed {
                Ok(module) => {
                    ctx.load_module(p, module);
                }
                Err(error) if is_best_effort(&p) => {
                    warn!("skipping {}: {error}", p.display());
                }
                Err(error) => return Err(error.into()),
            }
            Ok(ctx)
        })
    })?;
    let keys = ctx.module_ids().collect::<Vec<_>>();
    debug!(?keys);
    let env = run_resolver(
        ctx.modules(),
        ctx.file_resolver(),
        secret_packages,
        perm_map,
        suspicious_remotes,
    );
    Ok(ForgeProject {
        sm,
        ctx,
        env,
        funcs: vec![],
    })
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ResolvedEntryPoint<'a> {
    pub function_key: &'a str,
    pub handler: &'a str,
    pub module_bindings: Vec<ModuleBinding<'a>>,
    pub func_name: &'a str,
    pub path: PathBuf,
    pub module: ModId,
    pub def_id: DefId,
    pub invocation_def: DefId,
    pub product_events: Vec<&'a str>,
    pub scheduled: bool,
    pub webtrigger: bool,
    pub invokable: bool,
    pub admin: bool,
}

pub struct ForgeProject<'a> {
    #[allow(dead_code)]
    pub sm: Lrc<SourceMap>,
    pub ctx: AppCtx,
    pub env: Environment,
    pub funcs: Vec<ResolvedEntryPoint<'a>>,
}

impl<'a> ForgeProject<'a> {
    /// Adds the functions that `modules` registers and whose file is one of `paths`.
    ///
    /// Entrypoints that cannot be followed to a function are skipped by every scanner. They are
    /// returned so the report can say so instead of looking like a clean result.
    #[must_use]
    pub fn add_entrypoints(
        &mut self,
        modules: ForgeModules<'a>,
        paths: &HashSet<PathBuf>,
        app_dir: &Path,
    ) -> Vec<CoverageNote> {
        let mut coverage_notes = Vec::new();
        let entrypoints: Vec<_> = modules
            .into_analyzable_functions()
            .filter_map(|entrypoint| {
                let function_key = entrypoint.function.key();
                let handler = entrypoint.handler;
                match entrypoint.function.try_resolve(paths, app_dir) {
                    Ok(function) => Some(Entrypoint {
                        function,
                        handler,
                        module_bindings: entrypoint.module_bindings,
                        invokable: entrypoint.invokable,
                        web_trigger: entrypoint.web_trigger,
                        admin: entrypoint.admin,
                        product_events: entrypoint.product_events,
                        scheduled: entrypoint.scheduled,
                    }),
                    Err(err) => {
                        warn!("could not resolve entrypoint {function_key}: {err}");
                        coverage_notes.push(CoverageNote {
                            function_key: function_key.to_owned(),
                            handler: handler.to_owned(),
                            reason: "the handler file was not found in the app source".to_owned(),
                        });
                        None
                    }
                }
            })
            .collect();
        coverage_notes.extend(self.add_funcs(entrypoints));
        coverage_notes
    }

    /// Adds each entrypoint that resolves to something a checker can start from.
    ///
    /// Entrypoints that do not are skipped by every scanner, so each one is returned as a
    /// coverage note rather than dropped silently.
    fn add_funcs<I: IntoIterator<Item = Entrypoint<'a, Resolved>>>(
        &mut self,
        iter: I,
    ) -> Vec<CoverageNote> {
        let mut notes = Vec::new();
        for entrypoint in iter {
            let function_key = entrypoint.function.key();
            let handler = entrypoint.handler;
            let (func_name, path) = entrypoint.function.into_func_path();
            let mut note = |reason: String| {
                warn!("{function_key}: {reason}");
                notes.push(CoverageNote {
                    function_key: function_key.to_owned(),
                    handler: handler.to_owned(),
                    reason,
                });
            };
            let Some(module) = self.ctx.modid_from_path(&path) else {
                note(format!(
                    "{} was not loaded as a source module",
                    path.display()
                ));
                continue;
            };
            // follows `export { x } from`, `export *` and `import { x }; export { x }`
            let Some(def_id) = self.env.resolve_export(module, func_name) else {
                note(format!(
                    "no export named `{func_name}` could be found in {}",
                    path.display()
                ));
                continue;
            };
            let invocation_def = def_id;
            // Resolve ExportAlias / ResolverHandler chains to the actual definition.
            let def_id = self.env.resolve_alias(def_id);
            if !self.env.is_analyzable_entry(def_id) {
                // A value the definitions cannot see through is still handed to the checkers,
                // which follow it while interpreting; the note records the gap.
                let unresolved = self.env.is_unresolved(def_id);
                note(if unresolved {
                    format!(
                        "`{func_name}` in {} could not be statically resolved to a function",
                        path.display()
                    )
                } else {
                    format!(
                        "`{func_name}` in {} is neither a function nor a resolver with registered callbacks",
                        path.display()
                    )
                });
                if !unresolved {
                    continue;
                }
            }
            self.funcs.push(ResolvedEntryPoint {
                function_key,
                handler: entrypoint.handler,
                module_bindings: entrypoint.module_bindings,
                func_name,
                path,
                module,
                def_id,
                invocation_def,
                product_events: entrypoint.product_events,
                scheduled: entrypoint.scheduled,
                invokable: entrypoint.invokable,
                webtrigger: entrypoint.web_trigger,
                admin: entrypoint.admin,
            });
        }
        notes
    }
}

#[derive(Debug)]
pub struct ForgeProjectFromDir {
    pub dir: PathBuf,
    pub manifest_file_content: String,
}

impl ForgeProjectTrait for ForgeProjectFromDir {
    fn load_file(&self, path: &Path, sourcemap: Lrc<SourceMap>) -> io::Result<Lrc<SourceFile>> {
        sourcemap.load_file(path)
    }

    fn get_paths(&self) -> HashSet<PathBuf> {
        // Entrypoints stay under `src/`. Code outside it is read only when something read imports it.
        let src_files = collect_sourcefiles(&self.dir, &self.dir.join("src/")).collect::<Vec<_>>();
        let imported = collect_imported_files_outside_src(
            &self.dir,
            &src_files,
            &declared_packages(&self.dir).unwrap_or_default(),
        );
        src_files.into_iter().chain(imported).collect()
    }

    fn get_declared_packages(&self) -> Option<HashSet<String>> {
        declared_packages(&self.dir)
    }

    fn get_manifest(&self) -> Result<ForgeManifest<'_>, ManifestError> {
        ForgeManifest::from_yaml(&self.manifest_file_content)
    }
}

impl ResolvedEntryPoint<'_> {
    /// List only the registrations that selected this scanner.
    pub fn manifest_proof(&self, kind: BindingKind) -> String {
        let modules = self
            .module_bindings
            .iter()
            .filter(|binding| binding.kind == kind)
            .map(|binding| {
                // Keep accepting legacy declarations that omitted a key.
                let key = if binding.key.is_empty() {
                    "<missing key>"
                } else {
                    binding.key
                };
                format!("{}: {key} ({})", binding.module_type, binding.property)
            })
            .collect::<Vec<_>>()
            .join(", ");
        if modules.is_empty() {
            return String::new();
        }
        format!(
            "Modules: [{modules}]\nFunction: {}\nHandler: {}",
            self.function_key, self.handler
        )
    }
}
