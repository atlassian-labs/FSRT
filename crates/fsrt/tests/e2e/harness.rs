//! Builds an app from source text, scans it and reads the report.

use clap::Parser;
use forge_analyzer::{
    definitions::PackageData,
    reporter::{Report, Severity, Vulnerability},
};
use forge_loader::manifest::{ForgeManifest, FunctionMod};
use forge_project::ForgeProjectTrait;
use fsrt::{Args, scan_directory};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::{Path, PathBuf},
};
use swc_core::common::{FileName, SourceFile, SourceMap, sync::Lrc};

pub trait ReportExt {
    fn has_no_vulns(&self) -> bool;

    fn contains_secret_vuln(&self, expected_len: usize) -> bool;

    fn vuln_description_contains(&self, check_name: &str, description_snippet: &str) -> bool;

    fn contains_vulns(&self, expected_len: i32) -> bool;

    fn contains_authz_vuln(&self, expected_len: usize) -> bool;

    fn contains_api_token_vuln(&self, expected_len: usize) -> bool;

    fn contains_container_token_vuln(&self, expected_len: usize) -> bool;

    fn contains_arbitrary_code_execution_vuln(&self, expected_len: usize) -> bool;

    fn contains_sql_vuln(&self, severity: Severity, expected_len: usize) -> bool;
}

impl ReportExt for Report {
    #[inline]
    fn has_no_vulns(&self) -> bool {
        self.into_vulns().is_empty()
    }

    #[inline]
    fn contains_authz_vuln(&self, expected_len: usize) -> bool {
        self.into_vulns()
            .iter()
            .filter(|vuln| vuln.check_name().contains("Authorization"))
            .count()
            == expected_len
    }

    #[inline]
    fn contains_api_token_vuln(&self, expected_len: usize) -> bool {
        self.into_vulns()
            .iter()
            .filter(|vuln| vuln.check_name() == "ATLASSIAN_API_TOKEN")
            .count()
            == expected_len
    }

    #[inline]
    fn contains_container_token_vuln(&self, expected_len: usize) -> bool {
        self.into_vulns()
            .iter()
            .filter(|vuln| vuln.check_name() == "ATLASSIAN_CONTAINER_TOKEN")
            .count()
            == expected_len
    }

    #[inline]
    fn contains_arbitrary_code_execution_vuln(&self, expected_len: usize) -> bool {
        self.into_vulns()
            .iter()
            .filter(|vuln| {
                vuln.check_name()
                    .starts_with("Custom-Check-Arbitrary-Code-Execution-")
            })
            .count()
            == expected_len
    }

    #[inline]
    fn contains_secret_vuln(&self, expected_len: usize) -> bool {
        self.into_vulns()
            .iter()
            .filter(|vuln| {
                vuln.check_name()
                    .starts_with("Custom-Check-Hardcoded-Secret-")
            })
            .count()
            == expected_len
    }

    #[inline]
    fn vuln_description_contains(&self, check_name: &str, description_snippet: &str) -> bool {
        self.into_vulns()
            .iter()
            .filter(|vuln| {
                vuln.check_name() == check_name && vuln.description().contains(description_snippet)
            })
            .count()
            == 1
    }

    #[inline]
    fn contains_vulns(&self, expected_len: i32) -> bool {
        self.into_vulns().len() == expected_len as usize
    }

    fn contains_sql_vuln(&self, severity: Severity, expected_len: usize) -> bool {
        self.into_vulns()
            .iter()
            .filter(|vuln| {
                vuln.check_name() == "forge-sql-injection" && vuln.severity() == severity
            })
            .count()
            == expected_len
    }
}

#[derive(Clone)]
pub struct MockForgeProject<'a> {
    pub files_name_to_source: HashMap<PathBuf, Lrc<SourceFile>>,
    pub test_manifest: ForgeManifest<'a>,
    pub manifest_file_content: Option<String>,
    pub cm: Lrc<SourceMap>,
}

impl fmt::Debug for MockForgeProject<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mock Forge Project {:?}", self.files_name_to_source)
    }
}

#[allow(dead_code)]
impl<'a> MockForgeProject<'a> {
    pub fn files_from_string(string: &'a str) -> Self {
        let different_files = string.split("//").filter(|file| !file.is_empty());

        let manifest_file_content = different_files
            .clone()
            .find(|string| {
                string
                    .replace("//", "")
                    .trim_start()
                    .starts_with("manifest.yaml")
                    || string
                        .trim_start()
                        .replace("//", "")
                        .starts_with("manifest.yml")
            })
            .map(|manifest_string| manifest_string.split_once('\n').unwrap().1.to_string());

        let mut mock_forge_project = MockForgeProject {
            files_name_to_source: HashMap::new(),
            test_manifest: ForgeManifest::create_manifest_with_func_mod(FunctionMod {
                key: "main",
                handler: "index.run",
                providers: None,
            }),
            manifest_file_content,
            cm: Lrc::default(),
        };

        for file in different_files {
            let (file_name, file_source) = file.split_once('\n').unwrap();
            if file_name.trim() == "manifest.yml" || file_name.trim() == "manifest.yaml" {
                continue;
            }
            mock_forge_project.add_file(
                file_name.replace("//", "").replace('"', "").trim(),
                file_source.replace('"', ""),
            );
        }
        mock_forge_project
    }

    pub fn add_file(&mut self, p: impl Into<PathBuf>, source: impl Into<String>) {
        let file_name = p.into();
        let source_file = self
            .cm
            .new_source_file(Lrc::new(FileName::Real(file_name.clone())), source.into());

        self.files_name_to_source.insert(file_name, source_file);
    }
}

impl ForgeProjectTrait for MockForgeProject<'_> {
    fn load_file(&self, p: &Path, source_map: Lrc<SourceMap>) -> std::io::Result<Lrc<SourceFile>> {
        let source = self
            .files_name_to_source
            .get(p)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        Ok(source_map.new_source_file(source.name.clone(), source.src.as_ref().clone()))
    }

    fn get_paths(&self) -> HashSet<PathBuf> {
        self.files_name_to_source
            .keys()
            .map(|file| file.into())
            .collect::<HashSet<_>>()
    }

    #[allow(dead_code)]
    fn get_manifest(&self) -> Result<ForgeManifest<'_>, forge_loader::ManifestError> {
        if let Some(manifest_file_content) = &self.manifest_file_content {
            ForgeManifest::from_yaml(manifest_file_content)
        } else {
            Ok(self.test_manifest.clone())
        }
    }
}

pub fn scan_directory_test_with_args(
    forge_test_proj: MockForgeProject<'_>,
    mut args: Args,
) -> forge_analyzer::reporter::Report {
    let secret_packages = std::fs::read_to_string("../../secretdata.yaml")
        .map(|text| PackageData::parse_list(&text).expect("Failed to deserialize packages"))
        .unwrap_or_default();

    match scan_directory(
        PathBuf::new(),
        &mut args,
        &forge_test_proj,
        &secret_packages,
    ) {
        Ok(report) => report,
        Err(err) => panic!("error while scanning {err:?}"),
    }
}

pub fn scan_directory_test(
    forge_test_proj: MockForgeProject<'_>,
) -> forge_analyzer::reporter::Report {
    // disallow parsing arguments meant for test harness (e.g., --nocapture, --exact) from std::env::args()
    let args = Args::parse_from([""]);
    scan_directory_test_with_args(forge_test_proj, args)
}

/// SQL injection only runs when selected, so SQL tests select it explicitly.
pub fn scan_sql_injection_test(
    forge_test_proj: MockForgeProject<'_>,
) -> forge_analyzer::reporter::Report {
    scan_directory_test_with_args(
        forge_test_proj,
        Args::parse_from(["fsrt", "--scanners", "sql-injection"]),
    )
}

/// A finding as `<severity> <check name>`, without the hash that makes the name unique.
fn finding(vuln: &Vulnerability) -> String {
    let name = vuln.check_name();
    let name = name.strip_prefix("Custom-Check-").unwrap_or(name);
    let name = match name.rsplit_once('-') {
        Some((name, hash)) if hash.bytes().all(|byte| byte.is_ascii_digit()) => name,
        _ => name,
    };
    format!("{:?} {name}", vuln.severity())
}

/// Scans `files` and compares every finding, sorted, with `expected`.
///
/// Each file starts with a `// path` line; without a `manifest.yml`, `run` in `src/index` is the
/// app's function. `scanners` is the value of `--scanners`, or empty for the default scanners.
#[track_caller]
pub fn check(files: &str, scanners: &str, expected: &[&str]) {
    let mut args = vec!["fsrt"];
    if !scanners.is_empty() {
        args.extend(["--scanners", scanners]);
    }
    let project = MockForgeProject::files_from_string(files);
    let report = scan_directory_test_with_args(project, Args::parse_from(args));
    assert!(!report.has_errors(), "{report:#?}");
    let mut found: Vec<_> = report.into_vulns().iter().map(finding).collect();
    found.sort();
    assert_eq!(found, expected, "{report:#?}");
}
