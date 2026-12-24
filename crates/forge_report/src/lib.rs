//! The report a scan produces.

use serde::Serialize;
use time::{Date, OffsetDateTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

// TODO: Can probably use [`Rc`] instead of [`String`]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Vulnerability {
    pub check_name: String,
    pub description: String,
    pub recommendation: &'static str,
    pub proof: String,
    pub severity: Severity,
    pub app_key: String,
    pub app_name: String,
    pub marketplace_security_requirement: &'static str,
    pub date: Date,
}

impl Vulnerability {
    pub fn check_name(&self) -> &str {
        &self.check_name
    }

    fn prepend_proof(&mut self, context: &str) {
        if !context.is_empty() {
            self.proof = format!("{context}\n{}", self.proof);
        }
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn severity(&self) -> Severity {
        self.severity
    }

    pub fn proof(&self) -> &str {
        &self.proof
    }

    pub fn marketplace_security_requirement(&self) -> &str {
        self.marketplace_security_requirement
    }
}

/// A manifest entrypoint the scan could not analyze.
///
/// An entrypoint FSRT cannot follow to a function is skipped by every scanner, so it
/// produces no findings. A note makes that gap visible in the report instead of looking
/// like a clean result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoverageNote {
    pub function_key: String,
    pub handler: String,
    pub reason: String,
}

pub trait IntoVuln {
    fn into_vuln(self, reporter: &Reporter) -> Vulnerability;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    vulns: Vec<Vulnerability>,
    scanner: &'static str,
    #[serde(with = "time::serde::rfc3339")]
    started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    ended_at: OffsetDateTime,
    scanned: Vec<String>,
    errors: bool,
    error_message: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    coverage_notes: Vec<CoverageNote>,
}

pub struct Reporter {
    vulns: Vec<Vulnerability>,
    coverage_notes: Vec<CoverageNote>,
    started_at: OffsetDateTime,
    // (key, name)
    apps: Vec<(String, String)>,
    current_app: usize,
}

impl Reporter {
    #[inline]
    pub fn new() -> Self {
        Self {
            vulns: Vec::new(),
            coverage_notes: Vec::new(),
            started_at: OffsetDateTime::now_utc(),
            apps: Vec::new(),
            current_app: 0,
        }
    }

    #[inline]
    pub fn add_app(&mut self, key: String, name: String) {
        self.apps.push((key, name));
        self.current_app = self.apps.len() - 1;
    }

    #[inline]
    pub fn app_name(&self) -> &str {
        &self.apps[self.current_app].1
    }

    #[inline]
    pub fn app_key(&self) -> &str {
        &self.apps[self.current_app].0
    }

    #[inline]
    pub fn current_date(&self) -> Date {
        self.started_at.date()
    }

    pub fn add_coverage_notes(&mut self, notes: impl IntoIterator<Item = CoverageNote>) {
        self.coverage_notes.extend(notes);
    }

    pub fn add_vulnerabilities(&mut self, vuln_reports: impl IntoIterator<Item = impl IntoVuln>) {
        self.add_vulnerabilities_with_proof(vuln_reports, "");
    }

    /// Prepend entrypoint evidence without changing checker-generated identities.
    pub fn add_vulnerabilities_with_proof(
        &mut self,
        vuln_reports: impl IntoIterator<Item = impl IntoVuln>,
        context: &str,
    ) {
        let vuln_reports = vuln_reports.into_iter();
        self.vulns.reserve(vuln_reports.size_hint().0);
        for vuln in vuln_reports {
            let mut vuln = vuln.into_vuln(self);
            vuln.prepend_proof(context);
            self.vulns.push(vuln);
        }
    }

    #[inline]
    pub fn into_report(self) -> Report {
        Report {
            vulns: self.vulns,
            scanner: "FSRT",
            started_at: self.started_at,
            ended_at: OffsetDateTime::now_utc(),
            scanned: self.apps.into_iter().map(|(key, _)| key).collect(),
            errors: false,
            error_message: String::new(),
            coverage_notes: self.coverage_notes,
        }
    }

    pub fn into_vulns(&self) -> &Vec<Vulnerability> {
        &self.vulns
    }
}

impl Report {
    /// The report as the CLI prints it.
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }

    #[inline]
    pub fn error(error_message: String, scanned: Vec<String>) -> Self {
        let now = OffsetDateTime::now_utc();
        Self {
            vulns: Vec::new(),
            scanner: "FSRT",
            started_at: now,
            ended_at: now,
            scanned,
            errors: true,
            error_message,
            coverage_notes: Vec::new(),
        }
    }

    #[inline]
    pub fn into_vulns(&self) -> &[Vulnerability] {
        &self.vulns
    }

    #[inline]
    pub fn coverage_notes(&self) -> &[CoverageNote] {
        &self.coverage_notes
    }

    #[inline]
    pub fn has_errors(&self) -> bool {
        self.errors
    }

    #[inline]
    pub fn error_message(&self) -> &str {
        &self.error_message
    }
}

impl Default for Reporter {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
