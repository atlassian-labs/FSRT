//! The command line of `fsrt`: its options, logging and the `remote` subcommands.
//!
//! This crate does not depend on the analyzer, so cargo compiles the two in parallel.

#[cfg(feature = "remote")]
mod commands;

use std::path::PathBuf;

use clap::{Parser, ValueEnum, ValueHint};
use forge_utils::{DEFAULT_EXCLUDED_SECRET_SUFFIXES, DEFAULT_SECRET_SUFFIXES};
use tracing_subscriber::{EnvFilter, prelude::*};
use tracing_tree::HierarchicalLayer;

#[cfg(feature = "remote")]
use crate::commands::Command;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Scanner {
    Authentication,
    Authorization,
    AuthHeader,
    Permission,
    Secret,
    SecretLogging,
    ArbitraryCodeExecution,
    RuntimeVersion,
    SqlInjection,
    PersonalDataLogging,
}

impl Scanner {
    /// Opt-in scanners only run when selected with `--scanners`.
    pub fn enabled_by_default(self) -> bool {
        !matches!(
            self,
            Self::SecretLogging
                | Self::ArbitraryCodeExecution
                | Self::SqlInjection
                | Self::PersonalDataLogging
        )
    }
}

/// Options for one scanner are a flattened group: each flag is prefixed with the
/// scanner's name, and `--help` lists the group under its own heading.
#[derive(clap::Args, Debug)]
#[command(next_help_heading = "Secret logging (--scanners secret-logging)")]
pub struct SecretLoggingArgs {
    /// Comma separated property-name suffixes that mark a secret, compared
    /// case-insensitively after removing `_` and `-`. A property read from a
    /// secret is reported only when its last property name matches one.
    #[arg(
        long = "secret-logging-suffixes",
        value_name = "SUFFIXES",
        value_delimiter = ',',
        default_values = DEFAULT_SECRET_SUFFIXES
    )]
    pub suffixes: Vec<String>,

    /// Comma separated suffixes that never mark a secret. The longest
    /// matching suffix decides.
    #[arg(
        long = "secret-logging-excluded-suffixes",
        value_name = "SUFFIXES",
        value_delimiter = ',',
        default_values = DEFAULT_EXCLUDED_SECRET_SUFFIXES
    )]
    pub excluded_suffixes: Vec<String>,
}

/// A kind of personal data the personal-data logging scanner reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum PersonalDataKind {
    Name,
    Email,
    AccountId,
}

#[derive(clap::Args, Debug)]
#[command(next_help_heading = "Personal data logging (--scanners personal-data-logging)")]
pub struct PersonalDataLoggingArgs {
    /// Comma separated kinds of personal data to report. Narrowing the kinds
    /// never changes the check name of a finding that is still reported.
    #[arg(
        long = "personal-data-logging-kinds",
        value_name = "KINDS",
        value_enum,
        value_delimiter = ',',
        default_values_t = [
            PersonalDataKind::Name,
            PersonalDataKind::Email,
            PersonalDataKind::AccountId,
        ]
    )]
    pub kinds: Vec<PersonalDataKind>,

    /// Also report issue summaries and comment text from product events. Hidden
    /// because it is not settled whether they count as personal data.
    #[arg(long = "personal-data-logging-user-content", hide = true)]
    pub user_content: bool,
}

#[derive(Parser, Debug)]
#[command(name = "fsrt", author, version, about, long_about = None)]
pub struct Args {
    #[arg(short, long)]
    pub debug: bool,

    /// Print diagnostics to stderr. A valid `FORGE_LOG` filter takes precedence.
    #[arg(long, global = true, default_value_t = false, display_order = 100)]
    pub verbose: bool,

    /// Dump the IR for the specified function
    #[arg(long)]
    pub dump_ir: Option<String>,

    /// Dump the Dominator Tree for specified file
    #[arg(long)]
    pub dump_dt: Option<String>,

    /// A specific function to scan. Must be an entrypoint specified in `manifest.yml`
    #[arg(short, long)]
    pub function: Option<String>,

    /// The Marketplace app key.
    #[arg(long)]
    pub appkey: Option<String>,

    /// A file to redirect output to.
    #[arg(short, long)]
    pub out: Option<PathBuf>,

    /// Accepted for compatibility; no scanner uses a GraphQL schema.
    #[arg(long)]
    pub graphql_schema_path: Option<PathBuf>,

    /// If true, disable cached permissions and re-download and reparse Swagger files.
    #[arg(long, default_value_t = false)]
    pub no_cache: bool,

    /// Path to store or load cached permissions. If not provided, defaults to `~/.cache/fsrt`.
    #[arg(long)]
    pub cached_permissions_path: Option<PathBuf>,

    /// Comma separated list of scanners to enable. Defaults to all of them except
    /// secret-logging, arbitrary-code-execution, sql-injection and
    /// personal-data-logging, which only run when selected.
    #[arg(long, value_delimiter = ',')]
    pub scanners: Vec<Scanner>,

    /// Scan all function/closure bodies for auth-header issues, not just entrypoint-reachable code.
    #[arg(long, default_value_t = true)]
    pub scan_functions: bool,

    /// The directory to scan. Assumes there is a `manifest.ya?ml` file in the top level
    /// directory, and that the handlers are located in `src/`. `src/` is read in full. A source
    /// file anywhere else in the app is read only when a file that is read imports it, by a
    /// relative path, a path from the app root or a path under `src/`, directly or through
    /// other such files: a front-end bundle or a leftover build folder that nothing imports is
    /// skipped. Files in `node_modules/` and dot-folders and minified `*.min.js` builds are
    /// never read, and imports of packages, dynamic imports with a variable, `tsconfig.json`
    /// path aliases and monorepo workspace packages are not followed. At most 2,000 files
    /// outside `src/` are read; the rest are skipped with a warning. Symlinks to files inside
    /// the app are read; links to folders or outside the app are not
    #[arg(name = "DIRS", default_values_os_t = std::env::current_dir(), value_hint = ValueHint::DirPath)]
    pub dirs: Vec<PathBuf>,

    /// Run a subcommand instead of the default scan.
    #[cfg(feature = "remote")]
    #[command(subcommand)]
    pub(crate) command: Option<Command>,

    #[arg(long)]
    pub enable_aec_mode: bool,

    #[command(flatten)]
    pub secret_logging: SecretLoggingArgs,

    #[command(flatten)]
    pub personal_data_logging: PersonalDataLoggingArgs,
}

impl Args {
    pub fn scanner_enabled(&self, scanner: Scanner) -> bool {
        if self.scanners.is_empty() {
            scanner.enabled_by_default()
        } else {
            self.scanners.contains(&scanner)
        }
    }
}

fn select_env_filter(configured: Option<EnvFilter>, diagnostics_requested: bool) -> EnvFilter {
    configured.unwrap_or_else(|| {
        if diagnostics_requested {
            EnvFilter::new("info")
        } else {
            EnvFilter::new("")
        }
    })
}

/// Parses the command line, starts logging and runs the subcommand, if any. Returns the options
/// of the scan to run, or `None` after a subcommand.
pub fn start() -> Result<Option<Args>> {
    let args = argfile::expand_args(argfile::parse_fromfile, argfile::PREFIX)?;
    let args = Args::parse_from(args);
    #[cfg_attr(not(feature = "remote"), expect(unused_mut))]
    let mut diagnostics_requested = args.verbose;
    #[cfg(feature = "remote")]
    {
        diagnostics_requested |= args
            .command
            .as_ref()
            .is_some_and(Command::diagnostic_logging_requested);
    }
    let env_filter = select_env_filter(
        EnvFilter::try_from_env("FORGE_LOG").ok(),
        diagnostics_requested,
    );
    tracing_subscriber::registry()
        .with(HierarchicalLayer::new(2))
        .with(env_filter)
        .init();

    #[cfg(feature = "remote")]
    if let Some(command) = &args.command {
        if let Err(err) = command.run() {
            eprintln!("error: {err}");
            let mut source = err.source();
            while let Some(cause) = source {
                eprintln!("  caused by: {cause}");
                source = cause.source();
            }
            std::process::exit(1);
        }
        return Ok(None);
    }

    Ok(Some(args))
}
