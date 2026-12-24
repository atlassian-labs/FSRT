use std::{fs, path::Path};

use clap::Subcommand;

use forge_loader::find_manifest_path;

use crate::Result;

pub(crate) mod invoke_extension;
#[cfg(feature = "mint_cookie")]
pub(crate) mod mint_cookie;
pub(crate) mod mint_fct;
pub(crate) mod mint_fit;

const APP_ID_ARI_PREFIX: &str = "ari:cloud:ecosystem::app/";

/// Accepts an app ID as either a bare `{uuid}` or a full
/// `ari:cloud:ecosystem::app/{uuid}` ARI and returns the ARI form the deployment
/// GraphQL API expects.
fn normalize_app_id(app_id: &str) -> String {
    let app_id = app_id.trim();
    if app_id.starts_with(APP_ID_ARI_PREFIX) {
        app_id.to_string()
    } else {
        format!("{APP_ID_ARI_PREFIX}{app_id}")
    }
}

/// Resolves the Forge app ID.
///
/// Precedence is the `--app-id` CLI argument, then `app_id` in the config file,
/// then the `app.id` read from the app manifest. The manifest is consulted only
/// when neither the CLI nor the config supplies an ID, so a deployed app can be
/// targeted without a local checkout.
fn resolve_app_id(
    cli_app_id: Option<&str>,
    config_app_id: Option<&str>,
    app_dir: Option<&Path>,
) -> Result<String> {
    let supplied = cli_app_id
        .or(config_app_id)
        .map(str::trim)
        .filter(|app_id| !app_id.is_empty());
    if let Some(app_id) = supplied {
        return Ok(normalize_app_id(app_id));
    }

    let app_dir = app_dir.unwrap_or_else(|| Path::new("."));
    let manifest_path = find_manifest_path(app_dir)?;
    let manifest_text = fs::read_to_string(manifest_path)?;
    let manifest = forge_loader::manifest::ForgeManifest::from_yaml(&manifest_text)?;
    Ok(manifest.app.id.to_string())
}

fn parse_json(value: &str) -> std::result::Result<serde_json::Value, String> {
    let json: serde_json::Value =
        serde_json::from_str(value).map_err(|error| format!("invalid JSON: {error}"))?;

    if !json.is_object() {
        return Err("must be a JSON object".to_string());
    }

    Ok(json)
}

/// CLI subcommands.
#[derive(Subcommand, Debug)]
pub(crate) enum Command {
    /// Interact with deployed Forge apps.
    Remote {
        #[command(subcommand)]
        command: RemoteCommand,
    },
}

/// Deployed Forge app interaction subcommands.
#[derive(Subcommand, Debug)]
pub(crate) enum RemoteCommand {
    /// Invoke a deployed extension with a custom payload.
    InvokeExtension(invoke_extension::InvokeExtensionArgs),

    /// Mint an FCT for a deployed module.
    MintFct(mint_fct::MintFctArgs),

    /// Mint a FIT for a deployed module and Forge remote.
    MintFit(mint_fit::MintFitArgs),

    /// Save an Atlassian session cookie through a browser login.
    #[cfg(feature = "mint_cookie")]
    MintCookie(mint_cookie::MintCookieArgs),
}

impl Command {
    pub(crate) fn diagnostic_logging_requested(&self) -> bool {
        match self {
            Self::Remote { command } => command.diagnostic_logging_requested(),
        }
    }

    pub(crate) fn run(&self) -> Result<()> {
        match self {
            Self::Remote { command } => command.run(),
        }
    }
}

impl RemoteCommand {
    fn diagnostic_logging_requested(&self) -> bool {
        match self {
            Self::InvokeExtension(args) => args.diagnostic_logging_requested(),
            Self::MintFct(args) => args.diagnostic_logging_requested(),
            Self::MintFit(args) => args.diagnostic_logging_requested(),
            #[cfg(feature = "mint_cookie")]
            Self::MintCookie(args) => args.diagnostic_logging_requested(),
        }
    }

    fn run(&self) -> Result<()> {
        match self {
            Self::InvokeExtension(args) => invoke_extension::run(args),
            Self::MintFct(args) => mint_fct::run(args),
            Self::MintFit(args) => mint_fit::run(args),
            #[cfg(feature = "mint_cookie")]
            Self::MintCookie(args) => mint_cookie::run(args),
        }
    }
}

#[cfg(test)]
mod tests;
