//! Finalized values for an FCT request.

use tracing::warn;

use crate::mint_common::ForgeClientError;

/// A deployed Forge extension available for FCT minting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionConfig {
    pub(crate) module_key: String,
    pub(crate) deployment_id: String,
    pub(crate) extension_id: String,
    pub(crate) extension_type: String,
}

impl ExtensionConfig {
    /// Returns the module key supplied by the deployment GraphQL response.
    pub fn module_key(&self) -> &str {
        &self.module_key
    }

    /// Returns the extension node ID supplied by the deployment GraphQL response.
    pub fn deployment_id(&self) -> &str {
        &self.deployment_id
    }

    /// Returns the deployed extension ID.
    pub fn extension_id(&self) -> &str {
        &self.extension_id
    }

    /// Returns the deployed extension type.
    pub fn extension_type(&self) -> &str {
        &self.extension_type
    }
}

/// Values required to build FCT mutation variables.
#[derive(Debug)]
pub struct AppConfig {
    pub(crate) context_id: String,
    pub(crate) app_version: String,
    pub(crate) extensions: Vec<ExtensionConfig>,
    pub(crate) installation_id: String,
}

impl AppConfig {
    /// Returns the context ARI.
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// Returns the deployed app version.
    pub fn app_version(&self) -> &str {
        &self.app_version
    }

    /// Returns all deployed extensions captured during client construction.
    pub fn extensions(&self) -> &[ExtensionConfig] {
        &self.extensions
    }

    /// Returns the unique keys of the deployed Forge remote extensions.
    pub fn remote_keys(&self) -> Vec<String> {
        let mut remote_keys = self
            .extensions
            .iter()
            .filter(|extension| extension.extension_type == "core:remote")
            .map(|extension| extension.module_key.clone())
            .collect::<Vec<_>>();
        remote_keys.sort(); // why need to sort and dedup?
        // make sure this only gets from the node you chose
        remote_keys.dedup();
        remote_keys
    }

    /// Returns the first deployed extension whose key exactly matches `module_key`.
    pub fn extension_for_module_key(
        &self,
        module_key: &str,
    ) -> Result<&ExtensionConfig, ForgeClientError> {
        let mut matches = self
            .extensions
            .iter()
            .filter(|extension| extension.module_key == module_key);
        let Some(first) = matches.next() else {
            return Err(ForgeClientError::ModuleKeyNotFound {
                module_key: module_key.to_string(),
                available: self
                    .extensions
                    .iter()
                    .map(|extension| extension.module_key.clone())
                    .collect(),
            });
        };

        let duplicates = matches
            .map(|extension| extension.deployment_id.as_str())
            .collect::<Vec<_>>();
        if !duplicates.is_empty() {
            warn!(
                module_key,
                selected_deployment_id = first.deployment_id,
                duplicate_deployment_ids = ?duplicates,
                "module key matched multiple deployed extensions; using the first"
            );
        }

        Ok(first)
    }

    /// Returns the Forge installation ID.
    pub fn installation_id(&self) -> &str {
        &self.installation_id
    }
}

#[cfg(test)]
mod tests;
