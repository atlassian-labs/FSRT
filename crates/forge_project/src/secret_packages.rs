use forge_ir::definitions::PackageData;
use serde::Deserialize;

/// Reads [`PackageData`], so that the IR crate does not load the serde macros.
#[derive(Deserialize)]
#[serde(remote = "PackageData")]
struct PackageDataFields {
    package_name: String,
    identifier: String,
    method: Option<String>,
    secret_position: u8,
}

#[derive(Deserialize)]
struct Entry(#[serde(with = "PackageDataFields")] PackageData);

/// Parses the YAML list in `secretdata.yaml`.
pub fn parse_secret_packages(yaml: &str) -> Result<Vec<PackageData>, serde_yaml::Error> {
    let entries: Vec<Entry> = serde_yaml::from_str(yaml)?;
    Ok(entries.into_iter().map(|Entry(package)| package).collect())
}
