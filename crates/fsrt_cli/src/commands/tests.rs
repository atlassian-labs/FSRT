use super::*;

const ARI: &str = "ari:cloud:ecosystem::app/07b89c0f-949a-4905-9de9-6c9521035986";
const UUID: &str = "07b89c0f-949a-4905-9de9-6c9521035986";

#[test]
fn normalizes_bare_uuid_and_preserves_ari() {
    assert_eq!(normalize_app_id(UUID), ARI);
    assert_eq!(normalize_app_id(ARI), ARI);
    assert_eq!(normalize_app_id(&format!("  {UUID}  ")), ARI);
}

#[test]
fn cli_app_id_wins_over_config_and_manifest() {
    // A non-existent app_dir proves the manifest is never read.
    let app_dir = Path::new("/nonexistent/fsrt/app/dir");
    assert_eq!(
        resolve_app_id(Some(UUID), Some("config-value"), Some(app_dir)).unwrap(),
        ARI
    );
    assert_eq!(resolve_app_id(Some(ARI), None, Some(app_dir)).unwrap(), ARI);
}

#[test]
fn config_app_id_used_when_cli_absent() {
    let app_dir = Path::new("/nonexistent/fsrt/app/dir");
    assert_eq!(
        resolve_app_id(None, Some(UUID), Some(app_dir)).unwrap(),
        ARI
    );
    assert_eq!(resolve_app_id(None, Some(ARI), Some(app_dir)).unwrap(), ARI);
}

#[test]
fn blank_ids_fall_through_to_manifest() {
    // With no usable ID and a missing manifest, resolution must error rather
    // than silently producing a prefix-only ARI.
    let app_dir = Path::new("/nonexistent/fsrt/app/dir");
    assert!(resolve_app_id(Some("   "), Some(""), Some(app_dir)).is_err());
}
