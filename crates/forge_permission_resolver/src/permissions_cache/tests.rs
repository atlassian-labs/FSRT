use super::*;
use filetime;
use tempfile::tempdir;

#[test]
fn test_cache_read_write() {
    let temp_dir = tempdir().unwrap();
    let cache_path = temp_dir.path().to_path_buf();
    let config = CacheConfig::new(true, Some(cache_path.clone()));
    let response = r#"{"paths":{}}"#.to_string();
    let cache = PermissionsCache::new(config.clone());

    // Test writing to cache
    assert!(cache.set("test_key", &response).is_ok());

    // Test reading from cache
    let read_response = cache.read("test_key").unwrap();

    assert_eq!(response, read_response);
}

#[test]
fn test_cache_expiration() {
    let temp_dir = tempdir().unwrap();
    let cache_path = temp_dir.path().to_path_buf();
    let config = CacheConfig::new(true, Some(cache_path.clone()));
    let response = r#"{"paths":{}}"#.to_string();
    let cache = PermissionsCache::new(config.clone());

    // Test writing to cache
    assert!(cache.set("test_key", &response).is_ok());

    // Manually set the cache file's modified time to be expired
    let cache_file_path = cache
        .get_cache_path("test_key")
        .unwrap()
        .with_extension("json");
    let one_week_ago = std::time::SystemTime::now() - CACHE_EXPIRATION - Duration::from_secs(1);
    filetime::set_file_mtime(
        &cache_file_path,
        filetime::FileTime::from_system_time(one_week_ago),
    )
    .unwrap();

    // Test reading from cache should fail due to expiration
    assert!(cache.read("test_key").is_none());
}

#[test]
fn test_cache_disabled() {
    let config = CacheConfig::new(false, None);
    let response = r#"{"paths":{}}"#.to_string();
    let cache = PermissionsCache::new(config);

    // Test writing to cache should return ok even the cache is disabled
    assert!(cache.set("test_key", &response).is_ok());
    // Test reading from cache should fail because cache is disabled
    assert!(cache.read("test_key").is_none());
}
