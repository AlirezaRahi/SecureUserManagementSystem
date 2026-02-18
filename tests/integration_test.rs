// tests/integration_test.rs
use SecureUserManagementSystem::*;
use tempfile::NamedTempFile;

#[test]
fn test_full_user_workflow() {
    let temp_file = NamedTempFile::new().unwrap();
    let db_path = temp_file.path().to_str().unwrap();
    
    let db = DatabaseManager::new(db_path).unwrap();
    db.init_tables().unwrap();
    
    // Register user
    let user_data = CreateUserRequest {
        username: "integration_test".to_string(),
        email: "test@integration.com".to_string(),
        password: "TestPass123!".to_string(),
    };
    
    let user = db.create_user(user_data).unwrap();
    assert_eq!(user.username, "integration_test");
    
    // Update last login
    db.update_last_login(user.id).unwrap();
    
    // Search user
    let found_user = db.get_user_by_username("integration_test").unwrap();
    assert_eq!(found_user.email, "test@integration.com");
    
    // List all users
    let users = db.get_all_users().unwrap();
    assert!(!users.is_empty());
    
    // Delete user
    db.delete_user(user.id).unwrap();
    let users = db.get_all_users().unwrap();
    assert!(users.is_empty());
}

#[test]
fn test_crypto_randomness() {
    let mut gen = CryptoRandomGenerator::new();
    
    // Test different key generation
    let key1 = gen.generate_user_encryption_key();
    let key2 = gen.generate_user_encryption_key();
    assert_ne!(key1.data, key2.data);
    
    // Test salt generation
    let salt1 = gen.generate_salt();
    let salt2 = gen.generate_salt();
    assert_ne!(salt1.data, salt2.data);
    
    // Test password generation
    let pass1 = gen.generate_random_password(10);
    let pass2 = gen.generate_random_password(10);
    assert_ne!(pass1, pass2);
    assert_eq!(pass1.len(), 10);
    assert_eq!(pass2.len(), 10);
}

#[test]
fn test_nonce_uniqueness() {
    let mut gen = CryptoRandomGenerator::new();
    let mut used_nonces = Vec::new();
    
    for _ in 0..10 {
        let nonce = Nonce::generate(&mut gen.rng, NonceAlgorithm::AesGcm);
        assert!(nonce.is_unique(&used_nonces));
        used_nonces.push(nonce.data.clone());
    }
}