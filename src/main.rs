// src/main.rs
use SecureUserManagementSystem::*;
use std::io::{self, Write};

fn main() -> Result<(), CryptoError> {
    println!(" ====== Secure User Management System ====== ");
    println!("This project includes all cryptographic concepts you've learned\n");
    
    // Display guide
    best_practices::key_storage_guidelines();
    best_practices::nonce_limitations();
    
    println!("\n Initializing database...");
    let db = DatabaseManager::new("users.db")?;
    db.init_tables()?;
    
    let mut crypto_gen = CryptoRandomGenerator::new();
    
    loop {
        println!("\n{}", "=".repeat(50));
        println!("Main Menu:");
        println!("1. Register new user");
        println!("2. Show all users");
        println!("3. Search user");
        println!("4. Delete user");
        println!("5. Show cryptographic examples");
        println!("6. Generate random password");
        println!("7. Exit");
        print!("Your choice: ");
        io::stdout().flush().unwrap();
        
        let mut choice = String::new();
        io::stdin().read_line(&mut choice).unwrap();
        
        match choice.trim() {
            "1" => register_user(&db)?,
            "2" => show_all_users(&db)?,
            "3" => search_user(&db)?,
            "4" => delete_user(&db)?,
            "5" => show_crypto_examples(&mut crypto_gen)?,
            "6" => generate_password(&mut crypto_gen)?,
            "7" => {
                println!(" Goodbye!");
                break;
            }
            _ => println!("❌ Invalid choice!"),
        }
    }
    
    Ok(())
}

fn register_user(db: &DatabaseManager) -> Result<(), CryptoError> {
    println!("\n Register new user");
    
    print!("Username: ");
    io::stdout().flush().unwrap();
    let mut username = String::new();
    io::stdin().read_line(&mut username).unwrap();
    
    print!("Email: ");
    io::stdout().flush().unwrap();
    let mut email = String::new();
    io::stdin().read_line(&mut email).unwrap();
    
    print!("Password: ");
    io::stdout().flush().unwrap();
    let mut password = String::new();
    io::stdin().read_line(&mut password).unwrap();
    
    let user_data = CreateUserRequest {
        username: username.trim().to_string(),
        email: email.trim().to_string(),
        password: password.trim().to_string(),
    };
    
    match db.create_user(user_data) {
        Ok(user) => {
            println!("\n User registered successfully!");
            println!(" ID: {}", user.id);
            println!(" Username: {}", user.username);
            println!(" Email: {}", user.email);
            println!(" Encryption key: {}...", &user.encryption_key[..16]);
            println!(" Salt: {}...", &user.salt[..16]);
        }
        Err(e) => println!("❌ Registration error: {}", e),
    }
    
    Ok(())
}

fn show_all_users(db: &DatabaseManager) -> Result<(), CryptoError> {
    println!("\n All users:");
    println!("{:-<60}", "");
    
    let users = db.get_all_users()?;
    
    if users.is_empty() {
        println!("No users found!");
        return Ok(());
    }
    
    for user in users {
        println!(" ID: {}", user.id);
        println!(" Username: {}", user.username);
        println!(" Email: {}", user.email);
        println!(" Registration date: {}", user.created_at.format("%Y-%m-%d %H:%M:%S"));
        println!(" Key: {}...", &user.encryption_key[..16]);
        println!("{:-<60}", "");
    }
    
    Ok(())
}

fn search_user(db: &DatabaseManager) -> Result<(), CryptoError> {
    print!("\n Username to search: ");
    io::stdout().flush().unwrap();
    
    let mut username = String::new();
    io::stdin().read_line(&mut username).unwrap();
    
    match db.get_user_by_username(username.trim()) {
        Ok(user) => {
            println!("\n User found:");
            println!(" ID: {}", user.id);
            println!(" Username: {}", user.username);
            println!(" Email: {}", user.email);
            println!(" Registration date: {}", user.created_at.format("%Y-%m-%d %H:%M:%S"));
            println!(" Full key: {}", user.encryption_key);
            println!(" Full salt: {}", user.salt);
            println!(" Status: {}", if user.is_active { "active" } else { "inactive" });
        }
        Err(e) => println!("❌ Error: {}", e),
    }
    
    Ok(())
}

fn delete_user(db: &DatabaseManager) -> Result<(), CryptoError> {
    print!("\n  User ID to delete: ");
    io::stdout().flush().unwrap();
    
    let mut id_str = String::new();
    io::stdin().read_line(&mut id_str).unwrap();
    
    if let Ok(id) = id_str.trim().parse::<i64>() {
        print!("Are you sure? (y/n): ");
        io::stdout().flush().unwrap();
        
        let mut confirm = String::new();
        io::stdin().read_line(&mut confirm).unwrap();
        
        if confirm.trim().to_lowercase() == "y" {
            db.delete_user(id)?;
        } else {
            println!("Operation cancelled");
        }
    } else {
        println!("❌ Invalid ID!");
    }
    
    Ok(())
}

fn show_crypto_examples(gen: &mut CryptoRandomGenerator) -> Result<(), CryptoError> {
    println!("\n ====== Cryptographic Value Generation Examples ======");
    
    // Generate various key types
    println!("\n Key types:");
    let aes_key = gen.generate_key(KeyAlgorithm::Aes256, Some("AES-256"));
    println!("  AES-256: {}...", &aes_key.to_hex()[..16]);
    
    let chacha_key = gen.generate_key(KeyAlgorithm::ChaCha20, Some("ChaCha20"));
    println!("  ChaCha20: {}...", &chacha_key.to_hex()[..16]);
    
    // Generate nonces
    println!("\n Nonce types:");
    let aes_nonce = Nonce::generate(&mut gen.rng, NonceAlgorithm::AesGcm);
    println!("  AES-GCM: {}...", &aes_nonce.to_hex()[..16]);
    
    let xchacha_nonce = Nonce::generate(&mut gen.rng, NonceAlgorithm::XChaCha20Poly1305);
    println!("  XChaCha20-Poly1305: {}...", &xchacha_nonce.to_hex()[..16]);
    
    // Generate salts
    println!("\n Salt types:");
    let salt = gen.generate_salt();
    println!("  Default (16 bytes): {}...", &salt.to_hex()[..16]);
    
    // Generate AEAD pairs
    println!("\n Key/Nonce pairs for AEAD:");
    let (key, nonce) = gen.generate_aead_pair(AeadAlgorithm::Aes256Gcm);
    println!("  AES-256-GCM Key: {}...", &key.to_hex()[..16]);
    println!("  AES-GCM Nonce: {}...", &nonce.to_hex()[..16]);
    
    // Session materials
    println!("\n Session Materials:");
    let session = gen.generate_session_materials("test-session-123");
    println!("  Session ID: {}", session.session_id);
    println!("  AES Key: {}...", &session.aes_key.to_hex()[..16]);
    println!("  HMAC Key: {}...", &session.hmac_key.to_hex()[..16]);
    println!("  Salt: {}...", &session.salt.to_hex()[..16]);
    println!("  Nonce: {}...", &session.nonce.to_hex()[..16]);
    
    // Compare with insecure method
    println!("\n  Comparison with insecure method:");
    let dangerous = best_practices::dangerous_random();
    let secure = best_practices::secure_random(8);
    println!("  Insecure method (time-based): {:02x?}", dangerous);
    println!("  Secure method (CSPRNG): {:02x?}", secure);
    
    Ok(())
}

fn generate_password(gen: &mut CryptoRandomGenerator) -> Result<(), CryptoError> {
    print!("\n Password length (default 16): ");
    io::stdout().flush().unwrap();
    
    let mut length_str = String::new();
    io::stdin().read_line(&mut length_str).unwrap();
    
    let length = length_str.trim().parse().unwrap_or(16);
    let password = gen.generate_random_password(length);

    println!("\n Random password generated:");
    println!(" {}", password);
    println!(" Length: {} characters", password.len());
    println!(" This password contains numbers, letters, and symbols");
    
    Ok(())
}