use rand::{RngCore, CryptoRng};
use rand_core::OsRng;
use std::fmt;
use serde::{Serialize, Deserialize};
use thiserror::Error;

// ================ Section 1: Error Definitions ================
#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("Random number generation error: {0}")]
    RandomGenerationError(String),
    
    #[error("Hex decode error: {0}")]
    HexDecodeError(#[from] hex::FromHexError),
    
    #[error("Invalid length for {0}")]
    InvalidLength(String),
    
    #[error("Nonce overflow - need to generate new key")]
    NonceOverflow,
    
    #[error("Database error: {0}")]
    DatabaseError(String),
}

// ================ Section 2: Cryptographic Type Definitions ================
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CryptoRandom {
    Key(Key),
    Nonce(Nonce),
    Salt(Salt),
    IV(InitializationVector),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Key {
    pub data: Vec<u8>,
    pub algorithm: KeyAlgorithm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAlgorithm {
    Aes128,
    Aes256,
    ChaCha20,
    HmacSha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nonce {
    pub data: Vec<u8>,
    pub algorithm: NonceAlgorithm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NonceAlgorithm {
    AesGcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Salt {
    pub data: Vec<u8>,
    pub length: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitializationVector {
    pub data: Vec<u8>,
    pub mode: BlockMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockMode {
    Cbc,
    Ctr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AeadAlgorithm {
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

// ================ Section 3: Key Implementation ================
impl Key {
    pub fn generate<R: RngCore + CryptoRng>(
        rng: &mut R,
        algorithm: KeyAlgorithm,
    ) -> Self {
        let length = match algorithm {
            KeyAlgorithm::Aes128 => 16,
            KeyAlgorithm::Aes256 => 32,
            KeyAlgorithm::ChaCha20 => 32,
            KeyAlgorithm::HmacSha256 => 32,
        };
        
        let mut data = vec![0u8; length];
        rng.fill_bytes(&mut data);
        Self { data, algorithm }
    }
    
    pub fn from_hex(hex_str: &str, algorithm: KeyAlgorithm) -> Result<Self, CryptoError> {
        let data = hex::decode(hex_str)?;
        if data.len() != Self::length_for_algorithm(algorithm) {
            return Err(CryptoError::InvalidLength("Key".to_string()));
        }
        Ok(Self { data, algorithm })
    }
    
    pub fn length_for_algorithm(algorithm: KeyAlgorithm) -> usize {
        match algorithm {
            KeyAlgorithm::Aes128 => 16,
            KeyAlgorithm::Aes256 => 32,
            KeyAlgorithm::ChaCha20 => 32,
            KeyAlgorithm::HmacSha256 => 32,
        }
    }
    
    pub fn to_hex(&self) -> String {
        hex::encode(&self.data)
    }
}

// ================ Section 4: Nonce Implementation ================
impl Nonce {
    pub fn generate<R: RngCore + CryptoRng>(
        rng: &mut R,
        algorithm: NonceAlgorithm,
    ) -> Self {
        let length = match algorithm {
            NonceAlgorithm::AesGcm => 12,
            NonceAlgorithm::ChaCha20Poly1305 => 12,
            NonceAlgorithm::XChaCha20Poly1305 => 24,
        };
        
        let mut data = vec![0u8; length];
        rng.fill_bytes(&mut data);
        Self { data, algorithm }
    }
    
    pub fn increment(&mut self) -> Result<(), CryptoError> {
        for i in 0..self.data.len() {
            let (value, overflow) = self.data[i].overflowing_add(1);
            self.data[i] = value;
            if !overflow {
                return Ok(());
            }
        }
        Err(CryptoError::NonceOverflow)
    }
    
    pub fn is_unique(&self, used_nonces: &[Vec<u8>]) -> bool {
        !used_nonces.contains(&self.data)
    }
    
    pub fn to_hex(&self) -> String {
        hex::encode(&self.data)
    }
}

// ================ Section 5: Salt Implementation ================
impl Salt {
    pub fn generate<R: RngCore + CryptoRng>(
        rng: &mut R,
        length: usize,
    ) -> Self {
        if length < 8 {
            panic!("Salt length must be at least 8 bytes");
        }
        let mut data = vec![0u8; length];
        rng.fill_bytes(&mut data);
        Self { data, length }
    }
    
    pub fn generate_default<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self::generate(rng, 16)
    }
    
    pub fn for_pbkdf2<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self::generate(rng, 16)
    }
    
    pub fn for_bcrypt<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self::generate(rng, 16)
    }
    
    pub fn for_argon2<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self::generate(rng, 16)
    }
    
    pub fn to_hex(&self) -> String {
        hex::encode(&self.data)
    }
}

// ================ Section 6: IV Implementation ================
impl InitializationVector {
    pub fn generate<R: RngCore + CryptoRng>(
        rng: &mut R,
        mode: BlockMode,
    ) -> Self {
        let length = match mode {
            BlockMode::Cbc => 16,
            BlockMode::Ctr => 16,
        };
        
        let mut data = vec![0u8; length];
        rng.fill_bytes(&mut data);
        Self { data, mode }
    }
    
    pub fn from_nonce(nonce: &Nonce, mode: BlockMode) -> Option<Self> {
        match mode {
            BlockMode::Ctr => Some(Self {
                data: nonce.data.clone(),
                mode,
            }),
            _ => None,
        }
    }
    
    pub fn to_hex(&self) -> String {
        hex::encode(&self.data)
    }
}

// ================ Section 7: User Structure ================
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub email: String,
    pub password_hash: String,  // In real project, this should be hashed
    pub salt: String,
    pub encryption_key: String,  // User's encryption key
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_login: Option<chrono::DateTime<chrono::Utc>>,
    pub is_active: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: String,
    pub password: String,
}

// ================ Section 8: Cryptographic Generator ================
pub struct CryptoRandomGenerator {
    pub rng: OsRng,
}

impl CryptoRandomGenerator {
    pub fn new() -> Self {
        Self { rng: OsRng }
    }
    
    pub fn generate_key(&mut self, algorithm: KeyAlgorithm, id: Option<&str>) -> Key {
        let key = Key::generate(&mut self.rng, algorithm);
        if let Some(id) = id {
            println!(" Key '{}' generated for {:?}", id, algorithm);
        }
        key
    }
    
    pub fn generate_aead_pair(&mut self, algorithm: AeadAlgorithm) -> (Key, Nonce) {
        let (key_algo, nonce_algo) = match algorithm {
            AeadAlgorithm::Aes256Gcm => (KeyAlgorithm::Aes256, NonceAlgorithm::AesGcm),
            AeadAlgorithm::ChaCha20Poly1305 => (KeyAlgorithm::ChaCha20, NonceAlgorithm::ChaCha20Poly1305),
            AeadAlgorithm::XChaCha20Poly1305 => (KeyAlgorithm::ChaCha20, NonceAlgorithm::XChaCha20Poly1305),
        };
        
        let key = self.generate_key(key_algo, None);
        let nonce = Nonce::generate(&mut self.rng, nonce_algo);
        (key, nonce)
    }
    
    pub fn generate_session_materials(&mut self, session_id: &str) -> SessionMaterials {
        let aes_key = self.generate_key(KeyAlgorithm::Aes256, Some("aes_key"));
        let hmac_key = self.generate_key(KeyAlgorithm::HmacSha256, Some("hmac_key"));
        let salt = Salt::generate_default(&mut self.rng);
        let nonce = Nonce::generate(&mut self.rng, NonceAlgorithm::AesGcm);
        
        SessionMaterials {
            session_id: session_id.to_string(),
            aes_key,
            hmac_key,
            salt,
            nonce,
            created_at: std::time::SystemTime::now(),
        }
    }
    
    pub fn generate_user_encryption_key(&mut self) -> Key {
        self.generate_key(KeyAlgorithm::Aes256, Some("user_encryption_key"))
    }
    
    pub fn generate_salt(&mut self) -> Salt {
        Salt::generate_default(&mut self.rng)
    }
    
    // Helper function to generate random password
    pub fn generate_random_password(&mut self, length: usize) -> String {
        const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                                abcdefghijklmnopqrstuvwxyz\
                                0123456789!@#$%^&*()_+-=";
        
        let mut password = Vec::with_capacity(length);
        for _ in 0..length {
            let idx = (self.rng.next_u32() as usize) % CHARSET.len();
            password.push(CHARSET[idx]);
        }
        
        String::from_utf8(password).unwrap()
    }
}

#[derive(Debug)]
pub struct SessionMaterials {
    pub session_id: String,
    pub aes_key: Key,
    pub hmac_key: Key,
    pub salt: Salt,
    pub nonce: Nonce,
    pub created_at: std::time::SystemTime,
}

// ================ Section 9: Database Management ================
use sqlite::{Connection, State};

pub struct DatabaseManager {
    connection: Connection,
}

impl DatabaseManager {
    pub fn new(db_path: &str) -> Result<Self, CryptoError> {
        let connection = sqlite::open(db_path)
            .map_err(|e| CryptoError::DatabaseError(e.to_string()))?;
        
        Ok(Self { connection })
    }
    
    pub fn init_tables(&self) -> Result<(), CryptoError> {
        let query = "
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                encryption_key TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_login TEXT,
                is_active INTEGER DEFAULT 1
            );
            
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                session_token TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            
            CREATE TABLE IF NOT EXISTS used_nonces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nonce TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                used_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
        ";
        
        self.connection.execute(query)
            .map_err(|e| CryptoError::DatabaseError(e.to_string()))?;
        
        println!(" Database tables created successfully");
        Ok(())
    }
    
    pub fn create_user(&self, user_data: CreateUserRequest) -> Result<User, CryptoError> {
        let mut crypto_gen = CryptoRandomGenerator::new();
        
        // Generate salt and encryption key for the user
        let salt = crypto_gen.generate_salt();
        let encryption_key = crypto_gen.generate_user_encryption_key();
        
        // In a real project, hash the password
        let password_hash = format!("hashed_{}_{}", user_data.password, salt.to_hex());
        
        let now = chrono::Utc::now();
        let created_at = now.to_rfc3339();
        
        let query = format!(
            "INSERT INTO users (username, email, password_hash, salt, encryption_key, created_at, is_active)
            VALUES ('{}', '{}', '{}', '{}', '{}', '{}', 1);",
            user_data.username,
            user_data.email,
            password_hash,
            salt.to_hex(),
            encryption_key.to_hex(),
            created_at
        );
        
        self.connection.execute(&query)
            .map_err(|e| CryptoError::DatabaseError(e.to_string()))?;
        
        // Get the created user
        self.get_user_by_username(&user_data.username)
    }
    
    pub fn get_user_by_username(&self, username: &str) -> Result<User, CryptoError> {
        let query = format!("SELECT * FROM users WHERE username = '{}';", username);
        
        let mut statement = self.connection.prepare(&query)
            .map_err(|e| CryptoError::DatabaseError(e.to_string()))?;
        
        if let Ok(State::Row) = statement.next() {
            let user = User {
                id: statement.read::<i64, _>("id").unwrap(),
                username: statement.read::<String, _>("username").unwrap(),
                email: statement.read::<String, _>("email").unwrap(),
                password_hash: statement.read::<String, _>("password_hash").unwrap(),
                salt: statement.read::<String, _>("salt").unwrap(),
                encryption_key: statement.read::<String, _>("encryption_key").unwrap(),
                created_at: chrono::DateTime::parse_from_rfc3339(
                    &statement.read::<String, _>("created_at").unwrap()
                ).unwrap().with_timezone(&chrono::Utc),
                last_login: None, // In real project, read from database
                is_active: statement.read::<i64, _>("is_active").unwrap() == 1,
            };
            Ok(user)
        } else {
            Err(CryptoError::DatabaseError("User not found".to_string()))
        }
    }
    
    pub fn get_all_users(&self) -> Result<Vec<User>, CryptoError> {
        let query = "SELECT * FROM users ORDER BY created_at DESC;";
        let mut statement = self.connection.prepare(query)
            .map_err(|e| CryptoError::DatabaseError(e.to_string()))?;
        
        let mut users = Vec::new();
        while let Ok(State::Row) = statement.next() {
            users.push(User {
                id: statement.read::<i64, _>("id").unwrap(),
                username: statement.read::<String, _>("username").unwrap(),
                email: statement.read::<String, _>("email").unwrap(),
                password_hash: statement.read::<String, _>("password_hash").unwrap(),
                salt: statement.read::<String, _>("salt").unwrap(),
                encryption_key: statement.read::<String, _>("encryption_key").unwrap(),
                created_at: chrono::DateTime::parse_from_rfc3339(
                    &statement.read::<String, _>("created_at").unwrap()
                ).unwrap().with_timezone(&chrono::Utc),
                last_login: None,
                is_active: statement.read::<i64, _>("is_active").unwrap() == 1,
            });
        }
        
        Ok(users)
    }
    
    pub fn update_last_login(&self, user_id: i64) -> Result<(), CryptoError> {
        let now = chrono::Utc::now().to_rfc3339();
        let query = format!("UPDATE users SET last_login = '{}' WHERE id = {};", now, user_id);
        
        self.connection.execute(&query)
            .map_err(|e| CryptoError::DatabaseError(e.to_string()))?;
        
        Ok(())
    }
    
    pub fn delete_user(&self, user_id: i64) -> Result<(), CryptoError> {
        let query = format!("DELETE FROM users WHERE id = {};", user_id);
        
        self.connection.execute(&query)
            .map_err(|e| CryptoError::DatabaseError(e.to_string()))?;
        
        println!(" User with ID {} deleted", user_id);
        Ok(())
    }
}

// ================ Section 10: Best Practices Guide ================
pub mod best_practices {
    use rand_core::OsRng;
    use rand::RngCore;
    use super::*;
    
    ///  Dangerous: using time for randomness
    pub fn dangerous_random() -> Vec<u8> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        time.to_le_bytes().to_vec() // Predictable!
    }
    
    ///  Correct: using system CSPRNG
    pub fn secure_random(length: usize) -> Vec<u8> {
        let mut rng = OsRng;
        let mut buffer = vec![0u8; length];
        rng.fill_bytes(&mut buffer);
        buffer
    }
    
    /// Nonce limitations
    pub fn nonce_limitations() {
        println!("\n  Golden rules of Nonces:");
        println!("1. Never reuse a nonce with the same key!");
        println!("2. Generate a new nonce with each new key");
        println!("3. Use sequential counter for unique nonces");
    }
    
    /// Secure key storage
    pub fn key_storage_guidelines() {
        println!("\n Key storage guidelines:");
        println!("1. Never hardcode keys in source code");
        println!("2. Use key management mechanisms");
        println!("3. Store keys in secure environments");
        println!("4. Rotate keys periodically");
    }
    
    /// Secure seed generation
    pub fn secure_seed_generation() -> [u8; 32] {
        let mut rng = OsRng;
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        seed
    }
}

// ================ Section 11: Tests ================
#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    
    #[test]
    fn test_key_generation() {
        let seed = [0u8; 32];
        let mut rng = ChaCha20Rng::from_seed(seed);
        
        let key1 = Key::generate(&mut rng, KeyAlgorithm::Aes256);
        let key2 = Key::generate(&mut rng, KeyAlgorithm::Aes256);
        
        assert_ne!(key1.data, key2.data);
        assert_eq!(key1.data.len(), 32);
    }
    
    #[test]
    fn test_nonce_increment() {
        let mut nonce = Nonce {
            data: vec![0xFE, 0xFF, 0xFF],
            algorithm: NonceAlgorithm::AesGcm,
        };
        
        nonce.increment().unwrap();
        assert_eq!(nonce.data, vec![0xFF, 0xFF, 0xFF]);
        
        nonce.increment().unwrap();
        assert_eq!(nonce.data, vec![0x00, 0x00, 0x00]);
    }
    
    #[test]
    fn test_database_operations() {
        let temp_file = NamedTempFile::new().unwrap();
        let db_path = temp_file.path().to_str().unwrap();
        
        let db = DatabaseManager::new(db_path).unwrap();
        db.init_tables().unwrap();
        
        let user_data = CreateUserRequest {
            username: "testuser".to_string(),
            email: "test@example.com".to_string(),
            password: "SecurePass123!".to_string(),
        };
        
        let user = db.create_user(user_data).unwrap();
        assert_eq!(user.username, "testuser");
        assert_eq!(user.email, "test@example.com");
        
        let retrieved_user = db.get_user_by_username("testuser").unwrap();
        assert_eq!(retrieved_user.id, user.id);
        
        let users = db.get_all_users().unwrap();
        assert_eq!(users.len(), 1);
        
        db.delete_user(user.id).unwrap();
        let users = db.get_all_users().unwrap();
        assert_eq!(users.len(), 0);
    }
    
    #[test]
    fn test_crypto_generator() {
        let mut generator = CryptoRandomGenerator::new();
        
        let key = generator.generate_user_encryption_key();
        assert_eq!(key.data.len(), 32);
        
        let salt = generator.generate_salt();
        assert_eq!(salt.data.len(), 16);
        
        let password = generator.generate_random_password(16);
        assert_eq!(password.len(), 16);
    }
    
    #[test]
    fn test_hex_conversion() {
        let mut rng = OsRng;
        let key = Key::generate(&mut rng, KeyAlgorithm::Aes256);
        let hex_key = key.to_hex();
        
        let recovered_key = Key::from_hex(&hex_key, KeyAlgorithm::Aes256).unwrap();
        assert_eq!(key.data, recovered_key.data);
    }
}