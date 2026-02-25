# Secure User Management System

A comprehensive Rust implementation of a secure user management system demonstrating cryptographic best practices, secure random number generation, and database integration.

## Overview

This project serves as a practical implementation of cryptographic concepts in Rust, featuring a complete user management system with secure key generation, nonce management, and persistent storage. It demonstrates production-ready patterns for handling cryptographic operations in real-world applications.

## Preprint Information

This project is based on the research preprint:

- **Submitted to TechRxiv**: 18 Feb 2026
- **Published in TechRxiv**: 25 Feb 2026

**Cite as**:  
Alireza Rahi. "Design and Implementation of a Secure User Management System in Rust Using Cryptographic Best Practices." *TechRxiv*. February 25, 2026.

**DOI**: [10.36227/techrxiv.177204601.18250730/v1](https://doi.org/10.36227/techrxiv.177204601.18250730/v1) (Registration in progress)

> **Note**: e-Prints posted on TechRxiv are preliminary reports that are not peer reviewed. They should not be regarded as conclusive, guide clinical practice/health-related behavior, or be reported in the media as established information.

## Features

### Cryptographic Operations
- **Secure Random Generation**: Implementation of CSPRNG using `OsRng` for all cryptographic operations
- **Key Management**: Support for multiple key algorithms (AES-128, AES-256, ChaCha20, HMAC-SHA256)
- **Nonce Handling**: Generation and management of cryptographic nonces with uniqueness verification
- **Salt Generation**: Secure salt generation for password hashing with configurable lengths
- **AEAD Support**: Complete implementation of Authenticated Encryption with Associated Data patterns

### Database Integration
- **SQLite Database**: Persistent storage with proper schema design
- **User Management**: Complete CRUD operations for user accounts
- **Session Tracking**: User session management with secure token handling
- **Nonce Persistence**: Tracking of used nonces to prevent replay attacks

### Security Features
- Type-safe cryptographic primitives
- Proper error handling with custom error types
- Test suite ensuring cryptographic correctness
- Best practices documentation and examples

## Project Structure

```
SecureUserManagementSystem/
├── Cargo.toml              # Dependencies and project metadata
├── src/
│   ├── lib.rs              # Core cryptographic and database implementations
│   └── main.rs             # CLI interface and user interaction
└── tests/
    └── integration_test.rs # Integration tests
```

## Technical Implementation

### Core Components

#### 1. Cryptographic Types
```rust
- Key: Secure cryptographic keys with algorithm specifications
- Nonce: Random or sequential numbers for cryptographic operations
- Salt: Random values for password hashing
- IV: Initialization vectors for block cipher modes
```

#### 2. Random Number Generation
- **OsRng**: System's secure random number generator for cryptographic operations
- **ChaCha20Rng**: Deterministic RNG for testing and reproducible sequences
- Implementation of `CryptoRng` and `RngCore` traits

#### 3. Database Schema
```sql
- users: Core user information with cryptographic materials
- user_sessions: Session management and tracking
- used_nonces: Nonce uniqueness verification
```

## Installation

### Prerequisites
- Rust (edition 2021)
- Cargo package manager

### Steps

1. Clone the repository:
```bash
git clone https://github.com/AlirezaRahi/SecureUserManagementSystem.git
cd SecureUserManagementSystem
```

2. Build the project:
```bash
cargo build --release
```

3. Run the application:
```bash
cargo run --release
```

4. Execute tests:
```bash
cargo test
cargo test -- --nocapture  # Run with output displayed
```

## Usage Guide

### Main Menu Options

1. **Register New User**
   - Creates a new user account
   - Generates unique cryptographic salt
   - Creates user-specific encryption key
   - Stores materials securely in database

2. **Show All Users**
   - Displays all registered users
   - Shows partial cryptographic materials for verification

3. **Search User**
   - Find user by username
   - Display complete user information including keys and salt

4. **Delete User**
   - Remove user and associated data
   - Requires confirmation for safety

5. **Cryptographic Examples**
   - Demonstrates various key generations
   - Shows nonce and salt creation
   - Compares secure vs insecure randomness

6. **Generate Random Password**
   - Creates cryptographically secure passwords
   - Configurable length with default 16 characters

## Cryptographic Concepts Demonstrated

### 1. Secure Random Generation
- Use of operating system's CSPRNG
- Proper seeding of deterministic RNGs
- Avoidance of predictable sources (time, PID, etc.)

### 2. Key Management
- Type-safe key representations
- Algorithm-specific key lengths
- Hexadecimal encoding/decoding for storage

### 3. Nonce Handling
- Algorithm-appropriate nonce lengths
- Increment operations for sequential nonces
- Uniqueness verification against used values

### 4. Salt Generation
- Minimum length enforcement (8+ bytes)
- Algorithm-specific salt requirements
- Secure random generation

## API Reference

### Key Structures

```rust
CryptoRandomGenerator   // Main interface for cryptographic operations
DatabaseManager        // Database operations and management
User                   // User data structure with cryptographic materials
CreateUserRequest      // User creation data transfer object
```

### Error Handling

Custom error types for precise error management:
- `CryptoError::RandomGenerationError`
- `CryptoError::InvalidLength`
- `CryptoError::NonceOverflow`
- `CryptoError::DatabaseError`

## Testing

The project includes comprehensive test coverage:

- **Unit Tests**: Individual component testing
- **Integration Tests**: End-to-end workflow verification
- **Property Tests**: Cryptographic property verification

Run the test suite:
```bash
cargo test
```

## Security Considerations

1. **Never hardcode keys** in source code
2. **Use environment-specific key management** in production
3. **Regular key rotation** for long-lived systems
4. **Nonce uniqueness** must be enforced across system restarts
5. **Secure deletion** of sensitive data from memory

## Dependencies

- `rand`: Random number generation
- `rand_chacha`: ChaCha20 RNG implementation
- `hex`: Hexadecimal encoding/decoding
- `serde`: Serialization/deserialization
- `sqlite`: Database operations
- `chrono`: Time handling
- `thiserror`: Error handling
- `tempfile`: Temporary files for testing

## Performance Characteristics

- **Key Generation**: O(1) constant time
- **Database Operations**: O(log n) with proper indexing
- **Nonce Verification**: O(n) linear scan (optimizable with database indexes)

## Contributing

Contributions are welcome. Please ensure:
- All tests pass
- Cryptographic implementations follow best practices
- Code is properly documented
- No sensitive data is exposed

## License

This project is open-source and available for educational and professional use.

## Author

### Alireza Rahi
**Independent Researcher**
Tehran, Iran

Email: Alireza.rahi@outlook.com
LinkedIn: https://www.linkedin.com/in/alireza-rahi-6938b4154/
GitHub: https://github.com/AlirezaRahi

## Citation

If you use this project in your research or work, please cite the accompanying article:

```bibtex
@article{rahi_secure_user_management_2026,
  author = {Rahi, Alireza},
  title = {Design and Implementation of a Secure User Management System in Rust Using Cryptographic Best Practices},
  journal = {TechRxiv},
  year = {2026},
  month = {February},
  day = {25},
  doi = {10.36227/techrxiv.177204601.18250730/v1},
  url = {https://www.techrxiv.org/users/967209/articles/1389926-design-and-implementation-of-a-secure-user-management-system-in-rust-using-cryptographic-best-practices}
}
```

## Acknowledgments

- The Rust community for excellent cryptographic libraries
- Contributors to the rand, sqlite, and serde crates
- Security researchers whose work informed these implementations

---

This project demonstrates production-ready cryptographic implementations in Rust, following industry best practices for secure user management systems.
