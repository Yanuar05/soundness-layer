use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bip39;
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use indicatif::{ProgressBar, ProgressStyle};
use once_cell::sync::Lazy;
use pbkdf2::pbkdf2_hmac_array;
use rand::{rngs::OsRng, RngCore};
use rpassword::prompt_password;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

const SALT_LENGTH: usize = 32;
const NONCE_LENGTH: usize = 12;
const KEY_LENGTH: usize = 32;
const ITERATIONS: u32 = 100_000;

// Add a static variable to store the password and key store hash
static PASSWORD_CACHE: Lazy<Mutex<Option<(String, String)>>> = Lazy::new(|| Mutex::new(None));

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// API endpoint URL (default: http://localhost:3000)
    #[arg(short, long, default_value = "http://localhost:3000")]
    endpoint: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate a new key pair
    GenerateKey {
        /// Name for the key pair
        #[arg(short, long)]
        name: String,
    },
    /// List all saved key pairs
    ListKeys,
    /// Export mnemonic for a key pair
    ExportKey {
        /// Name of the key pair to export
        #[arg(short, long)]
        name: String,
    },
    /// Import a key pair from a mnemonic phrase
    ImportKey {
        /// Name for the imported key pair
        #[arg(short, long)]
        name: String,
    },
    /// Send a proof and ELF file to the server
    Send {
        /// Path to the proof file
        #[arg(short, long)]
        proof_file: PathBuf,

        /// Path to the ELF file
        #[arg(short = 'l', long)]
        elf_file: PathBuf,

        /// Name of the key pair to use for signing
        #[arg(short, long)]
        key_name: String,

        /// Proving system to use (default: sp1)
        #[arg(short = 's', long, default_value = "sp1")]
        proving_system: ProvingSystem,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum ProvingSystem {
    Sp1,
    Circom,
    Risc0,
    Starknet,
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyPair {
    public_key: Vec<u8>,
    public_key_string: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    encrypted_secret_key: Option<EncryptedSecretKey>,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedSecretKey {
    salt: Vec<u8>,
    nonce: Vec<u8>,
    encrypted_data: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyStore {
    keys: HashMap<String, KeyPair>,
}

fn derive_key(password: &str, salt: &[u8]) -> [u8; KEY_LENGTH] {
    pbkdf2_hmac_array::<Sha256, KEY_LENGTH>(password.as_bytes(), salt, ITERATIONS)
}

fn encrypt_secret_key(secret_key: &[u8], password: &str) -> Result<EncryptedSecretKey> {
    let mut rng = OsRng;
    let mut salt = [0u8; SALT_LENGTH];
    let mut nonce = [0u8; NONCE_LENGTH];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);

    let key_bytes = derive_key(password, &salt);
    let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);

    let encrypted_data = cipher
        .encrypt(Nonce::from_slice(&nonce), secret_key)
        .map_err(|e| anyhow::anyhow!("Encryption failed: {}", e))?;

    Ok(EncryptedSecretKey {
        salt: salt.to_vec(),
        nonce: nonce.to_vec(),
        encrypted_data,
    })
}

fn decrypt_secret_key(encrypted: &EncryptedSecretKey, password: &str) -> Result<Vec<u8>> {
    let key_bytes = derive_key(password, &encrypted.salt);
    let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);

    cipher
        .decrypt(
            Nonce::from_slice(&encrypted.nonce),
            encrypted.encrypted_data.as_slice(),
        )
        .map_err(|e| anyhow::anyhow!("Decryption failed: {}", e))
}

fn create_progress_bar(message: &str) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::default_spinner()
            .template("{spinner:.green} {msg}")
            .unwrap(),
    );
    pb.set_message(message.to_string());
    pb.enable_steady_tick(Duration::from_millis(120));
    pb
}

fn load_key_store_from(path: &std::path::Path) -> Result<KeyStore> {
    if path.exists() {
        let contents = fs::read_to_string(path)?;
        let key_store: KeyStore = serde_json::from_str(&contents)?;
        Ok(key_store)
    } else {
        Ok(KeyStore {
            keys: HashMap::new(),
        })
    }
}

fn load_key_store() -> Result<KeyStore> {
    load_key_store_from(&PathBuf::from("key_store.json"))
}

fn save_key_store_to(key_store: &KeyStore, path: &std::path::Path) -> Result<()> {
    let contents = serde_json::to_string_pretty(key_store)?;
    fs::write(path, contents)?;
    Ok(())
}

fn save_key_store(key_store: &KeyStore) -> Result<()> {
    save_key_store_to(key_store, &PathBuf::from("key_store.json"))
}

fn generate_key_pair(name: &str) -> Result<()> {
    let mut key_store = load_key_store()?;

    if key_store.keys.contains_key(name) {
        anyhow::bail!("Key pair with name '{}' already exists", name);
    }

    // Generate a new key pair
    let mut rng = OsRng;
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();
    let public_key_bytes = verifying_key.to_bytes();
    let public_key_string = BASE64.encode(&public_key_bytes);

    // Generate mnemonic from secret key
    let secret_key_bytes = signing_key.to_bytes();
    let mnemonic = bip39::Mnemonic::from_entropy(&secret_key_bytes)
        .map_err(|e| anyhow::anyhow!("Failed to generate mnemonic: {}", e))?;
    let mnemonic_string = mnemonic.to_string();

    println!("\n📝 IMPORTANT: Save this mnemonic phrase securely for your testnet participation!");
    println!("⚠️  WARNING: This is the only time you'll see this mnemonic! You'll need it to recover your secret key if the key store is lost!\n");
    println!("{}", mnemonic_string);

    // Get password for secret key encryption
    let password = prompt_password("\nEnter password for secret key: ")
        .map_err(|e| anyhow::anyhow!("Failed to read password: {}", e))?;
    let confirm_password = prompt_password("Confirm password: ")
        .map_err(|e| anyhow::anyhow!("Failed to read password: {}", e))?;

    if password != confirm_password {
        anyhow::bail!("Passwords do not match");
    }

    // Encrypt the secret key
    let encrypted_secret = encrypt_secret_key(&secret_key_bytes, &password)?;

    // Save the key pair
    key_store.keys.insert(
        name.to_string(),
        KeyPair {
            public_key: public_key_bytes.to_vec(),
            public_key_string: public_key_string.clone(),
            encrypted_secret_key: Some(encrypted_secret),
        },
    );

    save_key_store(&key_store)?;
    println!("\n✅ Generated new key pair '{}'", name);
    println!("🔑 Public key: {}", public_key_string);
    Ok(())
}

fn list_keys() -> Result<()> {
    let key_store = load_key_store()?;

    if key_store.keys.is_empty() {
        println!("No key pairs found. Generate one with 'generate-key' command.");
        return Ok(());
    }

    println!("Available key pairs:");
    for (name, key_pair) in key_store.keys {
        println!("- {} (Public key: {})", name, key_pair.public_key_string);
    }
    Ok(())
}

// Calculate hash of key store contents
fn calculate_key_store_hash(key_store: &KeyStore) -> String {
    let serialized = serde_json::to_string(key_store).unwrap_or_default();
    format!("{:x}", Sha256::digest(serialized.as_bytes()))
}

fn sign_payload(payload: &[u8], key_name: &str) -> Result<Vec<u8>> {
    let key_store = load_key_store()?;
    let key_store_hash = calculate_key_store_hash(&key_store);

    let key_pair = key_store
        .keys
        .get(key_name)
        .ok_or_else(|| anyhow::anyhow!("Key pair '{}' not found", key_name))?;

    let encrypted_secret = key_pair
        .encrypted_secret_key
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Secret key not found for '{}'", key_name))?;

    // Create a new scope for the password guard to ensure it's dropped properly
    let password = {
        let mut password_guard = PASSWORD_CACHE.lock().unwrap();

        if let Some((stored_password, stored_hash)) = password_guard.as_ref() {
            // Check if key store has changed
            if stored_hash != &key_store_hash {
                *password_guard = None;
                drop(password_guard);
                return sign_payload(payload, key_name);
            }
            stored_password.clone()
        } else {
            // If no password is stored, prompt for it
            let new_password = prompt_password("Enter password to decrypt the secret key: ")
                .map_err(|e| anyhow::anyhow!("Failed to read password: {}", e))?;

            // Try to decrypt with the password to verify it's correct
            if let Err(e) = decrypt_secret_key(encrypted_secret, &new_password) {
                anyhow::bail!("Invalid password: {}", e);
            }

            // Store the password and key store hash
            *password_guard = Some((new_password.clone(), key_store_hash));
            new_password
        }
    }; // password_guard is dropped here

    // Only show the progress bar after we have the password
    let pb = create_progress_bar("✍️  Signing payload...");

    let secret_key_bytes = decrypt_secret_key(encrypted_secret, &password)?;
    let secret_key_array: [u8; 32] = secret_key_bytes
        .clone()
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid secret key length"))?;

    let signing_key = SigningKey::from_bytes(&secret_key_array);
    let signature = signing_key.sign(payload);
    pb.finish_with_message("✍️  Payload signed successfully");

    Ok(signature.to_bytes().to_vec())
}

fn get_public_key(key_name: &str) -> Result<Vec<u8>> {
    let key_store = load_key_store()?;
    let key_pair = key_store
        .keys
        .get(key_name)
        .ok_or_else(|| anyhow::anyhow!("Key pair '{}' not found", key_name))?;
    Ok(key_pair.public_key.clone())
}

fn export_key(name: &str) -> Result<()> {
    let key_store = load_key_store()?;
    let key_pair = key_store
        .keys
        .get(name)
        .ok_or_else(|| anyhow::anyhow!("Key pair '{}' not found", name))?;

    let encrypted_secret = key_pair
        .encrypted_secret_key
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Secret key not found for '{}'", name))?;

    // Prompt for password
    let password = prompt_password("Enter password to decrypt the secret key: ")
        .map_err(|e| anyhow::anyhow!("Failed to read password: {}", e))?;

    // Decrypt the secret key with better error handling
    let secret_key_bytes = match decrypt_secret_key(encrypted_secret, &password) {
        Ok(bytes) => bytes,
        Err(_) => {
            println!("\n❌ Error: Invalid password. Please try again with the correct password.");
            return Ok(());
        }
    };

    // Generate mnemonic from secret key
    let mnemonic = bip39::Mnemonic::from_entropy(&secret_key_bytes)
        .map_err(|e| anyhow::anyhow!("Failed to generate mnemonic: {}", e))?;
    let mnemonic_string = mnemonic.to_string();

    println!("\n🔑 Mnemonic for key pair '{}':\n", name);
    println!("{}", mnemonic_string);
    println!("\n⚠️  WARNING: Keep this mnemonic secure and never share it with anyone!");
    Ok(())
}

fn import_key(name: &str) -> Result<()> {
    let mut key_store = load_key_store()?;

    if key_store.keys.contains_key(name) {
        anyhow::bail!("Key pair with name '{}' already exists", name);
    }

    // Prompt for mnemonic
    println!("\nEnter your mnemonic phrase (12 or 24 words):");
    let mut mnemonic_input = String::new();
    std::io::stdin().read_line(&mut mnemonic_input)?;
    let mnemonic_input = mnemonic_input.trim();

    // Parse mnemonic
    let mnemonic = bip39::Mnemonic::from_str(mnemonic_input)
        .map_err(|e| anyhow::anyhow!("Invalid mnemonic phrase: {}", e))?;

    // Convert mnemonic to secret key
    let secret_key_bytes = mnemonic.to_entropy();
    let secret_key_array: [u8; 32] = secret_key_bytes
        .clone()
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid secret key length"))?;

    // Create signing key and get public key
    let signing_key = SigningKey::from_bytes(&secret_key_array);
    let verifying_key = signing_key.verifying_key();
    let public_key_bytes = verifying_key.to_bytes();
    let public_key_string = BASE64.encode(&public_key_bytes);

    // Get password for secret key encryption
    let password = prompt_password("\nEnter password to encrypt the secret key: ")
        .map_err(|e| anyhow::anyhow!("Failed to read password: {}", e))?;
    let confirm_password = prompt_password("Confirm password: ")
        .map_err(|e| anyhow::anyhow!("Failed to read password: {}", e))?;

    if password != confirm_password {
        anyhow::bail!("Passwords do not match");
    }

    // Encrypt the secret key
    let encrypted_secret = encrypt_secret_key(&secret_key_bytes, &password)?;

    // Save the key pair
    key_store.keys.insert(
        name.to_string(),
        KeyPair {
            public_key: public_key_bytes.to_vec(),
            public_key_string: public_key_string.clone(),
            encrypted_secret_key: Some(encrypted_secret),
        },
    );

    save_key_store(&key_store)?;
    println!("\n✅ Successfully imported key pair '{}'", name);
    println!("🔑 Public key: {}", public_key_string);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let client = reqwest::Client::new();

    match args.command {
        Commands::GenerateKey { name } => {
            generate_key_pair(&name)?;
        }
        Commands::ListKeys => {
            list_keys()?;
        }
        Commands::ExportKey { name } => {
            export_key(&name)?;
        }
        Commands::ImportKey { name } => {
            import_key(&name)?;
        }
        Commands::Send {
            proof_file,
            elf_file,
            key_name,
            proving_system,
        } => {
            // Create progress bars
            let reading_pb = create_progress_bar("📂 Reading files...");

            // Read the files as binary data
            let proof_content = fs::read(&proof_file)
                .with_context(|| format!("Failed to read proof file: {}", proof_file.display()))?;

            let elf_content = fs::read(&elf_file)
                .with_context(|| format!("Failed to read ELF file: {}", elf_file.display()))?;

            reading_pb.finish_with_message("📂 Files read successfully");

            // Create the request body with canonical string
            let request_body = serde_json::json!({
                "proof": BASE64.encode(&proof_content),
                "elf": BASE64.encode(&elf_content),
                "proof_filename": proof_file.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown"),
                "elf_filename": elf_file.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown"),
                "proving_system": format!("{:?}", proving_system).to_lowercase(),
                "canonical_string": format!(
                    "proof:{}\nelf:{}\nproof_filename:{}\nelf_filename:{}\nproving_system:{}",
                    BASE64.encode(&proof_content),
                    BASE64.encode(&elf_content),
                    proof_file.file_name().and_then(|n| n.to_str()).unwrap_or("unknown"),
                    elf_file.file_name().and_then(|n| n.to_str()).unwrap_or("unknown"),
                    format!("{:?}", proving_system).to_lowercase()
                )
            });

            // Sign the canonical string
            let canonical_string = request_body["canonical_string"].as_str().unwrap();
            let signature = sign_payload(canonical_string.as_bytes(), &key_name)?;
            let public_key = get_public_key(&key_name)?;

            // Send the request
            let sending_pb = create_progress_bar("🚀 Sending to server...");
            let response = client
                .post(format!("{}/api/proof", args.endpoint))
                .header("Content-Type", "application/json")
                .header("X-Signature", BASE64.encode(&signature))
                .header("X-Public-Key", BASE64.encode(&public_key))
                .json(&request_body)
                .send()
                .await
                .with_context(|| format!("Failed to send request to {}", args.endpoint))?;

            sending_pb.finish_with_message("🚀 Request sent successfully");

            // Check if the request was successful
            if response.status().is_success() {
                println!("\n✅ Successfully sent files to {}", args.endpoint);
                let response_text = response.text().await?;
                println!("Server response: {}", response_text);
            } else {
                println!("\n❌ Error: Server returned status {}", response.status());
                let error_text = response.text().await?;
                println!("Error details: {}", error_text);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use tempfile::tempdir;

    // --- derive_key tests ---

    #[test]
    fn test_derive_key_deterministic() {
        let password = "test-password";
        let salt = [0u8; SALT_LENGTH];
        let key1 = derive_key(password, &salt);
        let key2 = derive_key(password, &salt);
        assert_eq!(key1, key2, "same password+salt must produce the same key");
    }

    #[test]
    fn test_derive_key_different_passwords() {
        let salt = [1u8; SALT_LENGTH];
        let key_a = derive_key("password-a", &salt);
        let key_b = derive_key("password-b", &salt);
        assert_ne!(
            key_a, key_b,
            "different passwords must produce different keys"
        );
    }

    #[test]
    fn test_derive_key_different_salts() {
        let password = "same-password";
        let key_a = derive_key(password, &[0u8; SALT_LENGTH]);
        let key_b = derive_key(password, &[1u8; SALT_LENGTH]);
        assert_ne!(key_a, key_b, "different salts must produce different keys");
    }

    #[test]
    fn test_derive_key_length() {
        let key = derive_key("pw", &[0u8; SALT_LENGTH]);
        assert_eq!(key.len(), KEY_LENGTH);
    }

    // --- encrypt / decrypt round-trip tests ---

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let secret = [42u8; 32];
        let password = "strong-password";
        let encrypted = encrypt_secret_key(&secret, password).unwrap();
        let decrypted = decrypt_secret_key(&encrypted, password).unwrap();
        assert_eq!(decrypted, secret.to_vec());
    }

    #[test]
    fn test_encrypt_decrypt_different_payloads() {
        let password = "pw";
        for val in [0u8, 1, 127, 255] {
            let secret = [val; 32];
            let encrypted = encrypt_secret_key(&secret, password).unwrap();
            let decrypted = decrypt_secret_key(&encrypted, password).unwrap();
            assert_eq!(decrypted, secret.to_vec());
        }
    }

    #[test]
    fn test_decrypt_wrong_password_fails() {
        let secret = [7u8; 32];
        let encrypted = encrypt_secret_key(&secret, "correct").unwrap();
        let result = decrypt_secret_key(&encrypted, "wrong");
        assert!(result.is_err(), "decryption with wrong password must fail");
    }

    #[test]
    fn test_encrypt_produces_expected_fields() {
        let encrypted = encrypt_secret_key(&[0u8; 32], "pw").unwrap();
        assert_eq!(encrypted.salt.len(), SALT_LENGTH);
        assert_eq!(encrypted.nonce.len(), NONCE_LENGTH);
        assert!(!encrypted.encrypted_data.is_empty());
    }

    #[test]
    fn test_encrypt_uses_random_salt_and_nonce() {
        let secret = [0u8; 32];
        let e1 = encrypt_secret_key(&secret, "pw").unwrap();
        let e2 = encrypt_secret_key(&secret, "pw").unwrap();
        assert!(
            e1.salt != e2.salt || e1.nonce != e2.nonce,
            "two encryptions should produce different salt/nonce"
        );
    }

    // --- calculate_key_store_hash tests ---

    #[test]
    fn test_calculate_key_store_hash_deterministic() {
        let ks = KeyStore {
            keys: HashMap::new(),
        };
        let h1 = calculate_key_store_hash(&ks);
        let h2 = calculate_key_store_hash(&ks);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_calculate_key_store_hash_changes_with_content() {
        let empty = KeyStore {
            keys: HashMap::new(),
        };
        let mut non_empty = KeyStore {
            keys: HashMap::new(),
        };
        non_empty.keys.insert(
            "k".to_string(),
            KeyPair {
                public_key: vec![1, 2, 3],
                public_key_string: "AQID".to_string(),
                encrypted_secret_key: None,
            },
        );
        assert_ne!(
            calculate_key_store_hash(&empty),
            calculate_key_store_hash(&non_empty),
        );
    }

    #[test]
    fn test_calculate_key_store_hash_is_hex() {
        let ks = KeyStore {
            keys: HashMap::new(),
        };
        let hash = calculate_key_store_hash(&ks);
        assert_eq!(hash.len(), 64, "SHA-256 hex digest should be 64 chars");
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // --- load / save key store tests ---

    #[test]
    fn test_load_key_store_missing_file_returns_empty() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nonexistent.json");
        let ks = load_key_store_from(&path).unwrap();
        assert!(ks.keys.is_empty());
    }

    #[test]
    fn test_save_and_load_roundtrip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("keys.json");

        let mut ks = KeyStore {
            keys: HashMap::new(),
        };
        ks.keys.insert(
            "alice".to_string(),
            KeyPair {
                public_key: vec![10, 20, 30],
                public_key_string: "ChQe".to_string(),
                encrypted_secret_key: None,
            },
        );

        save_key_store_to(&ks, &path).unwrap();
        let loaded = load_key_store_from(&path).unwrap();

        assert_eq!(loaded.keys.len(), 1);
        assert!(loaded.keys.contains_key("alice"));
        let kp = loaded.keys.get("alice").unwrap();
        assert_eq!(kp.public_key, vec![10, 20, 30]);
        assert_eq!(kp.public_key_string, "ChQe");
    }

    #[test]
    fn test_save_and_load_with_encrypted_key() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("keys.json");

        let encrypted = encrypt_secret_key(&[5u8; 32], "pw").unwrap();
        let mut ks = KeyStore {
            keys: HashMap::new(),
        };
        ks.keys.insert(
            "bob".to_string(),
            KeyPair {
                public_key: vec![1],
                public_key_string: "AQ==".to_string(),
                encrypted_secret_key: Some(encrypted),
            },
        );

        save_key_store_to(&ks, &path).unwrap();
        let loaded = load_key_store_from(&path).unwrap();
        let bob = loaded.keys.get("bob").unwrap();
        assert!(bob.encrypted_secret_key.is_some());

        let decrypted =
            decrypt_secret_key(bob.encrypted_secret_key.as_ref().unwrap(), "pw").unwrap();
        assert_eq!(decrypted, vec![5u8; 32]);
    }

    #[test]
    fn test_load_invalid_json_fails() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        fs::write(&path, "not json").unwrap();
        assert!(load_key_store_from(&path).is_err());
    }

    #[test]
    fn test_save_creates_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("new.json");
        assert!(!path.exists());
        save_key_store_to(
            &KeyStore {
                keys: HashMap::new(),
            },
            &path,
        )
        .unwrap();
        assert!(path.exists());
    }

    #[test]
    fn test_save_overwrites_existing() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("keys.json");

        let mut ks1 = KeyStore {
            keys: HashMap::new(),
        };
        ks1.keys.insert(
            "first".to_string(),
            KeyPair {
                public_key: vec![1],
                public_key_string: "AQ==".to_string(),
                encrypted_secret_key: None,
            },
        );
        save_key_store_to(&ks1, &path).unwrap();

        let mut ks2 = KeyStore {
            keys: HashMap::new(),
        };
        ks2.keys.insert(
            "second".to_string(),
            KeyPair {
                public_key: vec![2],
                public_key_string: "Ag==".to_string(),
                encrypted_secret_key: None,
            },
        );
        save_key_store_to(&ks2, &path).unwrap();

        let loaded = load_key_store_from(&path).unwrap();
        assert!(!loaded.keys.contains_key("first"));
        assert!(loaded.keys.contains_key("second"));
    }

    // --- ProvingSystem tests ---

    #[test]
    fn test_proving_system_variants() {
        use clap::ValueEnum;
        let variants: Vec<_> = ProvingSystem::value_variants().to_vec();
        assert_eq!(variants.len(), 4);
        assert!(variants.contains(&ProvingSystem::Sp1));
        assert!(variants.contains(&ProvingSystem::Circom));
        assert!(variants.contains(&ProvingSystem::Risc0));
        assert!(variants.contains(&ProvingSystem::Starknet));
    }

    #[test]
    fn test_proving_system_debug_format() {
        assert_eq!(format!("{:?}", ProvingSystem::Sp1).to_lowercase(), "sp1");
        assert_eq!(
            format!("{:?}", ProvingSystem::Circom).to_lowercase(),
            "circom"
        );
        assert_eq!(
            format!("{:?}", ProvingSystem::Risc0).to_lowercase(),
            "risc0"
        );
        assert_eq!(
            format!("{:?}", ProvingSystem::Starknet).to_lowercase(),
            "starknet"
        );
    }

    #[test]
    fn test_proving_system_equality() {
        assert_eq!(ProvingSystem::Sp1, ProvingSystem::Sp1);
        assert_ne!(ProvingSystem::Sp1, ProvingSystem::Circom);
    }

    #[test]
    fn test_proving_system_clone() {
        let a = ProvingSystem::Risc0;
        let b = a;
        assert_eq!(a, b);
    }

    // --- KeyPair / KeyStore serialization tests ---

    #[test]
    fn test_keypair_serialization_without_encrypted_key() {
        let kp = KeyPair {
            public_key: vec![1, 2, 3],
            public_key_string: "AQID".to_string(),
            encrypted_secret_key: None,
        };
        let json = serde_json::to_string(&kp).unwrap();
        assert!(
            !json.contains("encrypted_secret_key"),
            "None encrypted_secret_key should be skipped in serialization"
        );

        let deserialized: KeyPair = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.public_key, vec![1, 2, 3]);
        assert_eq!(deserialized.public_key_string, "AQID");
    }

    #[test]
    fn test_keypair_serialization_with_encrypted_key() {
        let kp = KeyPair {
            public_key: vec![4, 5],
            public_key_string: "BAU=".to_string(),
            encrypted_secret_key: Some(EncryptedSecretKey {
                salt: vec![10; SALT_LENGTH],
                nonce: vec![20; NONCE_LENGTH],
                encrypted_data: vec![30, 31, 32],
            }),
        };
        let json = serde_json::to_string(&kp).unwrap();
        let deserialized: KeyPair = serde_json::from_str(&json).unwrap();
        let enc = deserialized.encrypted_secret_key.unwrap();
        assert_eq!(enc.salt.len(), SALT_LENGTH);
        assert_eq!(enc.nonce.len(), NONCE_LENGTH);
        assert_eq!(enc.encrypted_data, vec![30, 31, 32]);
    }

    #[test]
    fn test_keystore_serialization_empty() {
        let ks = KeyStore {
            keys: HashMap::new(),
        };
        let json = serde_json::to_string(&ks).unwrap();
        let deserialized: KeyStore = serde_json::from_str(&json).unwrap();
        assert!(deserialized.keys.is_empty());
    }

    #[test]
    fn test_keystore_serialization_multiple_keys() {
        let mut ks = KeyStore {
            keys: HashMap::new(),
        };
        for i in 0..3 {
            ks.keys.insert(
                format!("key_{}", i),
                KeyPair {
                    public_key: vec![i as u8],
                    public_key_string: format!("pk_{}", i),
                    encrypted_secret_key: None,
                },
            );
        }
        let json = serde_json::to_string(&ks).unwrap();
        let deserialized: KeyStore = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.keys.len(), 3);
    }

    // --- Ed25519 key generation and signing tests ---

    #[test]
    fn test_ed25519_key_generation_produces_valid_keypair() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let public_bytes = verifying_key.to_bytes();
        assert_eq!(public_bytes.len(), 32);
    }

    #[test]
    fn test_ed25519_sign_and_verify() {
        use ed25519_dalek::Verifier;
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let message = b"test payload";
        let signature = signing_key.sign(message);
        assert!(verifying_key.verify(message, &signature).is_ok());
    }

    #[test]
    fn test_ed25519_sign_wrong_message_fails() {
        use ed25519_dalek::Verifier;
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let signature = signing_key.sign(b"correct");
        assert!(verifying_key.verify(b"wrong", &signature).is_err());
    }

    // --- Mnemonic / BIP39 round-trip tests ---

    #[test]
    fn test_mnemonic_roundtrip() {
        let secret_bytes = [42u8; 32];
        let mnemonic = bip39::Mnemonic::from_entropy(&secret_bytes).unwrap();
        let recovered = mnemonic.to_entropy();
        assert_eq!(recovered, secret_bytes.to_vec());
    }

    #[test]
    fn test_mnemonic_from_str_roundtrip() {
        let secret_bytes = [99u8; 32];
        let mnemonic = bip39::Mnemonic::from_entropy(&secret_bytes).unwrap();
        let phrase = mnemonic.to_string();
        let parsed = bip39::Mnemonic::from_str(&phrase).unwrap();
        assert_eq!(parsed.to_entropy(), secret_bytes.to_vec());
    }

    // --- Base64 encoding tests ---

    #[test]
    fn test_base64_public_key_encoding() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let public_bytes = verifying_key.to_bytes();
        let encoded = BASE64.encode(public_bytes);
        let decoded = BASE64.decode(&encoded).unwrap();
        assert_eq!(decoded, public_bytes.to_vec());
    }

    // --- Full encrypt-store-load-decrypt integration test ---

    #[test]
    fn test_full_key_lifecycle() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("keys.json");
        let password = "lifecycle-pw";

        // Generate key pair
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let public_key_bytes = verifying_key.to_bytes();
        let secret_key_bytes = signing_key.to_bytes();

        // Encrypt secret key
        let encrypted = encrypt_secret_key(&secret_key_bytes, password).unwrap();

        // Store
        let mut ks = KeyStore {
            keys: HashMap::new(),
        };
        ks.keys.insert(
            "lifecycle".to_string(),
            KeyPair {
                public_key: public_key_bytes.to_vec(),
                public_key_string: BASE64.encode(public_key_bytes),
                encrypted_secret_key: Some(encrypted),
            },
        );
        save_key_store_to(&ks, &path).unwrap();

        // Load and decrypt
        let loaded = load_key_store_from(&path).unwrap();
        let kp = loaded.keys.get("lifecycle").unwrap();
        let decrypted =
            decrypt_secret_key(kp.encrypted_secret_key.as_ref().unwrap(), password).unwrap();

        assert_eq!(decrypted, secret_key_bytes.to_vec());

        // Verify signing still works with recovered key
        use ed25519_dalek::Verifier;
        let recovered_key: [u8; 32] = decrypted.try_into().unwrap();
        let recovered_signing = SigningKey::from_bytes(&recovered_key);
        let message = b"verify lifecycle";
        let sig = recovered_signing.sign(message);
        assert!(verifying_key.verify(message, &sig).is_ok());
    }

    // --- Canonical string format test ---

    #[test]
    fn test_canonical_string_format() {
        let proof = BASE64.encode(b"proof-data");
        let elf = BASE64.encode(b"elf-data");
        let canonical = format!(
            "proof:{}\nelf:{}\nproof_filename:{}\nelf_filename:{}\nproving_system:{}",
            proof, elf, "test.proof", "test.elf", "sp1"
        );
        assert!(canonical.starts_with("proof:"));
        assert!(canonical.contains("\nelf:"));
        assert!(canonical.contains("\nproof_filename:test.proof"));
        assert!(canonical.contains("\nelf_filename:test.elf"));
        assert!(canonical.ends_with("proving_system:sp1"));
    }

    // --- Edge case tests ---

    #[test]
    fn test_encrypt_empty_password() {
        let secret = [0u8; 32];
        let encrypted = encrypt_secret_key(&secret, "").unwrap();
        let decrypted = decrypt_secret_key(&encrypted, "").unwrap();
        assert_eq!(decrypted, secret.to_vec());
    }

    #[test]
    fn test_encrypt_long_password() {
        let secret = [0u8; 32];
        let long_pw = "a".repeat(1000);
        let encrypted = encrypt_secret_key(&secret, &long_pw).unwrap();
        let decrypted = decrypt_secret_key(&encrypted, &long_pw).unwrap();
        assert_eq!(decrypted, secret.to_vec());
    }

    #[test]
    fn test_encrypt_unicode_password() {
        let secret = [0u8; 32];
        let encrypted = encrypt_secret_key(&secret, "p\u{00e4}ssw\u{00f6}rd").unwrap();
        let decrypted = decrypt_secret_key(&encrypted, "p\u{00e4}ssw\u{00f6}rd").unwrap();
        assert_eq!(decrypted, secret.to_vec());
    }

    #[test]
    fn test_keystore_duplicate_key_names_overwrite() {
        let mut ks = KeyStore {
            keys: HashMap::new(),
        };
        ks.keys.insert(
            "dup".to_string(),
            KeyPair {
                public_key: vec![1],
                public_key_string: "v1".to_string(),
                encrypted_secret_key: None,
            },
        );
        ks.keys.insert(
            "dup".to_string(),
            KeyPair {
                public_key: vec![2],
                public_key_string: "v2".to_string(),
                encrypted_secret_key: None,
            },
        );
        assert_eq!(ks.keys.len(), 1);
        assert_eq!(ks.keys.get("dup").unwrap().public_key_string, "v2");
    }

    #[test]
    fn test_encrypted_secret_key_tampered_data_fails_decrypt() {
        let secret = [0u8; 32];
        let mut encrypted = encrypt_secret_key(&secret, "pw").unwrap();
        if let Some(byte) = encrypted.encrypted_data.first_mut() {
            *byte ^= 0xff;
        }
        assert!(decrypt_secret_key(&encrypted, "pw").is_err());
    }
}
