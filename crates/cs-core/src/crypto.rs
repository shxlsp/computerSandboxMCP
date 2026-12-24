use crate::error::{CsError, CsResult};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::path::Path;
use subtle::ConstantTimeEq;

/// Generate a cryptographically random 32-byte (64 hex chars) Bearer token.
pub fn generate_bearer_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("csmcp_{}", hex::encode(bytes))
}

/// Hash a raw Bearer token using SHA-256 hex digest.
pub fn hash_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time comparison between a presented raw token and a stored SHA-256 hex hash.
pub fn verify_token_hash(presented_raw: &str, expected_sha256: &str) -> bool {
    if presented_raw.trim().len() < 24 || expected_sha256.len() != 64 {
        return false;
    }
    let presented_hash = hash_token(presented_raw.trim());
    presented_hash.as_bytes().ct_eq(expected_sha256.as_bytes()).into()
}

/// Load or create a per-install 256-bit local master key stored inside `data_dir` (0600, sandbox-denied).
pub fn load_or_create_master_key(data_dir: &Path) -> CsResult<[u8; 32]> {
    let key_path = data_dir.join(".keystore.key");
    if key_path.exists() {
        let raw = std::fs::read_to_string(&key_path)?;
        let decoded = hex::decode(raw.trim())
            .map_err(|_| CsError::internal("corrupted local keystore key"))?;
        if decoded.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            return Ok(key);
        }
    }
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    std::fs::write(&key_path, hex::encode(key))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

/// Encrypt a recoverable caller token using AES-256-GCM (`v1:<nonce_b64>:<ct_b64>`).
pub fn encrypt_secret(master_key: &[u8; 32], plaintext: &str) -> CsResult<String> {
    let cipher = Aes256Gcm::new_from_slice(master_key)
        .map_err(|_| CsError::internal("failed to init AES-256-GCM"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|_| CsError::internal("secret encryption failed"))?;
    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(format!("v1:{}:{}", b64.encode(nonce_bytes), b64.encode(ct)))
}

/// Decrypt a recoverable caller token previously encrypted by `encrypt_secret`.
pub fn decrypt_secret(master_key: &[u8; 32], encoded: &str) -> Option<String> {
    let rest = encoded.strip_prefix("v1:")?;
    let (nonce_b64, ct_b64) = rest.split_once(':')?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let nonce_bytes = b64.decode(nonce_b64).ok()?;
    let ct = b64.decode(ct_b64).ok()?;
    if nonce_bytes.len() != 12 {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(master_key).ok()?;
    let pt = cipher.decrypt(Nonce::from_slice(&nonce_bytes), ct.as_slice()).ok()?;
    String::from_utf8(pt).ok()
}

/// Store a caller secret in OS keychain when available (best effort with explicit result).
pub fn store_secret_in_keychain(service: &str, account: &str, secret: &str) -> CsResult<()> {
    #[cfg(target_os = "macos")]
    {
        use security_framework::passwords::set_generic_password;
        set_generic_password(service, account, secret.as_bytes()).map_err(|e| {
            crate::error::CsError::internal(format!("keychain store failed: {e}"))
        })?;
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (service, account, secret);
        Ok(())
    }
}

/// Read a caller secret from OS keychain.
pub fn load_secret_from_keychain(service: &str, account: &str) -> CsResult<Option<String>> {
    #[cfg(target_os = "macos")]
    {
        use security_framework::passwords::get_generic_password;
        match get_generic_password(service, account) {
            Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            Err(_) => Ok(None),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (service, account);
        Ok(None)
    }
}

/// Delete a caller secret from OS keychain.
pub fn delete_secret_from_keychain(service: &str, account: &str) -> CsResult<()> {
    #[cfg(target_os = "macos")]
    {
        use security_framework::passwords::delete_generic_password;
        let _ = delete_generic_password(service, account);
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (service, account);
        Ok(())
    }
}

/// Generate a random 64-bit magic tag used to stamp synthetic CGEvents on macOS.
pub fn generate_synthetic_event_tag() -> i64 {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let val = i64::from_le_bytes(bytes) & 0x7FFF_FFFF_FFFF_FFFF;
    if val == 0 {
        0x5341_4E44_424F_5801
    } else {
        val
    }
}
