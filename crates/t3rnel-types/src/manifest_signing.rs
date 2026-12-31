//! Ed25519-based manifest signing for supply chain integrity.
//!
//! Agent manifests are TOML files that define an agent's capabilities,
//! tools, and configuration. A compromised or tampered manifest can grant
//! an agent elevated privileges. This module allows manifests to be
//! cryptographically signed so that the kernel can verify their integrity
//! and provenance before loading.
//!
//! The signing scheme:
//! 1. Compute SHA-512 of the manifest content.
//! 2. Sign the hash with Ed25519 (via `ed25519-dalek`).
//! 3. Bundle the signature, public key, and content hash into a
//!    `SignedManifest` envelope.
//!
//! Verification recomputes the hash and checks the Ed25519 signature
//! against the embedded public key.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

/// The only signature algorithm in use.
pub const ALG_ED25519: &str = "ed25519";

fn ed25519() -> String {
    ALG_ED25519.to_string()
}

/// A signed manifest envelope containing the original manifest text,
/// its content hash, the Ed25519 signature, and the signer's public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedManifest {
    /// The raw manifest content (typically TOML).
    pub manifest: String,
    /// Hex-encoded SHA-512 hash of `manifest`.
    pub content_sha512: String,
    /// Ed25519 signature bytes over `content_sha512`.
    pub signature: Vec<u8>,
    /// The signer's Ed25519 public key bytes (32 bytes).
    pub signer_public_key: Vec<u8>,
    /// Human-readable identifier for the signer (e.g. email or key ID).
    pub signer_id: String,
    /// Signature algorithm. Envelopes written before this field are Ed25519; a post-quantum scheme
    /// takes its own value here, so adding one does not break them.
    #[serde(default = "ed25519")]
    pub alg: String,
}

/// Computes the hex-encoded SHA-512 hash of a manifest string.
pub fn sha512_manifest(manifest: &str) -> String {
    let mut hasher = Sha512::new();
    hasher.update(manifest.as_bytes());
    hex::encode(hasher.finalize())
}

impl SignedManifest {
    /// Signs a manifest with the given Ed25519 signing key.
    ///
    /// Returns a `SignedManifest` envelope ready for serialisation and
    /// distribution alongside (or instead of) the raw manifest file.
    pub fn sign(
        manifest: impl Into<String>,
        signing_key: &SigningKey,
        signer_id: impl Into<String>,
    ) -> Self {
        let manifest = manifest.into();
        let content_sha512 = sha512_manifest(&manifest);
        let signature = signing_key.sign(content_sha512.as_bytes());
        let verifying_key = signing_key.verifying_key();

        Self {
            manifest,
            content_sha512,
            signature: signature.to_bytes().to_vec(),
            signer_public_key: verifying_key.to_bytes().to_vec(),
            signer_id: signer_id.into(),
            alg: ed25519(),
        }
    }

    /// Verifies the integrity and authenticity of this signed manifest.
    ///
    /// Checks:
    /// 1. The `content_sha512` matches a fresh SHA-512 of `manifest`.
    /// 2. The `signature` is valid for `content_sha512` under `signer_public_key`.
    ///
    /// Returns `Ok(())` on success, or `Err(description)` on failure.
    pub fn verify(&self) -> Result<(), String> {
        if self.alg != ALG_ED25519 {
            return Err(format!("unsupported signature algorithm: {}", self.alg));
        }

        // Re-compute the hash and compare.
        let recomputed = sha512_manifest(&self.manifest);
        if recomputed != self.content_sha512 {
            return Err(format!(
                "content hash mismatch: expected {} but manifest hashes to {}",
                self.content_sha512, recomputed
            ));
        }

        // Reconstruct the public key.
        let pk_bytes: [u8; 32] = self
            .signer_public_key
            .as_slice()
            .try_into()
            .map_err(|_| "invalid public key length (expected 32 bytes)".to_string())?;
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|e| format!("invalid public key: {}", e))?;

        // Reconstruct the signature.
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "invalid signature length (expected 64 bytes)".to_string())?;
        let signature = Signature::from_bytes(&sig_bytes);

        // Verify.
        verifying_key
            .verify(self.content_sha512.as_bytes(), &signature)
            .map_err(|e| format!("signature verification failed: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_sign_and_verify() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let manifest = r#"
[agent]
name = "hello-world"
description = "A simple test agent"

[capabilities]
shell = false
network = false
"#;

        let signed = SignedManifest::sign(manifest, &signing_key, "test@t3rnel.dev");
        assert_eq!(signed.content_sha512, sha512_manifest(manifest));
        assert_eq!(signed.signer_id, "test@t3rnel.dev");
        assert!(signed.verify().is_ok());
    }

    #[test]
    fn test_tampered_fails() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let manifest = "[agent]\nname = \"secure-agent\"\n";

        let mut signed = SignedManifest::sign(manifest, &signing_key, "signer-1");

        // Tamper with the manifest content after signing.
        signed.manifest = "[agent]\nname = \"evil-agent\"\nshell = true\n".to_string();

        let result = signed.verify();
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("content hash mismatch"));
    }

    #[test]
    fn an_envelope_names_its_algorithm_and_older_ones_still_verify() {
        let key = SigningKey::generate(&mut OsRng);
        let mut signed = SignedManifest::sign("[agent]\nname = \"a\"\n", &key, "signer");
        let mut old = serde_json::to_value(&signed).unwrap();
        assert_eq!(old.as_object_mut().unwrap().remove("alg").unwrap(), ALG_ED25519);
        let old: SignedManifest = serde_json::from_value(old).unwrap();
        assert!(old.verify().is_ok());

        signed.alg = "ml-dsa-65".to_string();
        assert!(signed.verify().unwrap_err().contains("unsupported"));
    }

    #[test]
    fn test_wrong_key_fails() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let wrong_key = SigningKey::generate(&mut OsRng);

        let manifest = "[agent]\nname = \"test\"\n";
        let mut signed = SignedManifest::sign(manifest, &signing_key, "signer-a");

        // Replace the public key with a different key's public key.
        signed.signer_public_key = wrong_key.verifying_key().to_bytes().to_vec();

        let result = signed.verify();
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("signature verification failed"));
    }
}
