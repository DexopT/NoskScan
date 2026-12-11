//! Ed25519 signing and verification for packs.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use nosk_common::{Error, Result};
use sha2::{Digest, Sha256};

/// Prefix used in signature strings.
pub const SIGNATURE_PREFIX: &str = "ed25519:";

/// Return the lowercase SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Sign a pack body, returning `ed25519:<hex>`.
pub fn sign_body(body: &[u8], key: &SigningKey) -> String {
    let signature = key.sign(body);
    format!("{SIGNATURE_PREFIX}{}", hex::encode(signature.to_bytes()))
}

/// Return the public key as lowercase hex.
pub fn public_key_hex(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

/// Verify a body digest and signature against a public key.
pub fn verify_body(
    body: &[u8],
    signature: &str,
    expected_sha256: &str,
    public_key_hex: &str,
) -> Result<()> {
    let actual = sha256_hex(body);
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(Error::Pack(format!(
            "body digest mismatch: expected {expected_sha256}, got {actual}"
        )));
    }
    let signature_hex = signature
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or_else(|| Error::Pack("signature is missing the ed25519 prefix".into()))?;
    let signature_bytes = hex::decode(signature_hex)
        .map_err(|err| Error::Pack(format!("invalid signature encoding: {err}")))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|err| Error::Pack(format!("invalid signature: {err}")))?;
    let key_bytes = hex::decode(public_key_hex)
        .map_err(|err| Error::Pack(format!("invalid public key encoding: {err}")))?;
    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| Error::Pack("public key must be 32 bytes".into()))?;
    let key = VerifyingKey::from_bytes(&key_array)
        .map_err(|err| Error::Pack(format!("invalid public key: {err}")))?;
    key.verify(body, &signature)
        .map_err(|err| Error::Pack(format!("signature verification failed: {err}")))
}

/// Construct a signing key from a 32-byte seed.
pub fn signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_round_trip() {
        let key = signing_key_from_seed(&[7u8; 32]);
        let body = b"service pack body";
        let signature = sign_body(body, &key);
        let digest = sha256_hex(body);
        verify_body(body, &signature, &digest, &public_key_hex(&key)).expect("verifies");
    }

    #[test]
    fn tampered_body_is_rejected() {
        let key = signing_key_from_seed(&[9u8; 32]);
        let body = b"original";
        let signature = sign_body(body, &key);
        let digest = sha256_hex(body);
        let error = verify_body(b"tampered", &signature, &digest, &public_key_hex(&key));
        assert!(error.is_err());
    }
}
