//! Pack container encoding, decoding, and verification.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use nosk_common::{Error, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::format::{OsPack, PackHeader, ServicePack, FORMAT, MAGIC};
use crate::sign;

/// The pack manifest installed next to the pack files.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PackManifest {
    /// Named public keys, hex encoded.
    #[serde(default)]
    pub keys: BTreeMap<String, String>,
}

/// A loader that verifies signatures before deserialising a pack.
pub struct PackLoader {
    directory: PathBuf,
    allow_unsigned: bool,
    public_key: Option<String>,
}

impl PackLoader {
    /// Create a loader rooted at a pack directory.
    pub fn new(directory: impl Into<PathBuf>, allow_unsigned: bool) -> Result<Self> {
        let directory = directory.into();
        let manifest_path = directory.join("manifest.toml");
        let public_key = if manifest_path.exists() {
            let text = fs::read_to_string(&manifest_path)?;
            let manifest: PackManifest = toml::from_str(&text)
                .map_err(|err| Error::Pack(format!("invalid manifest: {err}")))?;
            manifest.keys.get("default").cloned()
        } else {
            None
        };
        if public_key.is_none() && !allow_unsigned {
            return Err(Error::Pack(format!(
                "no signing key found in {}; pass --allow-unsigned-packs to override",
                manifest_path.display()
            )));
        }
        Ok(Self {
            directory,
            allow_unsigned,
            public_key,
        })
    }

    /// Return the pack directory.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Load and verify the service pack.
    pub fn load_service(&self) -> Result<ServicePack> {
        self.load("service.nosk")
    }

    /// Load and verify the OS pack.
    pub fn load_os(&self) -> Result<OsPack> {
        self.load("os.nosk")
    }

    /// Verify a specific pack file and return its header.
    pub fn verify_file(&self, path: &Path) -> Result<PackHeader> {
        let bytes = fs::read(path)?;
        let (header, body) = decode_container(&bytes)?;
        self.verify_header(&header, &body)?;
        Ok(header)
    }

    fn load<T: DeserializeOwned>(&self, filename: &str) -> Result<T> {
        let path = self.directory.join(filename);
        let bytes = fs::read(&path)
            .map_err(|err| Error::Pack(format!("cannot read {}: {err}", path.display())))?;
        let (header, body) = decode_container(&bytes)?;
        self.verify_header(&header, &body)?;
        bincode::deserialize(&body)
            .map_err(|err| Error::Pack(format!("invalid {} body: {err}", path.display())))
    }

    fn verify_header(&self, header: &PackHeader, body: &[u8]) -> Result<()> {
        if header.format != FORMAT {
            return Err(Error::Pack(format!(
                "unsupported pack format '{}'",
                header.format
            )));
        }
        let Some(public_key) = &self.public_key else {
            if self.allow_unsigned {
                warn!(pack = %header.kind, "loading unsigned pack because --allow-unsigned-packs is set");
                return Ok(());
            }
            return Err(Error::Pack(
                "no public key available for verification".into(),
            ));
        };
        match sign::verify_body(body, &header.signature, &header.body_sha256, public_key) {
            Ok(()) => Ok(()),
            Err(err) if self.allow_unsigned => {
                warn!(error = %err, "pack signature verification failed; continuing because --allow-unsigned-packs is set");
                Ok(())
            }
            Err(err) => Err(err),
        }
    }
}

/// Encode a pack body into the signed container format.
pub fn encode_pack<T: Serialize>(
    kind: &str,
    version: &str,
    body: &T,
    key: &SigningKey,
) -> Result<Vec<u8>> {
    let body_bytes = bincode::serialize(body)
        .map_err(|err| Error::Pack(format!("failed to encode pack body: {err}")))?;
    let header = PackHeader {
        format: FORMAT.to_string(),
        kind: kind.to_string(),
        version: version.to_string(),
        signature: sign::sign_body(&body_bytes, key),
        body_sha256: sign::sha256_hex(&body_bytes),
    };
    let header_toml = toml::to_string(&header)
        .map_err(|err| Error::Pack(format!("failed to encode pack header: {err}")))?;
    let header_bytes = header_toml.as_bytes();
    let mut output = Vec::with_capacity(8 + 4 + header_bytes.len() + body_bytes.len());
    output.extend_from_slice(MAGIC);
    let length = u32::try_from(header_bytes.len())
        .map_err(|_| Error::Pack("pack header is too large".into()))?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(header_bytes);
    output.extend_from_slice(&body_bytes);
    Ok(output)
}

/// Split a container into its TOML header and raw body.
pub fn decode_container(bytes: &[u8]) -> Result<(PackHeader, Vec<u8>)> {
    if bytes.len() < 12 || &bytes[..8] != MAGIC {
        return Err(Error::Pack("not a noskscan pack (bad magic)".into()));
    }
    let length = u32::from_le_bytes(
        bytes[8..12]
            .try_into()
            .map_err(|_| Error::Pack("truncated pack header length".into()))?,
    ) as usize;
    let header_start: usize = 12;
    let header_end = header_start
        .checked_add(length)
        .ok_or_else(|| Error::Pack("pack header length overflow".into()))?;
    if header_end > bytes.len() {
        return Err(Error::Pack("truncated pack header".into()));
    }
    let header_text = std::str::from_utf8(&bytes[header_start..header_end])
        .map_err(|err| Error::Pack(format!("pack header is not UTF-8: {err}")))?;
    let header: PackHeader = toml::from_str(header_text)
        .map_err(|err| Error::Pack(format!("invalid pack header: {err}")))?;
    Ok((header, bytes[header_end..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{PortRange, ServiceMatch, ServiceProbe};
    use std::time::Duration;

    fn sample_pack() -> ServicePack {
        ServicePack {
            common_ports: Vec::new(),
            probes: vec![ServiceProbe {
                name: "http".into(),
                protocol: nosk_common::Protocol::Tcp,
                ports: vec![PortRange::new(80, 80)],
                payload: b"GET / HTTP/1.0\r\n\r\n".to_vec(),
                post_delay: Duration::ZERO,
            }],
            matches: vec![ServiceMatch {
                probe_name: "http".into(),
                pattern: "^HTTP/".into(),
                service: "http".into(),
                product: None,
                version_tpl: None,
                cpe: Vec::new(),
                soft: false,
            }],
        }
    }

    #[test]
    fn container_round_trip_and_verify() {
        let key = sign::signing_key_from_seed(&[3u8; 32]);
        let encoded = encode_pack("service", "test", &sample_pack(), &key).expect("encode");
        let (header, body) = decode_container(&encoded).expect("decode");
        assert_eq!(header.kind, "service");
        sign::verify_body(
            &body,
            &header.signature,
            &header.body_sha256,
            &sign::public_key_hex(&key),
        )
        .expect("verify");
        let decoded: ServicePack = bincode::deserialize(&body).expect("deserialize");
        assert_eq!(decoded.probes.len(), 1);
    }

    #[test]
    fn tampered_container_fails_verification() {
        let key = sign::signing_key_from_seed(&[4u8; 32]);
        let mut encoded = encode_pack("service", "test", &sample_pack(), &key).expect("encode");
        let last = encoded.len() - 1;
        encoded[last] ^= 0xff;
        let (header, body) = decode_container(&encoded).expect("decode");
        assert!(sign::verify_body(
            &body,
            &header.signature,
            &header.body_sha256,
            &sign::public_key_hex(&key),
        )
        .is_err());
    }
}
