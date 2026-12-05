//! Offline genuine check: device attestation without contacting the vendor.
//!
//! The host opens the dashboard's secure channel handshake with a
//! self-signed root key, then asks the device for:
//!
//! 1. its factory certificate: the device public key signed by the vendor
//!    issuer key, over `sha256(0x02 || header || device_pubkey)`;
//! 2. a fresh ephemeral key signed by that device key, over
//!    `sha256(0x12 || device_nonce || host_nonce || ephemeral_pubkey)`.
//!
//! (1) checked against a pinned issuer public key shows the device key was
//! certified at manufacturing; (2) shows the device holds that key right now
//! (the host nonce makes it non-replayable). Nothing leaves the machine.
//!
//! The root key is the caller's: with the private key of the custom CA
//! installed on the device, the device asks to allow that named manager;
//! with any other key (e.g. [`RootKey::generate`]), it asks to allow an
//! *insecure / foreign manager connection*.
//!
//! A successful check proves the secure element is authentic and its
//! firmware unmodified; it does not prove the rest of the device is clean
//! (extra hardware such as a spy implant can sit next to a genuine secure
//! element). Only a device bought directly from the manufacturer guarantees
//! nothing was added.
//!
//! The handshake is not completed (no secure channel is opened), so this
//! cannot change anything on the device. As a side effect, the next online
//! manager operation asks again to allow the secure connection.

use purecrypto::ec::secp256k1::{AffinePoint, ProjectivePoint, Scalar};
use purecrypto::ec::{Secp256k1EcdsaPrivateKey, Secp256k1EcdsaPublicKey, Secp256k1EcdsaSignature};
use purecrypto::hash::{Sha256, sha256};

use crate::apdu::{Apdu, Reader, StatusWord};
use crate::device::Device;
use crate::error::{Error, Result};
use crate::transport::Transport;

/// Issuer public keys the device certificate is checked against.
///
/// The first one is the issuer key published with the vendor's legacy Python
/// loader (`checkGenuine.py`).
pub const KNOWN_ISSUER_KEYS: &[(&str, &str)] = &[(
    "vendor issuer key #1",
    "0490f5c9d15a0134bb019d2afd0bf297149738459706e7ac5be4abc350a1f818057224fce12ec9a65de18ec34d6e8c24db927835ea1692b14c32e9836a75dad609",
)];

/// The pinned [`KNOWN_ISSUER_KEYS`], decoded: the default trust list for
/// [`offline_genuine_check`].
pub fn known_issuers() -> Vec<(String, Vec<u8>)> {
    KNOWN_ISSUER_KEYS
        .iter()
        .map(|(n, k)| (n.to_string(), hex::decode(k).expect("valid pinned key")))
        .collect()
}

/// Data the issuer signs in a device certificate: `0x02 || header || device_pubkey`.
fn certificate_signed_data(header: &[u8], device_public_key: &[u8]) -> Vec<u8> {
    let mut d = vec![0x02];
    d.extend_from_slice(header);
    d.extend_from_slice(device_public_key);
    d
}

/// Name of the first of `issuers` that signed the device certificate
/// (`header`, `device_public_key`, DER `signature`), if any.
pub fn certificate_issuer(
    issuers: &[(String, Vec<u8>)],
    header: &[u8],
    device_public_key: &[u8],
    signature: &[u8],
) -> Option<String> {
    let signed = certificate_signed_data(header, device_public_key);
    issuers
        .iter()
        .find(|(_, k)| verify(k, &signed, signature))
        .map(|(n, _)| n.clone())
}

/// A message signed with a device attestation key, with the device
/// certificate that ties the key to an issuer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct DeviceMessageCheck {
    /// Certificate signed by a trusted issuer and message signed by the
    /// certified device key.
    pub valid: bool,
    /// Name of the trusted issuer key that signed the device certificate.
    pub issuer: Option<String>,
    /// The message signature (ECDSA over `sha256(message)`) is valid for the
    /// device key.
    pub signature_valid: bool,
    /// `sha256(device_public_key)` (hex), a short fingerprint of the key.
    pub device_key_sha256: String,
}

/// Check a message signed with a device attestation key: the device
/// certificate (`header`, `certificate_signature`) must be signed by one of
/// `issuers`, and `message_signature` (DER ECDSA over `sha256(message)`) by
/// `device_public_key`. No device needed.
///
/// The device firmware does not sign arbitrary data with this key, so a valid
/// signature over a free-form message means its private key is known outside
/// the secure element.
pub fn verify_device_message(
    issuers: &[(String, Vec<u8>)],
    device_public_key: &[u8],
    header: &[u8],
    certificate_signature: &[u8],
    message: &[u8],
    message_signature: &[u8],
) -> DeviceMessageCheck {
    let issuer = certificate_issuer(issuers, header, device_public_key, certificate_signature);
    let signature_valid = verify(device_public_key, message, message_signature);
    DeviceMessageCheck {
        valid: issuer.is_some() && signature_valid,
        issuer,
        signature_valid,
        device_key_sha256: hex::encode(sha256(device_public_key)),
    }
}

/// Events reported during the check.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(
    feature = "serde",
    serde(
        tag = "type",
        rename_all = "camelCase",
        rename_all_fields = "camelCase"
    )
)]
pub enum AttestationEvent {
    /// The device asks the user to allow the (insecure) connection, showing
    /// this host public key (hex, uncompressed): the user should compare it.
    PermissionRequested { host_public_key: String },
    /// The user allowed it.
    PermissionGranted,
    /// The device is signing its ephemeral key (takes a few seconds).
    Attesting,
}

/// Outcome of the offline check.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct Attestation {
    /// Device certificate signed by a known issuer key, and live proof of
    /// possession of the certified device key.
    pub genuine: bool,
    /// Name of the trusted issuer key that signed the device certificate.
    pub issuer: Option<String>,
    /// The device signed the fresh ephemeral key with its certified key.
    pub proof_of_possession: bool,
    pub target_id: u32,
    /// Batch signer serial reported by the device (hex).
    pub signer_serial: String,
    /// Device attestation public key (hex, uncompressed).
    pub device_public_key: String,
    /// Certificate header (hex).
    pub certificate_header: String,
    /// Issuer certificate signature (hex DER).
    pub certificate_signature: String,
    /// The host root key the user allowed on the device (hex): the custom CA
    /// public key when the check ran with it.
    pub host_public_key: String,
    /// Public keys that could have produced the device certificate signature
    /// (recovered from it). One of them is the actual issuer key: useful to
    /// identify and pin the issuer of a model not in the trusted list.
    pub issuer_candidates: Vec<String>,
}

pub(crate) fn rand_bytes(buf: &mut [u8]) -> Result<()> {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        let crypto = js_sys::Reflect::get(&js_sys::global(), &"crypto".into())
            .map_err(|_| Error::App("no crypto.getRandomValues".into()))?;
        let f: js_sys::Function = js_sys::Reflect::get(&crypto, &"getRandomValues".into())
            .ok()
            .and_then(|f| f.dyn_into().ok())
            .ok_or_else(|| Error::App("no crypto.getRandomValues".into()))?;
        let arr = js_sys::Uint8Array::new_with_length(buf.len() as u32);
        f.call1(&crypto, &arr)
            .map_err(|_| Error::App("getRandomValues failed".into()))?;
        arr.copy_to(buf);
        Ok(())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use purecrypto::rng::{OsRng, RngCore};
        OsRng.fill_bytes(buf);
        Ok(())
    }
}

pub(crate) fn random_key() -> Result<Secp256k1EcdsaPrivateKey> {
    loop {
        let mut k = [0u8; 32];
        rand_bytes(&mut k)?;
        if let Ok(key) = Secp256k1EcdsaPrivateKey::from_bytes(&k) {
            return Ok(key);
        }
    }
}

/// A host root key (secp256k1). Use the custom CA private key to be allowed
/// to install apps.
#[derive(Clone)]
pub struct RootKey(Secp256k1EcdsaPrivateKey);

impl RootKey {
    /// Generate a new random key.
    pub fn generate() -> Result<Self> {
        random_key().map(Self)
    }

    /// From a 32-byte secret.
    pub fn from_bytes(secret: &[u8]) -> Result<Self> {
        let s: [u8; 32] = secret
            .try_into()
            .map_err(|_| Error::InvalidInput("private key must be 32 bytes".into()))?;
        Secp256k1EcdsaPrivateKey::from_bytes(&s)
            .map(Self)
            .map_err(|_| Error::InvalidInput("invalid private key".into()))
    }

    /// From a hex string.
    pub fn from_hex(s: &str) -> Result<Self> {
        let b = hex::decode(s.trim().trim_start_matches("0x"))
            .map_err(|e| Error::InvalidInput(format!("private key hex: {e}")))?;
        Self::from_bytes(&b)
    }

    /// Secret (32 bytes). Keep it safe.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Uncompressed public key (65 bytes).
    pub fn public_key(&self) -> [u8; 65] {
        self.0.public_key().to_sec1()
    }

    /// DER ECDSA signature of a 32-byte digest (no extra hashing).
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let sig = self
            .0
            .sign_prehash::<Sha256>(digest)
            .map_err(|e| Error::App(format!("sign: {e:?}")))?;
        Ok(der_encode(&sig))
    }

    /// DER ECDSA signature of `sha256(data)`.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let sig = self
            .0
            .sign::<Sha256>(data)
            .map_err(|e| Error::App(format!("sign: {e:?}")))?;
        Ok(der_encode(&sig))
    }

    /// Signature of `sha256(data)` in the form a device's per-session
    /// ephemeral certificate (`GET_CERTIFICATE` P1=0x80, "sig1") carries:
    /// low-S normalized (standard DER otherwise). The HSM rejects a high-S
    /// signature there, which failed about half the sessions.
    pub fn sign_ephemeral_cert(&self, data: &[u8]) -> Result<Vec<u8>> {
        let sig = self
            .0
            .sign::<Sha256>(data)
            .map_err(|e| Error::App(format!("sign: {e:?}")))?
            .to_low_s();
        Ok(der_encode(&sig))
    }
}

impl core::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "RootKey({})", hex::encode(self.public_key()))
    }
}

/// DER-encode an ECDSA signature.
pub(crate) fn der_encode(sig: &Secp256k1EcdsaSignature) -> Vec<u8> {
    fn int(v: &[u8; 32]) -> Vec<u8> {
        let mut b: Vec<u8> = v.iter().copied().skip_while(|x| *x == 0).collect();
        if b.is_empty() || b[0] & 0x80 != 0 {
            b.insert(0, 0);
        }
        let mut out = vec![0x02, b.len() as u8];
        out.extend(b);
        out
    }
    let mut body = int(&sig.r_bytes());
    body.extend(int(&sig.s_bytes()));
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

/// Decode a DER ECDSA signature into `(r, s)`.
pub(crate) fn der_decode(der: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    let bad = || Error::InvalidResponse("bad DER signature".into());
    let mut r = Reader::new(der);
    if r.u8()? != 0x30 {
        return Err(bad());
    }
    let body = r.lv()?;
    let mut r = Reader::new(body);
    let mut read_int = || -> Result<[u8; 32]> {
        if r.u8()? != 0x02 {
            return Err(bad());
        }
        let v = r.lv()?;
        let v: Vec<u8> = v.iter().copied().skip_while(|x| *x == 0).collect();
        if v.len() > 32 {
            return Err(bad());
        }
        let mut out = [0u8; 32];
        out[32 - v.len()..].copy_from_slice(&v);
        Ok(out)
    };
    let a = read_int()?;
    let b = read_int()?;
    Ok((a, b))
}

pub(crate) fn verify(pubkey: &[u8], msg: &[u8], der_sig: &[u8]) -> bool {
    let Ok(pk) = Secp256k1EcdsaPublicKey::from_sec1(pubkey) else {
        return false;
    };
    let Ok((r, s)) = der_decode(der_sig) else {
        return false;
    };
    pk.verify::<Sha256>(msg, &Secp256k1EcdsaSignature::from_components(&r, &s))
        .is_ok()
}

/// Public keys `Q` for which `(r, s)` is a valid signature of `msg`.
fn recover_candidates(msg: &[u8], der_sig: &[u8]) -> Vec<String> {
    let Ok((r, s)) = der_decode(der_sig) else {
        return Vec::new();
    };
    let (Ok(rs), Ok(ss)) = (Scalar::from_bytes_be(&r), Scalar::from_bytes_be(&s)) else {
        return Vec::new();
    };
    let z = Scalar::from_bytes_be_reduce(&sha256(msg));
    let r_inv = rs.invert();
    let mut out = Vec::new();
    for parity in [0x02u8, 0x03] {
        let mut enc = [0u8; 33];
        enc[0] = parity;
        enc[1..].copy_from_slice(&r);
        let Ok(big_r) = AffinePoint::from_sec1(&enc) else {
            continue;
        };
        // Q = r^-1 (s R - z G)
        let q: ProjectivePoint = big_r
            .to_projective()
            .mul(&ss)
            .add(&ProjectivePoint::mul_generator(&z).negate())
            .mul(&r_inv);
        if let Some(q) = q.to_affine() {
            out.push(hex::encode(q.to_sec1_uncompressed()));
        }
    }
    out
}

/// A host certificate: `len(pub) || pub || len(sig) || sig`.
pub(crate) fn host_certificate(pubkey: &[u8; 65], sig: &[u8]) -> Vec<u8> {
    let mut c = vec![pubkey.len() as u8];
    c.extend_from_slice(pubkey);
    c.push(sig.len() as u8);
    c.extend_from_slice(sig);
    c
}

/// Run the offline genuine check, authenticating the host with `root` (the
/// custom CA private key to avoid the foreign-manager prompt, or any key).
/// `issuers` are the authorities the device certificate is checked against,
/// as `(name, uncompressed SEC1 public key)`, in order: pass
/// [`known_issuers`] (possibly extended) for the vendor's, or your own list
/// to only trust those.
pub async fn offline_genuine_check<T: Transport>(
    device: &Device<T>,
    root: &RootKey,
    issuers: &[(String, Vec<u8>)],
    on_event: &mut dyn FnMut(AttestationEvent),
) -> Result<Attestation> {
    if issuers.is_empty() {
        return Err(Error::InvalidInput("no issuer key to check against".into()));
    }
    for (name, key) in issuers {
        if key.len() != 65 || Secp256k1EcdsaPublicKey::from_sec1(key).is_err() {
            return Err(Error::InvalidInput(format!(
                "{name}: not an uncompressed secp256k1 public key (65 bytes, 04...)"
            )));
        }
    }
    if !device.is_on_dashboard().await? {
        return Err(Error::DashboardExpected);
    }
    let os = device.get_version().await?;
    if os.is_bootloader {
        return Err(Error::App(
            "finish the firmware update first (device in bootloader mode)".into(),
        ));
    }
    let target_id = os.target_id;

    let refused = |sw: StatusWord| {
        if sw.is_refused() {
            Error::UserRefused
        } else {
            sw.into()
        }
    };

    // Validate target id (P1 = default secure channel).
    device
        .send(&Apdu::with_data(
            0xe0,
            0x04,
            0x00,
            0x00,
            target_id.to_be_bytes().to_vec(),
        ))
        .await?;

    // Exchange nonces.
    let mut host_nonce = [0u8; 8];
    rand_bytes(&mut host_nonce)?;
    let info = device
        .send(&Apdu::with_data(
            0xe0,
            0x50,
            0x00,
            0x00,
            host_nonce.to_vec(),
        ))
        .await?;
    if info.len() < 12 {
        return Err(Error::InvalidResponse(
            "short INITIALIZE_AUTHENTICATION response".into(),
        ));
    }
    let signer_serial = hex::encode(&info[..4]);
    let device_nonce: [u8; 8] = info[4..12].try_into().unwrap();

    // Self-signed host root certificate: the device asks to allow the custom
    // CA's named manager if `root` is the CA, else a foreign manager.
    let root_pub = root.public_key();
    let mut data = vec![0x01];
    data.extend_from_slice(&root_pub);
    let sig = root.sign(&data)?;
    on_event(AttestationEvent::PermissionRequested {
        host_public_key: hex::encode(root_pub),
    });
    let r = device
        .exchange(&Apdu::with_data(
            0xe0,
            0x51,
            0x00,
            0x00,
            host_certificate(&root_pub, &sig),
        ))
        .await?;
    if !r.sw.is_ok() {
        return Err(refused(r.sw));
    }
    on_event(AttestationEvent::PermissionGranted);

    // Host ephemeral key, certified by the root over both nonces.
    let eph = random_key()?;
    let eph_pub = eph.public_key().to_sec1();
    let mut data = vec![0x11];
    data.extend_from_slice(&host_nonce);
    data.extend_from_slice(&device_nonce);
    data.extend_from_slice(&eph_pub);
    let sig = root.sign(&data)?;
    device
        .send(&Apdu::with_data(
            0xe0,
            0x51,
            0x80,
            0x00,
            host_certificate(&eph_pub, &sig),
        ))
        .await?;

    // Device factory certificate.
    let cert = device.send(&Apdu::new(0xe0, 0x52, 0x00, 0x00)).await?;
    let mut rd = Reader::new(&cert);
    let header = rd.lv()?.to_vec();
    let device_pub = rd.lv()?.to_vec();
    let cert_sig = rd.lv()?.to_vec();
    let signed = certificate_signed_data(&header, &device_pub);
    let issuer = certificate_issuer(issuers, &header, &device_pub, &cert_sig);

    // Device ephemeral key signed by the device key (live proof).
    on_event(AttestationEvent::Attesting);
    let eph_cert = device.send(&Apdu::new(0xe0, 0x52, 0x80, 0x00)).await?;
    let mut rd = Reader::new(&eph_cert);
    let _eph_header = rd.lv()?;
    let dev_eph_pub = rd.lv()?.to_vec();
    let dev_eph_sig = rd.lv()?.to_vec();
    let mut signed_eph = vec![0x12];
    signed_eph.extend_from_slice(&device_nonce);
    signed_eph.extend_from_slice(&host_nonce);
    signed_eph.extend_from_slice(&dev_eph_pub);
    let proof_of_possession = verify(&device_pub, &signed_eph, &dev_eph_sig);

    Ok(Attestation {
        genuine: issuer.is_some() && proof_of_possession,
        issuer,
        proof_of_possession,
        target_id,
        signer_serial,
        device_public_key: hex::encode(&device_pub),
        certificate_header: hex::encode(&header),
        certificate_signature: hex::encode(&cert_sig),
        host_public_key: hex::encode(root_pub),
        issuer_candidates: recover_candidates(&signed, &cert_sig),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_cert_sig_is_low_s() {
        let key = RootKey::from_bytes(&[7u8; 32]).unwrap();
        let pubkey = key.public_key();
        for i in 0u32..200 {
            let msg = i.to_be_bytes();
            let der = key.sign_ephemeral_cert(&msg).unwrap();
            assert_eq!(der[0], 0x30);
            assert_eq!(der[1] as usize, der.len() - 2);
            let (r, s) = der_decode(&der).unwrap();
            let sig = Secp256k1EcdsaSignature::from_components(&r, &s);
            assert!(sig.is_low_s());
            // Standard DER: the encoding round-trips exactly (r padded when needed).
            assert_eq!(der_encode(&sig), der);
            assert!(verify(&pubkey, &msg, &der));
        }
    }

    #[test]
    fn der_roundtrip_and_recovery() {
        let key = Secp256k1EcdsaPrivateKey::from_bytes(&[7u8; 32]).unwrap();
        let msg = b"\x02header-and-key";
        let sig = key.sign::<Sha256>(msg).unwrap();
        let der = der_encode(&sig);
        let pubkey = key.public_key().to_sec1();
        assert!(verify(&pubkey, msg, &der));
        assert!(!verify(&pubkey, b"other", &der));
        let candidates = recover_candidates(msg, &der);
        assert!(candidates.contains(&hex::encode(pubkey)));
    }

    #[test]
    fn device_message() {
        let h = |s: &str| hex::decode(s).unwrap();
        let device = h(
            "048d1d035c96ea3e3469b2038748e40ebbc404565d7aebc6d934c58b0968bc9779349fbfec0a77840ed40d86cfee911ae6760541ff94500de58533cfc9915eea28",
        );
        let header = h("10d24058bc5523");
        let cert = h(
            "304502210091bfb213d0c8a8aa0e866a8d0cb215e3018026d2d0c27583a13a1246f2c12281022066678deede820b639c66d1aa972ba5e1499103ad64ee9ce1def54574fd8f2858",
        );
        let msg =
            b"Genuine device key extracted by Mark Karpeles on 2026-11-30, should be revoked.";
        let sig = h(
            "30440220787fe2f3c35f0bafc60bfb8c91fdcb52137371cc9e993464c974b3be974e766002207745d8eb1723ecc174a2ddc56a17930886be77ffeef474f654dd7336790e82f5",
        );
        let issuers = known_issuers();
        let r = verify_device_message(&issuers, &device, &header, &cert, msg, &sig);
        assert!(r.valid);
        assert_eq!(r.issuer.as_deref(), Some(KNOWN_ISSUER_KEYS[0].0));
        assert_eq!(
            r.device_key_sha256,
            "2e79bd1d810682655b9c1a606e831a708c99d7983ba8afba98034558535f4373"
        );
        let r = verify_device_message(&issuers, &device, &header, &cert, b"other", &sig);
        assert!(!r.valid && !r.signature_valid && r.issuer.is_some());
        let r = verify_device_message(&issuers, &device, b"\x00", &cert, msg, &sig);
        assert!(!r.valid && r.issuer.is_none() && r.signature_valid);
    }

    #[test]
    fn pinned_keys_parse() {
        for (_, k) in KNOWN_ISSUER_KEYS {
            let k = hex::decode(k).unwrap();
            assert!(Secp256k1EcdsaPublicKey::from_sec1(&k).is_ok());
        }
    }
}
