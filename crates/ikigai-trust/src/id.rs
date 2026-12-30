//! A signer's id, computed from its key alone (the design's "Names", "Signer").
//!
//! The id is SHA-256, as `sha256-` and 64 lowercase hex digits, over
//! `"ikigai-signer-id/1\n" ‖ algorithm ‖ "\n" ‖ raw key`. The raw key is a canonical
//! re-encoding, never the PEM or DER the operator supplied, so one key has one id however it
//! was written. Every parse here is a vetted crate's: `spki` for the DER and the PEM armor,
//! `ed25519-dalek` for the Ed25519 point and `p256` for the P-256 point.

use sha2::{Digest, Sha256};
use spki::der::{asn1::ObjectIdentifier, Decode};
use spki::SubjectPublicKeyInfoRef;

/// ikigai-sign's name for each algorithm, the string the id hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Algorithm {
    /// Ed25519: the 32-byte public key.
    Ed25519,
    /// ES256 (ECDSA P-256): the 65-byte uncompressed SEC1 point.
    Es256,
    /// ML-DSA-65: the FIPS 204 `pkEncode` bytes.
    MlDsa65,
    /// The hybrid: the Ed25519 key's 32 bytes, then the ML-DSA-65 key's bytes.
    Ed25519MlDsa65,
}

impl Algorithm {
    /// ikigai-sign's name, as it appears in `sig:algorithm` and in the id's preimage.
    pub fn sign_name(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "Ed25519",
            Algorithm::Es256 => "ES256",
            Algorithm::MlDsa65 => "ML-DSA-65",
            Algorithm::Ed25519MlDsa65 => "Ed25519+ML-DSA-65",
        }
    }
}

/// The OID of an Ed25519 key (RFC 8410).
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// `id-ecPublicKey` (RFC 5480).
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// The named curve P-256 (`secp256r1`).
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// ML-DSA-65 (FIPS 204, NIST's OID).
const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
/// The length of an ML-DSA-65 public key's `pkEncode` bytes (FIPS 204, table 2).
const ML_DSA_65_PUBLIC_LEN: usize = 1952;
/// The most PEM text a key may be: a hybrid key is about 2.8 KB.
pub const MAX_KEY_PEM: usize = 8 * 1024;

/// A public key read from PEM: its algorithm, its canonical bytes and its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// The algorithm the key is for.
    pub algorithm: Algorithm,
    /// The canonical re-encoding the id is computed over.
    pub raw: Vec<u8>,
    /// The signer id, `sha256-` and 64 lowercase hex digits.
    pub id: String,
}

/// Why a key could not be read. The text goes to the log and to the operator, never to a
/// caller of the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Read a public key as SPKI PEM: one `PUBLIC KEY` block, or two for the hybrid (one
/// Ed25519 and one ML-DSA-65, in either order). Anything but whitespace outside the blocks
/// is refused, and so is a key over [`MAX_KEY_PEM`] bytes.
pub fn read_public_key(pem: &str) -> Result<PublicKey, KeyError> {
    if pem.len() > MAX_KEY_PEM {
        return Err(KeyError(format!(
            "the key is {} bytes, more than the {MAX_KEY_PEM} a public key may be",
            pem.len()
        )));
    }
    let blocks = pem_blocks(pem)?;
    let (algorithm, raw) = match blocks.as_slice() {
        [one] => single(one)?,
        [a, b] => {
            let (first, second) = (single(a)?, single(b)?);
            let (ed, ml) = match (first, second) {
                ((Algorithm::Ed25519, ed), (Algorithm::MlDsa65, ml))
                | ((Algorithm::MlDsa65, ml), (Algorithm::Ed25519, ed)) => (ed, ml),
                _ => {
                    return Err(KeyError(
                        "two PUBLIC KEY blocks are a hybrid key only when one is Ed25519 and \
                         the other ML-DSA-65"
                            .into(),
                    ))
                }
            };
            let mut raw = ed;
            raw.extend_from_slice(&ml);
            (Algorithm::Ed25519MlDsa65, raw)
        }
        [] => return Err(KeyError("there is no PUBLIC KEY block".into())),
        _ => return Err(KeyError("there are more than two PUBLIC KEY blocks".into())),
    };
    let id = id_of(algorithm, &raw);
    Ok(PublicKey { algorithm, raw, id })
}

/// The signer id for a canonical key.
pub fn id_of(algorithm: Algorithm, raw: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"ikigai-signer-id/1\n");
    hash.update(algorithm.sign_name().as_bytes());
    hash.update(b"\n");
    hash.update(raw);
    format!("sha256-{}", hex(&hash.finalize()))
}

/// Whether `id` is spelled as a signer id: `sha256-` and 64 lowercase hex digits.
pub fn is_signer_id(id: &str) -> bool {
    is_tagged_hex(id, "sha256-")
}

/// Whether `value` is `tag` followed by 64 lowercase hex digits.
pub(crate) fn is_tagged_hex(value: &str, tag: &str) -> bool {
    value.strip_prefix(tag).is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

/// `sha256-` and the hex SHA-256 of `bytes`: the spelling of every digest this crate names.
pub(crate) fn sha256_name(bytes: &[u8]) -> String {
    format!("sha256-{}", hex(&Sha256::digest(bytes)))
}

/// Split PEM text into its `PUBLIC KEY` blocks' DER, refusing anything else.
fn pem_blocks(text: &str) -> Result<Vec<Vec<u8>>, KeyError> {
    const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
    const END: &str = "-----END PUBLIC KEY-----";
    let mut rest = text;
    let mut blocks = Vec::new();
    loop {
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            return Ok(blocks);
        }
        if !trimmed.starts_with(BEGIN) {
            return Err(KeyError(
                "the key has text outside a PUBLIC KEY block, or a block of another type".into(),
            ));
        }
        let end = trimmed
            .find(END)
            .ok_or_else(|| KeyError("a PUBLIC KEY block has no end line".into()))?;
        let block = &trimmed[..end + END.len()];
        let (label, der) = spki::der::pem::decode_vec(block.as_bytes())
            .map_err(|e| KeyError(format!("a PUBLIC KEY block is not valid PEM: {e}")))?;
        if label != "PUBLIC KEY" {
            return Err(KeyError("a block is not a PUBLIC KEY block".into()));
        }
        blocks.push(der);
        if blocks.len() > 2 {
            return Err(KeyError("there are more than two PUBLIC KEY blocks".into()));
        }
        rest = &trimmed[end + END.len()..];
    }
}

/// One SPKI's algorithm and canonical key bytes.
fn single(der: &[u8]) -> Result<(Algorithm, Vec<u8>), KeyError> {
    let spki = SubjectPublicKeyInfoRef::from_der(der)
        .map_err(|e| KeyError(format!("not a SubjectPublicKeyInfo: {e}")))?;
    let key = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| KeyError("the key's bit string has unused bits".into()))?;
    let oid = spki.algorithm.oid;
    if oid == OID_ED25519 {
        if spki.algorithm.parameters.is_some() {
            return Err(KeyError("an Ed25519 key has no parameters".into()));
        }
        let bytes: [u8; 32] = key
            .try_into()
            .map_err(|_| KeyError("an Ed25519 key is 32 bytes".into()))?;
        // The point must decode, as ikigai-sign's parse requires.
        let point = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| KeyError("the Ed25519 key is not a point on the curve".into()))?;
        // One key, one id: an encoding the point does not compress back to (y written as
        // y + p, or a sign bit on x = 0) would give the same point a second id.
        if point.to_edwards().compress().to_bytes() != bytes {
            return Err(KeyError(
                "the Ed25519 key is not in its canonical encoding".into(),
            ));
        }
        // A point of small order (the identity among them) verifies signatures anyone can
        // make, so it is no one's key.
        if point.is_weak() {
            return Err(KeyError("the Ed25519 key is a point of small order".into()));
        }
        Ok((Algorithm::Ed25519, bytes.to_vec()))
    } else if oid == OID_EC_PUBLIC_KEY {
        let curve = spki.algorithm.parameters_oid().map_err(|_| {
            KeyError("an EC key must name its curve; explicit curve parameters are not read".into())
        })?;
        if curve != OID_P256 {
            return Err(KeyError("an EC key is read only on the P-256 curve".into()));
        }
        let point = p256::PublicKey::from_sec1_bytes(key)
            .map_err(|_| KeyError("the P-256 key is not a point on the curve".into()))?;
        let uncompressed =
            p256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(&point, false);
        Ok((Algorithm::Es256, uncompressed.as_bytes().to_vec()))
    } else if oid == OID_ML_DSA_65 {
        if spki.algorithm.parameters.is_some() {
            return Err(KeyError("an ML-DSA-65 key has no parameters".into()));
        }
        if key.len() != ML_DSA_65_PUBLIC_LEN {
            return Err(KeyError(format!(
                "an ML-DSA-65 key is {ML_DSA_65_PUBLIC_LEN} bytes"
            )));
        }
        Ok((Algorithm::MlDsa65, key.to_vec()))
    } else {
        Err(KeyError(format!(
            "the key's algorithm ({oid}) is not Ed25519, ES256, ML-DSA-65 or the hybrid"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An Ed25519 SPKI PEM around 32 raw bytes, built by hand so a test can write any bytes.
    fn ed25519_pem(raw: [u8; 32]) -> String {
        let mut der = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        der.extend_from_slice(&raw);
        spki::der::pem::encode_string("PUBLIC KEY", spki::der::pem::LineEnding::LF, &der)
            .expect("PEM")
    }

    /// `y` as 32 little-endian bytes, sign bit clear.
    fn y_bytes(y: u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&y.to_le_bytes());
        out
    }

    /// `y + p`, p = 2^255 - 19, which fits in 255 bits for y < 19.
    fn y_plus_p(y: u64) -> [u8; 32] {
        let mut out = [0xffu8; 32];
        out[31] = 0x7f;
        // p's low byte is 0xed; y + p for small y.
        let low = 0xedu64 + y;
        out[0] = low as u8;
        assert!(low < 0x100);
        out
    }

    // ledger #5317, round 2, number 14.
    #[test]
    fn a_small_order_ed25519_key_has_no_id() {
        // The identity point (y = 1), the point of order 2 (y = -1) and one of order 4 (y = 0).
        let minus_one = {
            let mut b = [0xffu8; 32];
            b[0] = 0xec;
            b[31] = 0x7f;
            b
        };
        for raw in [y_bytes(1), minus_one, y_bytes(0)] {
            let pem = ed25519_pem(raw);
            assert!(read_public_key(&pem).is_err(), "{raw:?}");
        }
        // The identity with the sign bit set: non-canonical and of small order.
        let mut signed = y_bytes(1);
        signed[31] |= 0x80;
        assert!(read_public_key(&ed25519_pem(signed)).is_err());
    }

    #[test]
    fn a_point_written_as_y_plus_p_has_no_second_id() {
        let mut seen = 0;
        for y in 2..19 {
            let canonical = ed25519_pem(y_bytes(y));
            let Ok(key) = read_public_key(&canonical) else {
                continue; // not a point, or of small order
            };
            seen += 1;
            let other = ed25519_pem(y_plus_p(y));
            assert!(
                read_public_key(&other).is_err(),
                "y = {y} written as y + p was read, as {:?}",
                read_public_key(&other).map(|k| k.id)
            );
            assert!(is_signer_id(&key.id));
        }
        assert!(seen > 0, "no y below 19 is a point of large order");
    }
}
