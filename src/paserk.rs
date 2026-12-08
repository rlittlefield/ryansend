//! Reads and writes the `k4.local.` PASERK format used for `secret_key`.
//!
//! This is the only PASERK type ryansend needs. The `paserk` crate also pulls in
//! public key cryptography that ryansend never uses.

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rusty_paseto::prelude::*;

const HEADER: &str = "k4.local.";

/// Encodes a raw symmetric key as a `k4.local.` string.
pub fn encode_local_key(key: &[u8; 32]) -> String {
    format!("{HEADER}{}", URL_SAFE_NO_PAD.encode(key))
}

/// Parses a `k4.local.` string into a PASETO v4.local key.
pub fn parse_local_key(paserk: &str) -> Result<PasetoSymmetricKey<V4, Local>> {
    let encoded = paserk
        .strip_prefix(HEADER)
        .ok_or_else(|| anyhow!("expected a key starting with {HEADER}"))?;
    let key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| anyhow!("key is not valid unpadded base64url"))?
        .try_into()
        .map_err(|_| anyhow!("key must be 32 bytes"))?;
    Ok(PasetoSymmetricKey::from(Key::from(key)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::verify_token_and_get_claims;

    // Test vector from the PASERK spec (k4.local-2)
    const SPEC_PASERK: &str = "k4.local.cHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo8";

    fn spec_key() -> [u8; 32] {
        std::array::from_fn(|i| 0x70 + i as u8)
    }

    #[test]
    fn matches_the_spec_vector() {
        assert_eq!(encode_local_key(&spec_key()), SPEC_PASERK);
        let key = parse_local_key(SPEC_PASERK).unwrap();
        assert_eq!(key.as_ref(), spec_key().as_slice());
    }

    /// Links shared before ryansend dropped the paserk crate must keep working.
    #[tokio::test]
    async fn accepts_a_token_made_with_the_paserk_crate() {
        // Built by rusty_paseto 0.10.1 with its paserk feature, expires in 2999
        let token = "v4.local.cef7kBjmESlvpoUZfcAoy2x2XX4ZM3Q6rmR3OwtbAONAB0ft-z3mpoWBYPShQhbKMDA5abaWL3u0EOb9W7zRiCeRrufS_yOaZZB2h5ulfmrIeMk_9eGmRrwD3cjLWsfMAz3SQ_zLDEX_gpfXbSsK-n4qmUBJZMpvPL374EyhOb9YRZ1CZn2rcP34AvIRZkmrz6loc6GijXM9WNSHR8ihTuotQ7VjLrMxSfQrgynhF_a2WqA9dEjQ_8KB_DpL-42GZNuAot5wLkLaSG3ctc-vk32UI80iAOq2CTMgPA";
        let claims = verify_token_and_get_claims(SPEC_PASERK, token)
            .await
            .unwrap();
        assert_eq!(claims.path, "file.txt");
        assert_eq!(claims.id, "abc123");
    }

    #[test]
    fn rejects_invalid_keys() {
        let padded = format!("{SPEC_PASERK}=");
        let short = format!("{HEADER}{}", URL_SAFE_NO_PAD.encode([0u8; 31]));
        let long = format!("{HEADER}{}", URL_SAFE_NO_PAD.encode([0u8; 33]));
        for invalid in [
            "",
            "k4.local.",
            "k4.local.not+base64url/",
            "k4.public.cHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo8",
            "k3.local.cHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo8",
            &padded,
            &short,
            &long,
        ] {
            assert!(parse_local_key(invalid).is_err(), "accepted {invalid:?}");
        }
    }
}
