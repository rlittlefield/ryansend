use anyhow::{anyhow, Result};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use jiff::{SignedDuration, Timestamp};
use log::info;
use pasetors::claims::{Claims, ClaimsValidationRules};
use pasetors::keys::{Generate, SymmetricKey};
use pasetors::paserk::FormatAsPaserk;
use pasetors::token::UntrustedToken;
use pasetors::version4::V4;
use pasetors::{local, Local};
use rand::{rng, RngExt};
use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::config::Config;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TokenSource {
    FileSystem,
    Tunnel,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TokenClaims {
    pub path: String,
    pub exp: Timestamp,
    pub id: String,
    pub max_uses: Option<u32>,
    pub note: Option<String>,
    #[serde(default = "default_source")]
    pub source: TokenSource,
}

fn default_source() -> TokenSource {
    TokenSource::FileSystem
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminTokenClaims {
    pub user: String,
    pub exp: Timestamp,
}

/// Parse the v4.local secret key stored in the config as a PASERK string
fn parse_secret_key(paserk: &str) -> Result<SymmetricKey<V4>> {
    SymmetricKey::<V4>::try_from(paserk).map_err(|e| anyhow!("Invalid PASERK key in config: {}", e))
}

/// Generate a random v4.local secret key, encoded as a PASERK string
pub fn generate_secret_key() -> Result<String> {
    let key = SymmetricKey::<V4>::generate()?;
    let mut paserk = String::new();
    FormatAsPaserk::fmt(&key, &mut paserk).map_err(|_| anyhow!("Failed to encode PASERK key"))?;
    Ok(paserk)
}

/// Encrypt a v4.local token that expires at `exp` and carries `custom` string claims.
/// `iat` and `nbf` are set to the current time.
pub fn encrypt_token(secret_key: &str, exp: Timestamp, custom: &[(&str, &str)]) -> Result<String> {
    let key = parse_secret_key(secret_key)?;
    let mut claims = Claims::new()?;
    claims.expiration(&exp.to_string())?;
    for (name, value) in custom {
        claims.add_additional(name, *value)?;
    }
    Ok(local::encrypt(&key, &claims, None, None)?)
}

/// Decrypt a v4.local token and validate its `exp`, `nbf` and `iat` claims
fn decrypt_token(secret_key: &str, token: &str) -> Result<Claims> {
    let key = parse_secret_key(secret_key)?;
    let untrusted = UntrustedToken::<Local, V4>::try_from(token)?;
    let trusted = local::decrypt(&key, &untrusted, &ClaimsValidationRules::new(), None, None)?;
    trusted
        .payload_claims()
        .cloned()
        .ok_or_else(|| anyhow!("Token has no claims"))
}

/// Read a string claim from decrypted token claims
fn str_claim<'a>(claims: &'a Claims, name: &str) -> Option<&'a str> {
    claims.get_claim(name).and_then(|v| v.as_str())
}

/// The time `seconds` after `now`, or an error if that is past the latest time a token can hold
fn expiry_after(now: Timestamp, seconds: u64) -> Result<Timestamp> {
    i64::try_from(seconds)
        .ok()
        .and_then(|secs| now.checked_add(SignedDuration::from_secs(secs)).ok())
        .ok_or_else(|| anyhow!("Expiration of {} seconds is too far away", seconds))
}

pub async fn generate_token(
    config: &Config,
    file_path: &Path,
    expires_in_seconds: u64,
) -> Result<String> {
    generate_token_with_options(config, file_path, expires_in_seconds, None, None).await
}

pub async fn generate_token_with_options(
    config: &Config,
    file_path: &Path,
    expires_in_seconds: u64,
    max_uses: Option<u32>,
    note: Option<String>,
) -> Result<String> {
    // Verify the file exists
    if !file_path.exists() {
        return Err(anyhow!("File does not exist: {}", file_path.display()));
    }

    let now = Timestamp::now();
    let exp = expiry_after(now, expires_in_seconds)?;

    // Generate unique 8-byte (16 character hex) ID
    let mut id_bytes = [0u8; 8];
    rng().fill(&mut id_bytes);
    let id = hex::encode(id_bytes);

    let claims = TokenClaims {
        path: file_path.to_string_lossy().to_string(),
        exp,
        id,
        max_uses,
        note,
        source: TokenSource::FileSystem,
    };

    let source_str = match claims.source {
        TokenSource::FileSystem => "filesystem",
        TokenSource::Tunnel => "tunnel",
    };
    let max_uses_str = claims.max_uses.map(|uses| uses.to_string());

    let mut custom = vec![("path", claims.path.as_str()), ("id", claims.id.as_str())];
    if let Some(ref uses) = max_uses_str {
        custom.push(("max_uses", uses.as_str()));
    }
    if let Some(ref note) = claims.note {
        custom.push(("note", note.as_str()));
    }
    custom.push(("source", source_str));

    let token = encrypt_token(&config.secret_key, claims.exp, &custom)?;

    Ok(token)
}

/// The public link for a file token: its download, or its preview page when `view` is set
pub fn share_url(config: &Config, token: &str, view: bool) -> String {
    let route = if view { "view" } else { "download" };
    format!(
        "{}/{}?token={}",
        config.base_url.trim_end_matches('/'),
        route,
        token
    )
}

pub async fn generate_url(
    config: &Config,
    file_path: &Path,
    expires_in_seconds: u64,
    view: bool,
) -> Result<String> {
    let token = generate_token(config, file_path, expires_in_seconds).await?;

    // Extract token ID for logging
    let claims = verify_token_and_get_claims(&config.secret_key, &token).await?;
    let note_info = match &claims.note {
        Some(note) => format!(" (note: \"{}\")", note),
        None => String::new(),
    };
    info!(
        "Download URL generated for path: {} [token_id: {}]{}",
        file_path.display(),
        claims.id,
        note_info
    );

    Ok(share_url(config, &token, view))
}

pub async fn generate_url_with_options(
    config: &Config,
    file_path: &Path,
    expires_in_seconds: u64,
    max_uses: Option<u32>,
    note: Option<String>,
    view: bool,
) -> Result<String> {
    let token =
        generate_token_with_options(config, file_path, expires_in_seconds, max_uses, note).await?;

    // Extract token ID for logging
    let claims = verify_token_and_get_claims(&config.secret_key, &token).await?;
    let usage_info = match max_uses {
        Some(uses) => format!(" (max_uses: {})", uses),
        None => String::new(),
    };
    let note_info = match &claims.note {
        Some(note) => format!(" (note: \"{}\")", note),
        None => String::new(),
    };
    info!(
        "Download URL generated for path: {} [token_id: {}]{}{}",
        file_path.display(),
        claims.id,
        usage_info,
        note_info
    );

    Ok(share_url(config, &token, view))
}

pub async fn verify_token_and_get_claims(secret_key: &str, token: &str) -> Result<TokenClaims> {
    let parsed_token = decrypt_token(secret_key, token)?;

    // Extract claims
    let path =
        str_claim(&parsed_token, "path").ok_or_else(|| anyhow!("Missing or invalid path claim"))?;

    let id =
        str_claim(&parsed_token, "id").ok_or_else(|| anyhow!("Missing or invalid id claim"))?;

    let exp_str =
        str_claim(&parsed_token, "exp").ok_or_else(|| anyhow!("Missing or invalid exp claim"))?;

    let exp: Timestamp = exp_str
        .parse()
        .map_err(|e| anyhow!("Invalid expiration format: {}", e))?;

    let max_uses = str_claim(&parsed_token, "max_uses").and_then(|s| s.parse::<u32>().ok());

    let note = str_claim(&parsed_token, "note").map(|s| s.to_string());

    let source = match str_claim(&parsed_token, "source") {
        Some("tunnel") => TokenSource::Tunnel,
        _ => TokenSource::FileSystem,
    };

    Ok(TokenClaims {
        path: path.to_string(),
        exp,
        id: id.to_string(),
        max_uses,
        note,
        source,
    })
}

pub async fn verify_admin_token(config: &Config, token: &str) -> Result<bool> {
    let parsed_token =
        decrypt_token(&config.secret_key, token).map_err(|_| anyhow!("Invalid token"))?;

    let user = str_claim(&parsed_token, "user").ok_or_else(|| anyhow!("Missing user claim"))?;

    Ok(user == "admin")
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed_hash) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .is_ok(),
        Err(_) => false,
    }
}

/// Generate a token for a tunnel-shared file
pub async fn generate_tunnel_token(
    config: &Config,
    file_id: String,
    file_name: String,
    file_size: u64,
    expires_in_seconds: u64,
) -> Result<String> {
    let now = Timestamp::now();
    let exp = expiry_after(now, expires_in_seconds)?;

    let claims = TokenClaims {
        path: file_name.clone(),
        exp,
        id: file_id.clone(),
        max_uses: None,
        note: Some(format!("Tunnel transfer: {} bytes", file_size)),
        source: TokenSource::Tunnel,
    };

    let note = claims.note.clone().unwrap_or_default();
    let token = encrypt_token(
        &config.secret_key,
        claims.exp,
        &[
            ("path", &claims.path),
            ("id", &claims.id),
            ("note", &note),
            ("source", "tunnel"),
        ],
    )?;

    info!(
        "Download URL generated for tunnel file: {} [token_id: {}] (note: \"{}\")",
        file_name,
        claims.id,
        claims.note.unwrap_or_default()
    );

    Ok(token)
}

/// Generate a URL for a tunnel-shared file
pub async fn generate_tunnel_url(
    config: &Config,
    file_id: String,
    file_name: String,
    file_size: u64,
    expires_in_seconds: u64,
) -> Result<String> {
    let token =
        generate_tunnel_token(config, file_id, file_name, file_size, expires_in_seconds).await?;

    Ok(share_url(config, &token, false))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Generated with rusty_paseto 0.10.1 before the switch to pasetors, to prove that
    // existing config keys and issued tokens still work.
    const LEGACY_KEY: &str = "k4.local.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    const LEGACY_FILE_TOKEN: &str = "v4.local.lAby3QVxW9wLpLIrkme1mjiR8AIFftJiCtLJBw08ReKpKb3ImPHM_ZT2zN5aBr5yejVyZSWQuysEW7f17Sb69O3Z5h7CG-HCggblkpwaHtJs2dy33_vGjVdsFlDP00BoKB3zQqTNVjF0YImW53oQSLnAoOIjaqUPsHDBoe_SN5t0uDUkEN227BR_OxmHdiu5qar2BVXie4uPv_qJKy0mcQ2JtMh6m5uOIkaUmI_pl9Nl1h90OyLSv869l9_6Z8IqtsjVro-hwZaElhefch49t6weo1--kJ3-N7JOnvfnSKaJtsQqXnFulbksxuBPhgNYFNcZHgIBBrtNpARrk7HyPI8eQx1ddfgxG0grqg63YhtQBKztSCXyM7hj2nBYyw";
    const LEGACY_ADMIN_TOKEN: &str = "v4.local.TPLLNoVkDYCJHCMpyDfN9y1bsVS3yI6SccbxhIeXm_fLOuIyLkSlj-IEY6PVqzKWDG0MvT12Yrrv0Qm0zm_8OKOCDK3Ny0n2iupYtpNUsVR52CipsngJ5njn5UeL5hC8AHrTePQbjUBItDB3BwFbVxPaY0XEEsp0KbNz6bZ6zc3dSNPZYs6soqZHQITUzbDXF0c9AV4l31jWuphHwYV3makbmzz1yb6V0XuqcKQBkNZnCkgKNw";
    const LEGACY_EXPIRED_TOKEN: &str = "v4.local.63_V5JufvnDYDPYlpc8qM7cHPSld2t-O6Efb-nGAsDOgIUeTx4rR6M7JSj4dKQ33gawpmzl765I64bttDGPIeEEPUqSGy7qs7R4bTNDEBMUUUCiEj4FELE7uedpKM9e4FcJzwM2SGeJWQqwlioZorkvYekhe2wZkndRcABE3-Z9KwTmULLsOsPl01yCF2STffyehypzI9gYCzv6uqNHGCMauo8Uo1TcE_3txu4-6WAImQy7OUHq7Voe1YnxlHlJWeQ-L6ArkIO4aAx6O7gJlKV1umxxZcqifYap7dK_WRpBXi1NeXJwP87eFifgYEXhw";

    pub(crate) fn test_config(secret_key: &str) -> Config {
        Config {
            base_url: "http://localhost:3000".to_string(),
            port: 3000,
            secret_key: secret_key.to_string(),
            admin: None,
            remove_kofi: false,
            tls_port: None,
            cert_path: None,
            cert_key_path: None,
            use_letsencrypt_cert: false,
            lets_encrypt: None,
        }
    }

    #[tokio::test]
    async fn legacy_file_token_still_verifies() {
        let claims = verify_token_and_get_claims(LEGACY_KEY, LEGACY_FILE_TOKEN)
            .await
            .expect("legacy token should verify");
        assert_eq!(claims.path, "/srv/files/report.pdf");
        assert_eq!(claims.id, "0123456789abcdef");
        assert_eq!(claims.max_uses, Some(3));
        assert_eq!(claims.note.as_deref(), Some("for dana"));
        assert_eq!(claims.source, TokenSource::FileSystem);
        assert_eq!(
            claims.exp,
            "2099-01-01T00:00:00.123456789Z"
                .parse::<Timestamp>()
                .unwrap()
        );
    }

    #[tokio::test]
    async fn legacy_admin_token_still_verifies() {
        let config = test_config(LEGACY_KEY);
        assert!(verify_admin_token(&config, LEGACY_ADMIN_TOKEN)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn expired_token_is_rejected() {
        assert!(
            verify_token_and_get_claims(LEGACY_KEY, LEGACY_EXPIRED_TOKEN)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn token_from_another_key_is_rejected() {
        let other_key = generate_secret_key().unwrap();
        assert!(verify_token_and_get_claims(&other_key, LEGACY_FILE_TOKEN)
            .await
            .is_err());
        assert!(
            verify_admin_token(&test_config(&other_key), LEGACY_ADMIN_TOKEN)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn tampered_token_is_rejected() {
        // Flip one character in the middle of the encrypted payload
        let mid = LEGACY_FILE_TOKEN.len() / 2;
        let mut tampered = LEGACY_FILE_TOKEN.to_string();
        let replacement = if &tampered[mid..=mid] == "A" {
            "B"
        } else {
            "A"
        };
        tampered.replace_range(mid..=mid, replacement);
        assert!(verify_token_and_get_claims(LEGACY_KEY, &tampered)
            .await
            .is_err());
    }

    #[test]
    fn generated_key_is_v4_local_paserk() {
        let key = generate_secret_key().unwrap();
        assert!(key.starts_with("k4.local."));
        assert!(parse_secret_key(&key).is_ok());
        assert_ne!(key, generate_secret_key().unwrap());
    }

    #[tokio::test]
    async fn new_file_token_round_trips() {
        let key = generate_secret_key().unwrap();
        let config = test_config(&key);
        let file = tempfile::NamedTempFile::new().unwrap();

        let token = generate_token_with_options(
            &config,
            file.path(),
            3600,
            Some(5),
            Some("hello".to_string()),
        )
        .await
        .unwrap();
        assert!(token.starts_with("v4.local."));

        let claims = verify_token_and_get_claims(&key, &token).await.unwrap();
        assert_eq!(claims.path, file.path().to_string_lossy());
        assert_eq!(claims.id.len(), 16);
        assert_eq!(claims.max_uses, Some(5));
        assert_eq!(claims.note.as_deref(), Some("hello"));
        assert_eq!(claims.source, TokenSource::FileSystem);

        let plain = generate_token(&config, file.path(), 3600).await.unwrap();
        let claims = verify_token_and_get_claims(&key, &plain).await.unwrap();
        assert_eq!(claims.max_uses, None);
        assert_eq!(claims.note, None);
    }

    #[tokio::test]
    async fn new_tunnel_token_round_trips() {
        let key = generate_secret_key().unwrap();
        let config = test_config(&key);
        let token = generate_tunnel_token(&config, "abc".into(), "a.txt".into(), 42, 60)
            .await
            .unwrap();
        let claims = verify_token_and_get_claims(&key, &token).await.unwrap();
        assert_eq!(claims.path, "a.txt");
        assert_eq!(claims.id, "abc");
        assert_eq!(claims.source, TokenSource::Tunnel);
        assert_eq!(claims.note.as_deref(), Some("Tunnel transfer: 42 bytes"));
    }

    #[tokio::test]
    async fn new_admin_token_round_trips() {
        let key = generate_secret_key().unwrap();
        let config = test_config(&key);
        let exp = Timestamp::now() + SignedDuration::from_hours(1);
        let admin = encrypt_token(&key, exp, &[("user", "admin")]).unwrap();
        assert!(verify_admin_token(&config, &admin).await.unwrap());
        let other = encrypt_token(&key, exp, &[("user", "someone")]).unwrap();
        assert!(!verify_admin_token(&config, &other).await.unwrap());
    }

    /// Encrypt a file token with the given key, letting the test change its claims first
    fn encrypt_file_token_with(secret_key: &str, edit: impl FnOnce(&mut Claims)) -> String {
        let key = parse_secret_key(secret_key).unwrap();
        let mut claims = Claims::new().unwrap();
        for (name, value) in [
            ("path", "/srv/files/report.pdf"),
            ("id", "0011223344556677"),
            ("source", "filesystem"),
        ] {
            claims.add_additional(name, value).unwrap();
        }
        edit(&mut claims);
        local::encrypt(&key, &claims, None, None).unwrap()
    }

    /// RFC 3339 time `offset` from now, for setting time claims in tests
    fn time_from_now(offset: SignedDuration) -> String {
        (Timestamp::now() + offset).to_string()
    }

    #[tokio::test]
    async fn unedited_test_token_verifies() {
        // Guards the rejection tests below: they must fail because of their edit alone
        let key = generate_secret_key().unwrap();
        let token = encrypt_file_token_with(&key, |_| {});
        assert!(verify_token_and_get_claims(&key, &token).await.is_ok());
    }

    #[tokio::test]
    async fn new_expired_file_token_is_rejected() {
        let key = generate_secret_key().unwrap();
        let exp = Timestamp::now() - SignedDuration::from_mins(1);
        let token = encrypt_token(
            &key,
            exp,
            &[
                ("path", "/srv/files/report.pdf"),
                ("id", "0011223344556677"),
            ],
        )
        .unwrap();
        assert!(verify_token_and_get_claims(&key, &token).await.is_err());
    }

    #[tokio::test]
    async fn new_expired_admin_token_is_rejected() {
        let key = generate_secret_key().unwrap();
        let exp = Timestamp::now() - SignedDuration::from_mins(1);
        let token = encrypt_token(&key, exp, &[("user", "admin")]).unwrap();
        assert!(verify_admin_token(&test_config(&key), &token)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn token_without_expiry_is_rejected() {
        let key = generate_secret_key().unwrap();
        let token = encrypt_file_token_with(&key, |claims| claims.non_expiring());
        assert!(verify_token_and_get_claims(&key, &token).await.is_err());
    }

    #[tokio::test]
    async fn token_not_valid_yet_is_rejected() {
        let key = generate_secret_key().unwrap();
        let token = encrypt_file_token_with(&key, |claims| {
            claims
                .not_before(&time_from_now(SignedDuration::from_hours(1)))
                .unwrap()
        });
        assert!(verify_token_and_get_claims(&key, &token).await.is_err());
    }

    #[tokio::test]
    async fn token_issued_in_the_future_is_rejected() {
        let key = generate_secret_key().unwrap();
        let token = encrypt_file_token_with(&key, |claims| {
            claims
                .issued_at(&time_from_now(SignedDuration::from_hours(1)))
                .unwrap()
        });
        assert!(verify_token_and_get_claims(&key, &token).await.is_err());
    }

    #[test]
    fn expiry_too_far_away_is_an_error_not_a_panic() {
        let now = Timestamp::now();
        assert!(expiry_after(now, 3600).is_ok());
        assert!(expiry_after(now, u64::MAX).is_err());
        assert!(expiry_after(now, i64::MAX as u64).is_err());
    }
}
