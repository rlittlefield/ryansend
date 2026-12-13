use anyhow::{anyhow, Result};
use base64::{engine::general_purpose, Engine as _};
use instant_acme::{
    Account, AccountCredentials, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus,
};
use log::{debug, error, info, warn};

use rustls::{
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    ServerConfig,
};
use rustls_pki_types::pem::PemObject;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use crate::config::Config;

/// Storage for ACME challenge tokens
pub type ChallengeStore = Arc<Mutex<HashMap<String, String>>>;

/// Certificate and private key pair
#[derive(Debug)]
pub struct TlsCertificate {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub private_key: PrivateKeyDer<'static>,
}

impl TlsCertificate {
    /// Create a rustls ServerConfig from this certificate
    pub fn into_server_config(self) -> Result<ServerConfig> {
        let provider = Arc::new(crypto_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("Failed to set TLS protocol versions: {}", e))?
            .with_no_client_auth()
            .with_single_cert(self.cert_chain, self.private_key)
            .map_err(|e| anyhow!("Failed to create TLS server config: {}", e))?;

        Ok(config)
    }
}

/// Key exchange groups for every TLS connection, inbound and outbound, in order of preference.
/// The X25519MLKEM768 hybrid comes first so connections stay confidential against a future
/// quantum attacker whenever the peer supports it. The classical groups remain as a fallback for
/// peers that don't, and TLS 1.3's signed handshake stops an attacker forcing that fallback.
const KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
    rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    rustls::crypto::aws_lc_rs::kx_group::X25519,
    rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
];

/// The crypto provider used process-wide: aws-lc-rs with [`KX_GROUPS`]
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::CryptoProvider {
        kx_groups: KX_GROUPS.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    }
}

/// Install [`crypto_provider`] as the process default. reqwest, instant-acme (through
/// hyper-rustls) and our TLS server all build their configs from it. Call before any TLS use.
pub fn install_crypto_provider() {
    if crypto_provider().install_default().is_err() {
        warn!(
            "A rustls crypto provider was already installed, post-quantum preference not applied"
        );
    }
}

/// Signature algorithm for certificate keys. NSA's December 2026 advisory excludes P-256.
/// instant-acme 0.8.6 and rcgen 0.14.11 generate P-384 keys, and this is what we check
/// stored keys against.
const CERT_KEY_ALG: &rcgen::SignatureAlgorithm = &rcgen::PKCS_ECDSA_P384_SHA384;

/// Whether the stored Let's Encrypt key is an older type (P-256) and should be replaced now
/// rather than at the next scheduled renewal
pub fn stored_key_needs_upgrade(config: &Config) -> bool {
    if !config.use_letsencrypt_cert {
        return false;
    }
    let Some(key_b64) = config.lets_encrypt.as_ref().and_then(|le| le.key.as_ref()) else {
        return false;
    };
    let Some(key_pem) = general_purpose::STANDARD
        .decode(key_b64)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
    else {
        return false;
    };
    match rcgen::KeyPair::from_pem(&key_pem) {
        Ok(key) => !key.is_compatible(CERT_KEY_ALG),
        Err(_) => false,
    }
}

/// Generate a self-signed certificate for testing/development
pub fn generate_self_signed_cert(domain: &str) -> Result<(String, String)> {
    // Use the simple generation function from rcgen 0.14
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![domain.to_string()])?;

    let cert_pem = cert.pem();
    let key_pem = signing_key.serialize_pem();

    info!("Generated self-signed certificate for domain: {}", domain);
    Ok((cert_pem, key_pem))
}

/// Parse PEM certificate and key into rustls types
pub fn parse_cert_and_key(cert_pem: &str, key_pem: &str) -> Result<TlsCertificate> {
    // Parse certificate chain using new rustls-pki-types API
    let cert_chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("Failed to parse certificate: {}", e))?;

    if cert_chain.is_empty() {
        return Err(anyhow!("No certificates found in PEM data"));
    }

    // Parse private key using new rustls-pki-types API
    let private_key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| anyhow!("Failed to parse private key: {}", e))?;

    Ok(TlsCertificate {
        cert_chain,
        private_key,
    })
}

/// Load certificate from config (supports both Let's Encrypt and file-based certs)
pub async fn load_cert_from_config(config: &Config) -> Result<Option<TlsCertificate>> {
    if config.use_letsencrypt_cert {
        // Load from Let's Encrypt config
        if let Some(le_config) = &config.lets_encrypt {
            if let (Some(cert_b64), Some(key_b64)) = (&le_config.cert, &le_config.key) {
                // Decode base64
                let cert_pem =
                    String::from_utf8(general_purpose::STANDARD.decode(cert_b64).map_err(
                        |e| anyhow!("Failed to decode Let's Encrypt certificate: {}", e),
                    )?)?;

                let key_pem =
                    String::from_utf8(general_purpose::STANDARD.decode(key_b64).map_err(|e| {
                        anyhow!("Failed to decode Let's Encrypt private key: {}", e)
                    })?)?;

                let tls_cert = parse_cert_and_key(&cert_pem, &key_pem)?;
                debug!("Loaded TLS certificate from Let's Encrypt config");
                return Ok(Some(tls_cert));
            }
        }
        debug!("use_letsencrypt_cert is true but no Let's Encrypt certificate found in config");
        return Ok(None);
    }

    // Load from file paths
    let cert_path = config.cert_path.as_deref().unwrap_or("cert.pem");
    let key_path = config.cert_key_path.as_deref().unwrap_or("key.pem");

    // Check if files exist
    if !tokio::fs::try_exists(cert_path).await.unwrap_or(false) {
        debug!("Certificate file not found at: {}", cert_path);
        return Ok(None);
    }
    if !tokio::fs::try_exists(key_path).await.unwrap_or(false) {
        debug!("Key file not found at: {}", key_path);
        return Ok(None);
    }

    // Read certificate and key from files
    let cert_pem = tokio::fs::read_to_string(cert_path)
        .await
        .map_err(|e| anyhow!("Failed to read certificate file {}: {}", cert_path, e))?;

    let key_pem = tokio::fs::read_to_string(key_path)
        .await
        .map_err(|e| anyhow!("Failed to read key file {}: {}", key_path, e))?;

    let tls_cert = parse_cert_and_key(&cert_pem, &key_pem)?;
    info!("Loaded TLS certificate from file: {}", cert_path);
    Ok(Some(tls_cert))
}

/// Save certificate to config (base64 encoded)
pub async fn save_cert_to_config(
    config: &mut Config,
    cert_pem: &str,
    key_pem: &str,
    expiry: jiff::Timestamp,
) -> Result<()> {
    // Encode to base64
    let cert_b64 = general_purpose::STANDARD.encode(cert_pem.as_bytes());
    let key_b64 = general_purpose::STANDARD.encode(key_pem.as_bytes());

    // Update or create Let's Encrypt config
    if let Some(le_config) = &mut config.lets_encrypt {
        le_config.cert = Some(cert_b64);
        le_config.key = Some(key_b64);
        le_config.expiry = Some(expiry.to_string());
    } else {
        config.lets_encrypt = Some(crate::config::LetsEncryptConfig {
            cert: Some(cert_b64),
            key: Some(key_b64),
            expiry: Some(expiry.to_string()),
            acme_email: config
                .lets_encrypt
                .as_ref()
                .and_then(|le| le.acme_email.clone()),
        });
    }

    Ok(())
}

/// A certificate chain and private key as PEM, with the expiry we track for renewal
pub type IssuedCert = (String, String, jiff::Timestamp);

/// What to do with the TLS certificate after asking Let's Encrypt for a new one
#[derive(Debug)]
pub enum CertOutcome {
    /// Use this certificate in place of the current one. self_signed is true when Let's Encrypt
    /// failed and there was no valid certificate to keep.
    Replace {
        cert_pem: String,
        key_pem: String,
        expiry: jiff::Timestamp,
        self_signed: bool,
    },
    /// Keep the current certificate, which is still valid. reason says why nothing replaced it.
    KeepExisting { reason: String },
}

/// Checks certificates the way TLS clients will: against this system's trusted roots
pub fn system_cert_verifier() -> Result<Arc<dyn ServerCertVerifier>> {
    let verifier = rustls_platform_verifier::Verifier::new(Arc::new(crypto_provider()))
        .map_err(|e| anyhow!("Failed to load the system's trusted roots: {}", e))?;
    Ok(Arc::new(verifier))
}

/// A certificate is valid when clients would accept it for domain right now: it chains to a
/// trusted root, names the domain, hasn't expired, and the private key matches it.
pub fn certificate_is_valid(
    tls: &TlsCertificate,
    domain: &str,
    verifier: &dyn ServerCertVerifier,
) -> std::result::Result<(), String> {
    let (end_entity, intermediates) = tls
        .cert_chain
        .split_first()
        .ok_or("the certificate chain is empty")?;
    let server_name = ServerName::try_from(domain.to_string())
        .map_err(|e| format!("{} is not a valid server name: {}", domain, e))?;
    verifier
        .verify_server_cert(
            end_entity,
            intermediates,
            &server_name,
            &[],
            UnixTime::now(),
        )
        .map_err(|e| format!("clients would reject it: {}", e))?;
    TlsCertificate {
        cert_chain: tls.cert_chain.clone(),
        private_key: tls.private_key.clone_key(),
    }
    .into_server_config()
    .map_err(|e| format!("the private key doesn't fit it: {}", e))?;
    Ok(())
}

/// Whether the certificate the server uses now (Let's Encrypt or from files) is valid
async fn active_certificate_is_valid(
    config: &Config,
    domain: &str,
    verifier: Option<&dyn ServerCertVerifier>,
) -> std::result::Result<(), String> {
    let tls = load_cert_from_config(config)
        .await
        .map_err(|e| format!("the current certificate can't be loaded: {}", e))?
        .ok_or("there is no current certificate")?;
    match verifier {
        Some(verifier) => certificate_is_valid(&tls, domain, verifier),
        // Without trusted roots we can't tell, so treat it as valid and never drop it
        None => Ok(()),
    }
}

#[derive(Debug, PartialEq)]
enum CertDecision {
    UseIssued,
    Keep(String),
    SelfSigned(String),
}

/// The rule: a valid current certificate is only replaced by a new certificate that is valid too.
/// With no valid current certificate, use whatever Let's Encrypt issued, else a self-signed one.
fn decide_certificate(
    existing: std::result::Result<(), String>,
    attempt: &Result<IssuedCert>,
    new_is_valid: impl FnOnce(&IssuedCert) -> std::result::Result<(), String>,
) -> CertDecision {
    match (existing, attempt) {
        (Ok(()), Ok(issued)) => match new_is_valid(issued) {
            Ok(()) => CertDecision::UseIssued,
            Err(reason) => {
                CertDecision::Keep(format!("the new certificate isn't valid: {}", reason))
            }
        },
        (Ok(()), Err(e)) => CertDecision::Keep(format!("Let's Encrypt failed: {}", e)),
        (Err(_), Ok(_)) => CertDecision::UseIssued,
        (Err(current), Err(e)) => {
            CertDecision::SelfSigned(format!("Let's Encrypt failed ({}) and {}", e, current))
        }
    }
}

/// Ask Let's Encrypt for a certificate and decide whether it replaces the current one.
/// Never trades a valid certificate for an invalid or self-signed one.
pub async fn obtain_certificate(
    config: &Config,
    domain: &str,
    challenge_store: ChallengeStore,
    use_staging: bool,
    contact_email: &str,
    acme_account_file: &str,
) -> Result<CertOutcome> {
    let verifier = match system_cert_verifier() {
        Ok(v) => Some(v),
        Err(e) => {
            warn!(
                "⚠️  {}. Certificates can't be checked, so a current one is always kept",
                e
            );
            None
        }
    };
    obtain_certificate_with(
        config,
        domain,
        challenge_store,
        use_staging,
        contact_email,
        acme_account_file,
        verifier.as_deref(),
    )
    .await
}

async fn obtain_certificate_with(
    config: &Config,
    domain: &str,
    challenge_store: ChallengeStore,
    use_staging: bool,
    contact_email: &str,
    acme_account_file: &str,
    verifier: Option<&dyn ServerCertVerifier>,
) -> Result<CertOutcome> {
    let existing = active_certificate_is_valid(config, domain, verifier).await;
    match &existing {
        Ok(()) => {
            info!("🔒 The current certificate is valid, and is kept unless the new one is too")
        }
        Err(reason) => info!("No valid current certificate: {}", reason),
    }

    let attempt = request_letsencrypt_cert(
        domain,
        challenge_store,
        use_staging,
        contact_email,
        acme_account_file,
    )
    .await;

    let decision = decide_certificate(existing, &attempt, |(cert_pem, key_pem, _)| {
        let verifier = verifier.ok_or("this system's trusted roots couldn't be loaded")?;
        let tls = parse_cert_and_key(cert_pem, key_pem).map_err(|e| e.to_string())?;
        certificate_is_valid(&tls, domain, verifier)
    });

    match decision {
        CertDecision::UseIssued => {
            let (cert_pem, key_pem, expiry) = attempt?;
            Ok(CertOutcome::Replace {
                cert_pem,
                key_pem,
                expiry,
                self_signed: false,
            })
        }
        CertDecision::Keep(reason) => {
            warn!("⚠️  Keeping the current certificate: {}", reason);
            Ok(CertOutcome::KeepExisting { reason })
        }
        CertDecision::SelfSigned(reason) => {
            warn!("⚠️  Falling back to a self-signed certificate: {}", reason);
            info!("📝 Self-signed certificates are only for development/testing");
            let (cert_pem, key_pem) = generate_self_signed_cert(domain)?;
            let expiry = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(365 * 24);
            Ok(CertOutcome::Replace {
                cert_pem,
                key_pem,
                expiry,
                self_signed: true,
            })
        }
    }
}

/// Load or create an ACME account
async fn get_or_create_account(
    acme_account_file: &str,
    contact_email: &str,
    use_staging: bool,
) -> Result<Account> {
    let directory_url = if use_staging {
        LetsEncrypt::Staging.url()
    } else {
        LetsEncrypt::Production.url()
    };

    // Try to load existing account credentials
    if let Ok(account_data) = tokio::fs::read_to_string(acme_account_file).await {
        if let Ok(credentials) = serde_json::from_str::<AccountCredentials>(&account_data) {
            info!("📂 Found existing ACME account credentials");
            info!("🔄 Loading account from: {}", acme_account_file);
            let account = Account::builder()
                .map_err(|e| anyhow!("Failed to create account builder: {}", e))?
                .from_credentials(credentials)
                .await?;
            info!("✅ Successfully loaded existing ACME account");
            return Ok(account);
        } else {
            warn!("⚠️  Found account file but couldn't parse credentials, will create new account");
        }
    } else {
        info!("📝 No existing ACME account found");
    }

    // Create new account
    info!("🆕 Creating new ACME account...");
    info!("   Email: {}", contact_email);
    info!(
        "   Directory: {}",
        if use_staging { "Staging" } else { "Production" }
    );
    let (account, credentials) = Account::builder()
        .map_err(|e| anyhow!("Failed to create account builder: {}", e))?
        .create(
            &NewAccount {
                contact: &[&format!("mailto:{}", contact_email)],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory_url.to_string(),
            None,
        )
        .await?;

    // Save account credentials for future use
    info!("💾 Saving account credentials...");
    let credentials_json = serde_json::to_string_pretty(&credentials)?;
    tokio::fs::write(acme_account_file, credentials_json).await?;
    info!("✅ ACME account created and saved to {}", acme_account_file);
    info!("📌 This account will be reused for future certificate requests");

    Ok(account)
}

/// Request certificate from Let's Encrypt using ACME protocol
///
/// This function:
/// 1. Creates or loads an ACME account
/// 2. Creates a new certificate order
/// 3. Handles HTTP-01 challenges
/// 4. Generates and submits a CSR
/// 5. Retrieves the issued certificate
///
/// # Arguments
/// * `domain` - The domain name to get a certificate for
/// * `challenge_store` - Storage for HTTP-01 challenge tokens
/// * `use_staging` - Use Let's Encrypt staging environment (for testing)
/// * `contact_email` - Contact email for the ACME account
/// * `acme_account_file` - Path to store ACME account credentials
pub async fn request_letsencrypt_cert(
    domain: &str,
    challenge_store: ChallengeStore,
    use_staging: bool,
    contact_email: &str,
    acme_account_file: &str,
) -> Result<(String, String, jiff::Timestamp)> {
    info!("═══════════════════════════════════════════════════════════════");
    info!("🔐 Starting Let's Encrypt ACME Certificate Request");
    info!("═══════════════════════════════════════════════════════════════");
    info!("📋 Domain: {}", domain);
    info!("📧 Contact Email: {}", contact_email);
    info!(
        "🌍 Environment: {}",
        if use_staging {
            "Staging (Testing)"
        } else {
            "Production"
        }
    );
    info!("📂 Account File: {}", acme_account_file);

    // Validate domain (no localhost or local TLDs for real certificates)
    if !use_staging && (domain.contains("localhost") || domain.ends_with(".local")) {
        warn!("⚠️  Cannot request production certificate for localhost/local domain");
        return Err(anyhow!(
            "Let's Encrypt can't issue a certificate for localhost or .local domain {}",
            domain
        ));
    }

    // Step 1: Get or create ACME account
    info!("───────────────────────────────────────────────────────────────");
    info!("Step 1/8: Creating or loading ACME account...");
    let account = match get_or_create_account(acme_account_file, contact_email, use_staging).await {
        Ok(acc) => {
            info!("✅ ACME account ready");
            acc
        }
        Err(e) => {
            error!("❌ Failed to get/create ACME account: {}", e);
            return Err(anyhow!("Failed to get or create ACME account: {}", e));
        }
    };

    // Step 2: Create a new order
    info!("───────────────────────────────────────────────────────────────");
    info!("Step 2/8: Creating certificate order...");
    let identifiers = vec![Identifier::Dns(domain.to_string())];
    let order_request = NewOrder::new(&identifiers);
    let mut order = account.new_order(&order_request).await?;

    info!("✅ Certificate order created for domain: {}", domain);

    // Step 3: Get authorizations and handle challenges
    info!("───────────────────────────────────────────────────────────────");
    info!("Step 3/8: Processing domain authorization challenges...");
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authz = result?;

        match authz.status {
            instant_acme::AuthorizationStatus::Valid => {
                info!("✓ Authorization already valid, skipping");
                continue;
            }
            instant_acme::AuthorizationStatus::Pending => {
                info!("⏳ Processing pending authorization");
            }
            instant_acme::AuthorizationStatus::Invalid => {
                error!("❌ Authorization is invalid");
                return Err(anyhow!("Authorization is invalid"));
            }
            _ => {
                warn!("Unexpected authorization status: {:?}", authz.status);
            }
        }

        // Find HTTP-01 challenge
        let mut challenge = authz
            .challenge(ChallengeType::Http01)
            .ok_or_else(|| anyhow!("No HTTP-01 challenge found"))?;

        // Get the challenge token and key authorization
        let token = challenge.token.to_string();
        let key_auth = challenge.key_authorization();

        info!("🔑 Setting up HTTP-01 challenge");
        info!("   Token: {}", token);
        debug!("   Key Authorization: {}", key_auth.as_str());

        // Store the challenge for the HTTP server to serve
        {
            let mut store = challenge_store.lock().await;
            store.insert(token.clone(), key_auth.as_str().to_string());
        }

        // Notify Let's Encrypt that we're ready
        info!("📤 Notifying Let's Encrypt that challenge is ready...");
        challenge.set_ready().await?;
        info!("✅ Challenge ready notification sent");
        info!("⏳ Waiting for Let's Encrypt to validate challenge (checking every 2 seconds)...");
    }

    // Step 5: Wait for order to be ready
    info!("───────────────────────────────────────────────────────────────");
    info!("Step 5/8: Waiting for order to be ready...");
    let status = order
        .poll_ready(&instant_acme::RetryPolicy::default())
        .await?;

    if status != OrderStatus::Ready {
        error!("❌ Order did not become ready: {:?}", status);
        return Err(anyhow!("Order did not become ready: {:?}", status));
    }

    info!("✅ Order is ready!");

    // Step 6: Finalize the order (instant-acme generates a P-384 private key and the CSR)
    info!("───────────────────────────────────────────────────────────────");
    info!("Step 6/8: Generating CSR and finalizing order...");
    let private_key_pem = order.finalize().await?;
    info!("✅ Order finalized, private key generated");

    // Step 7: Poll for certificate
    info!("───────────────────────────────────────────────────────────────");
    info!("Step 7/8: Waiting for certificate issuance...");
    let cert_chain_pem = order
        .poll_certificate(&instant_acme::RetryPolicy::default())
        .await?;
    info!("✅ Certificate issued!");

    // Step 8: Parse expiry from certificate
    info!("───────────────────────────────────────────────────────────────");
    info!("Step 8/8: Certificate obtained successfully!");
    let expiry = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(90 * 24); // Let's Encrypt certs valid for 90 days

    info!("═══════════════════════════════════════════════════════════════");
    info!("✅ Let's Encrypt Certificate Request Complete!");
    info!("═══════════════════════════════════════════════════════════════");
    info!("📜 Domain: {}", domain);
    info!("📅 Expiry: {}", expiry);
    info!("🔄 Will auto-renew 30 days before expiry");
    Ok((cert_chain_pem, private_key_pem, expiry))
}

/// HTTP-01 challenge handler for serving ACME challenge tokens
pub async fn serve_acme_challenge(token: &str, challenge_store: ChallengeStore) -> Result<String> {
    let store = challenge_store.lock().await;

    if let Some(challenge_response) = store.get(token) {
        debug!("Serving ACME challenge for token: {}", token);
        Ok(challenge_response.clone())
    } else {
        warn!("ACME challenge token not found: {}", token);
        Err(anyhow!("Challenge token not found"))
    }
}

/// Start the certificate renewal background task
pub fn start_renewal_task(
    config: Config,
    challenge_store: ChallengeStore,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(certificate_renewal_task(config, challenge_store))
}

/// Background task to check and renew certificates
pub async fn certificate_renewal_task(mut config: Config, challenge_store: ChallengeStore) {
    info!("Starting certificate renewal background task");

    let mut interval = tokio::time::interval(Duration::from_secs(12 * 60 * 60)); // Check every 12 hours

    loop {
        // Check certificate status (first iteration runs immediately, subsequent ones wait for interval)
        let key_upgrade = stored_key_needs_upgrade(&config);
        if key_upgrade {
            info!("Stored certificate key is not P-384, requesting a replacement");
        }
        if key_upgrade || config.is_cert_renewal_needed() {
            info!("Certificate renewal needed, initiating renewal process");

            if let Ok(domain) = config.get_domain() {
                // Use staging for localhost/development, production for real domains
                let use_staging = domain.contains("localhost") || domain.ends_with(".local");

                // Get contact email from config or use a default
                let contact_email = config
                    .lets_encrypt
                    .as_ref()
                    .and_then(|le| le.acme_email.as_deref())
                    .unwrap_or("admin@example.com");
                let acme_account_file = "data/acme_account.json";

                // Ensure data directory exists
                if let Err(e) = tokio::fs::create_dir_all("data").await {
                    error!("Failed to create data directory: {}", e);
                    interval.tick().await;
                    continue;
                }

                match obtain_certificate(
                    &config,
                    &domain,
                    challenge_store.clone(),
                    use_staging,
                    contact_email,
                    acme_account_file,
                )
                .await
                {
                    Ok(CertOutcome::KeepExisting { reason }) => {
                        warn!("Certificate not renewed: {}", reason);
                        warn!("Will retry on next check");
                    }
                    Ok(CertOutcome::Replace {
                        cert_pem,
                        key_pem,
                        expiry,
                        ..
                    }) => {
                        match save_cert_to_config(&mut config, &cert_pem, &key_pem, expiry).await {
                            Ok(()) => {
                                info!("Certificate renewed successfully");

                                // Save config to disk to persist the new expiry date
                                match crate::config::save_config(&config).await {
                                    Ok(()) => {
                                        info!("💾 Certificate expiry saved to config.yaml");
                                    }
                                    Err(e) => {
                                        error!("Failed to save config after renewal: {}", e);
                                    }
                                }

                                // TODO: Notify main application to reload certificate
                                // This could be done via a channel or by restarting the TLS listener
                            }
                            Err(e) => {
                                error!("Failed to save renewed certificate: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        error!("Failed to renew certificate: {}", e);
                        warn!("Will retry on next check");
                    }
                }
            } else {
                warn!("Cannot renew certificate: invalid domain in base_url");
            }
        } else {
            debug!("Certificate renewal not needed");
        }

        // Wait for next check interval
        interval.tick().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crypto_provider_prefers_hybrid_pq_kx() {
        let provider = crypto_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    /// Needs the internet: cargo test -- --ignored outbound_https_uses_hybrid_pq_kx
    #[tokio::test]
    #[ignore]
    async fn outbound_https_uses_hybrid_pq_kx() {
        install_crypto_provider();
        // Cloudflare's research endpoint reports the key exchange group it negotiated
        let trace = reqwest::Client::new()
            .get("https://pq.cloudflareresearch.com/cdn-cgi/trace")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            trace.lines().any(|l| l == "kex=X25519MLKEM768"),
            "unexpected trace: {trace}"
        );
    }

    #[test]
    fn test_self_signed_cert_is_p384() {
        let (_, key_pem) = generate_self_signed_cert("test.example.com").unwrap();
        let key = rcgen::KeyPair::from_pem(&key_pem).unwrap();
        assert!(key.is_compatible(CERT_KEY_ALG));
    }

    fn le_config_with_key(key_pem: &str) -> Config {
        Config {
            base_url: "https://example.com".to_string(),
            port: 3000,
            secret_key: "test-key".to_string(),
            admin: None,
            remove_kofi: false,
            tls_port: Some(443),
            cert_path: None,
            cert_key_path: None,
            use_letsencrypt_cert: true,
            lets_encrypt: Some(crate::config::LetsEncryptConfig {
                cert: None,
                key: Some(general_purpose::STANDARD.encode(key_pem)),
                expiry: None,
                acme_email: None,
            }),
        }
    }

    #[test]
    fn test_stored_key_needs_upgrade() {
        let p256 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        assert!(stored_key_needs_upgrade(&le_config_with_key(
            &p256.serialize_pem()
        )));

        let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        assert!(!stored_key_needs_upgrade(&le_config_with_key(
            &p384.serialize_pem()
        )));
    }

    #[test]
    fn test_generate_self_signed_cert() {
        let domain = "test.example.com";
        let result = generate_self_signed_cert(domain);

        assert!(result.is_ok());
        let (cert_pem, key_pem) = result.unwrap();

        // Verify PEM format
        assert!(cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(cert_pem.ends_with("-----END CERTIFICATE-----\n"));
        assert!(key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert!(key_pem.ends_with("-----END PRIVATE KEY-----\n"));

        // Verify we can parse the certificate
        let tls_cert = parse_cert_and_key(&cert_pem, &key_pem);
        assert!(tls_cert.is_ok());
    }

    #[test]
    fn test_parse_cert_and_key() {
        // Generate a test certificate
        let (cert_pem, key_pem) = generate_self_signed_cert("test.example.com").unwrap();

        let result = parse_cert_and_key(&cert_pem, &key_pem);
        assert!(result.is_ok());

        let tls_cert = result.unwrap();
        assert!(!tls_cert.cert_chain.is_empty());

        // Test that we can create a server config
        let server_config = tls_cert.into_server_config();
        assert!(server_config.is_ok());
    }

    #[tokio::test]
    async fn test_save_and_load_cert_config() {
        let mut config = Config {
            base_url: "https://example.com".to_string(),
            port: 3000,
            secret_key: "test-key".to_string(),
            admin: None,
            remove_kofi: false,
            tls_port: Some(3443),
            cert_path: None,
            cert_key_path: None,
            use_letsencrypt_cert: true,
            lets_encrypt: None,
        };

        // Generate test certificate
        let (cert_pem, key_pem) = generate_self_signed_cert("test.example.com").unwrap();

        // Set up Let's Encrypt config with test certificate
        config.lets_encrypt = Some(crate::config::LetsEncryptConfig {
            cert: Some(base64::engine::general_purpose::STANDARD.encode(cert_pem.as_bytes())),
            key: Some(base64::engine::general_purpose::STANDARD.encode(key_pem.as_bytes())),
            expiry: Some(jiff::Timestamp::now().to_string()),
            acme_email: None,
        });

        // Test loading (now async)
        let loaded_cert = load_cert_from_config(&config).await;
        assert!(loaded_cert.is_ok());
        assert!(loaded_cert.unwrap().is_some());
    }

    #[tokio::test]
    async fn test_acme_challenge_store() {
        let challenge_store: ChallengeStore = Arc::new(Mutex::new(HashMap::new()));
        let token = "test-token";
        let response = "test-response";

        // Store challenge
        {
            let mut store = challenge_store.lock().await;
            store.insert(token.to_string(), response.to_string());
        }

        // Serve challenge
        let result = serve_acme_challenge(token, challenge_store.clone()).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), response);

        // Test missing token
        let missing_result = serve_acme_challenge("missing-token", challenge_store).await;
        assert!(missing_result.is_err());
    }

    #[tokio::test]
    async fn test_certificate_renewal_detection() {
        use crate::config::Config;

        // Create a config with an expired certificate
        let (cert_pem, key_pem) = generate_self_signed_cert("test.example.com").unwrap();
        let expired_time = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24); // Already expired
        let near_expiry_time = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(24); // Expires in 24 hours

        let config_expired = Config {
            base_url: "https://test.example.com".to_string(),
            port: 3000,
            secret_key: "test-key".to_string(),
            admin: None,
            remove_kofi: false,
            tls_port: Some(3443),
            cert_path: None,
            cert_key_path: None,
            use_letsencrypt_cert: true,
            lets_encrypt: Some(crate::config::LetsEncryptConfig {
                cert: Some(base64::engine::general_purpose::STANDARD.encode(cert_pem.as_bytes())),
                key: Some(base64::engine::general_purpose::STANDARD.encode(key_pem.as_bytes())),
                expiry: Some(expired_time.to_string()),
                acme_email: None,
            }),
        };

        let mut config_near_expiry = config_expired.clone();
        if let Some(ref mut le_config) = config_near_expiry.lets_encrypt {
            le_config.expiry = Some(near_expiry_time.to_string());
        }

        // Test that expired certificate is detected as needing renewal
        assert!(config_expired.is_cert_renewal_needed());

        // Test that near-expiry certificate is detected as needing renewal
        assert!(config_near_expiry.is_cert_renewal_needed());

        // Verify that the config has TLS cert configured
        assert!(config_expired.has_tls_cert());
    }

    #[tokio::test]
    async fn test_letsencrypt_refuses_localhost_without_self_signed_fallback() {
        let challenge_store: ChallengeStore = Arc::new(Mutex::new(HashMap::new()));
        // Production mode can't issue for localhost, and must say so rather than
        // quietly returning a self-signed certificate
        let result = request_letsencrypt_cert(
            "localhost",
            challenge_store,
            false,
            "test@example.com",
            "/tmp/acme_test_account.json",
        )
        .await;
        assert!(result.is_err());
    }

    // A private CA standing in for Let's Encrypt, and a verifier that trusts only it
    struct TestCa {
        issuer: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
        verifier: Arc<dyn ServerCertVerifier>,
    }

    fn test_ca() -> TestCa {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "ryansend test CA");
        let issuer =
            rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate().unwrap())
                .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(crypto_provider()),
        )
        .build()
        .unwrap();
        TestCa { issuer, verifier }
    }

    /// A leaf for domain signed by the CA, as (cert PEM, key PEM)
    fn ca_signed_cert(ca: &TestCa, domain: &str, expired: bool) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        let cert = params.signed_by(&key, &ca.issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn validity(
        ca: &TestCa,
        cert_pem: &str,
        key_pem: &str,
        domain: &str,
    ) -> std::result::Result<(), String> {
        let tls = parse_cert_and_key(cert_pem, key_pem).unwrap();
        certificate_is_valid(&tls, domain, ca.verifier.as_ref())
    }

    #[test]
    fn test_certificate_is_valid_accepts_a_trusted_current_cert() {
        let ca = test_ca();
        let (cert, key) = ca_signed_cert(&ca, "files.example.com", false);
        assert_eq!(validity(&ca, &cert, &key, "files.example.com"), Ok(()));
    }

    #[test]
    fn test_certificate_is_valid_rejects_bad_certs() {
        let ca = test_ca();
        let domain = "files.example.com";

        let (self_signed, self_signed_key) = generate_self_signed_cert(domain).unwrap();
        assert!(validity(&ca, &self_signed, &self_signed_key, domain).is_err());

        let (other, other_key) = ca_signed_cert(&ca, "other.example.com", false);
        assert!(validity(&ca, &other, &other_key, domain).is_err());

        let (expired, expired_key) = ca_signed_cert(&ca, domain, true);
        assert!(validity(&ca, &expired, &expired_key, domain).is_err());

        let (cert, _) = ca_signed_cert(&ca, domain, false);
        let wrong_key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        assert!(validity(&ca, &cert, &wrong_key, domain).is_err());
    }

    #[test]
    fn test_decide_certificate_never_drops_a_valid_cert() {
        let issued =
            || -> Result<IssuedCert> { Ok(("cert".into(), "key".into(), jiff::Timestamp::now())) };
        let failed = || -> Result<IssuedCert> { Err(anyhow!("ACME failed")) };
        let valid = |_: &IssuedCert| Ok(());
        let invalid = |_: &IssuedCert| Err("untrusted".to_string());
        let current_valid = || Ok(());
        let no_current = || Err("there is no current certificate".to_string());

        // A valid current certificate is only replaced by a valid new one
        assert_eq!(
            decide_certificate(current_valid(), &issued(), valid),
            CertDecision::UseIssued
        );
        assert!(matches!(
            decide_certificate(current_valid(), &issued(), invalid),
            CertDecision::Keep(_)
        ));
        assert!(matches!(
            decide_certificate(current_valid(), &failed(), valid),
            CertDecision::Keep(_)
        ));

        // With nothing valid to keep, use what was issued, else fall back to self-signed
        assert_eq!(
            decide_certificate(no_current(), &issued(), invalid),
            CertDecision::UseIssued
        );
        assert!(matches!(
            decide_certificate(no_current(), &failed(), valid),
            CertDecision::SelfSigned(_)
        ));
    }

    fn le_config_with_cert(cert_pem: &str, key_pem: &str) -> Config {
        let mut config = le_config_with_key(key_pem);
        config.lets_encrypt.as_mut().unwrap().cert =
            Some(general_purpose::STANDARD.encode(cert_pem));
        config
    }

    #[tokio::test]
    async fn test_obtain_certificate_keeps_valid_cert_when_letsencrypt_fails() {
        let ca = test_ca();
        // Production mode refuses localhost before any network call, so the request fails
        let (cert, key) = ca_signed_cert(&ca, "localhost", false);
        let config = le_config_with_cert(&cert, &key);

        let outcome = obtain_certificate_with(
            &config,
            "localhost",
            Arc::new(Mutex::new(HashMap::new())),
            false,
            "test@example.com",
            "/tmp/acme_test_account.json",
            Some(ca.verifier.as_ref()),
        )
        .await
        .unwrap();
        assert!(
            matches!(outcome, CertOutcome::KeepExisting { .. }),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn test_obtain_certificate_self_signs_only_without_a_valid_cert() {
        let ca = test_ca();
        // The current certificate is expired, so there is nothing valid to keep
        let (cert, key) = ca_signed_cert(&ca, "localhost", true);
        let config = le_config_with_cert(&cert, &key);

        let outcome = obtain_certificate_with(
            &config,
            "localhost",
            Arc::new(Mutex::new(HashMap::new())),
            false,
            "test@example.com",
            "/tmp/acme_test_account.json",
            Some(ca.verifier.as_ref()),
        )
        .await
        .unwrap();
        assert!(
            matches!(
                outcome,
                CertOutcome::Replace {
                    self_signed: true,
                    ..
                }
            ),
            "{outcome:?}"
        );
    }
}
