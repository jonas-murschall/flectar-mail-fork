//! S/MIME signing and encryption (RFC 8551) in Rust.
//!
//! Private keys stay in the credential store as the PKCS#12 the user
//! imported. Public recipient certificates live in account settings. OpenPGP
//! is a separate path and is never mixed into an S/MIME message.

use crate::accounts::credentials::{self, CredentialStoreHandle, Slot};
use crate::error::{CoreError, Result};
use crate::models::Address;
use cms::builder::{
    ContentEncryptionAlgorithm, EnvelopedDataBuilder, KeyTransRecipientInfoBuilder,
    SignedDataBuilder, SignerInfoBuilder,
};
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::enveloped_data::RecipientIdentifier;
use cms::signed_data::{EncapsulatedContentInfo, SignerIdentifier};
use const_oid::db::rfc5911::ID_DATA;
use der::asn1::OctetString;
use der::{Decode, Encode};
use mail_parser::MimeHeaders;
use rand_core::OsRng;
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use signature::Verifier;
use spki::AlgorithmIdentifierOwned;
use std::collections::BTreeMap;
use x509_cert::Certificate;

const MAX_SMIME_BYTES: usize = 25 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SmimeSecurity {
    pub sign_by_default: bool,
    pub require_encryption: bool,
    /// SHA-256 fingerprint of the imported signing certificate, hex.
    pub certificate_fingerprint: String,
    /// Email address written on the imported certificate.
    pub certificate_email: String,
    /// Recipient email -> PEM certificate the user imported or collected.
    pub recipient_certificates: BTreeMap<String, String>,
}

impl SmimeSecurity {
    pub fn enabled(&self) -> bool {
        self.sign_by_default || self.require_encryption
    }

    pub fn validate(&mut self) -> Result<()> {
        if self.recipient_certificates.len() > 500 {
            return Err(error("Too many recipient certificates"));
        }
        let mut certs = BTreeMap::new();
        for (email, pem) in &self.recipient_certificates {
            let email = email.trim().to_lowercase();
            if email.parse::<lettre::Address>().is_err() {
                return Err(error("Invalid recipient email address"));
            }
            parse_certificate_pem(pem)?;
            if certs.insert(email, pem.trim().to_string()).is_some() {
                return Err(error("Duplicate recipient address"));
            }
        }
        self.recipient_certificates = certs;
        self.certificate_fingerprint = self.certificate_fingerprint.trim().to_ascii_uppercase();
        self.certificate_email = self.certificate_email.trim().to_lowercase();
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SmimeIdentity {
    pub certificate_der: Vec<u8>,
    pub private_key_pkcs8: Vec<u8>,
    pub email: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct OpenedSmime {
    pub mime: Vec<u8>,
    pub status: String,
    pub signer_email: Option<String>,
}

fn error(message: &str) -> CoreError {
    CoreError::Other(format!("S/MIME: {message}"))
}

pub fn fingerprint_sha256(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

pub fn parse_certificate_pem(pem: &str) -> Result<Certificate> {
    let der = pem_bytes(pem, "CERTIFICATE")?;
    Certificate::from_der(&der).map_err(|_| error("The certificate is not valid X.509"))
}

pub fn certificate_to_pem(der: &[u8]) -> String {
    pem_armor("CERTIFICATE", der)
}

pub fn import_pkcs12(bytes: &[u8], password: &str) -> Result<SmimeIdentity> {
    if bytes.len() > 1024 * 1024 {
        return Err(error("The PKCS#12 file is larger than 1 MiB"));
    }
    let pfx = p12::PFX::parse(bytes).map_err(|_| error("The file is not a PKCS#12 archive"))?;
    if !pfx.verify_mac(password) {
        return Err(error("The PKCS#12 password is wrong"));
    }
    let certs = pfx
        .cert_x509_bags(password)
        .map_err(|_| error("The PKCS#12 certificates could not be read"))?;
    let keys = pfx
        .key_bags(password)
        .map_err(|_| error("The PKCS#12 private key could not be read"))?;
    let certificate_der = certs
        .into_iter()
        .next()
        .ok_or_else(|| error("The PKCS#12 file has no certificate"))?;
    let private_key_pkcs8 = keys
        .into_iter()
        .next()
        .ok_or_else(|| error("The PKCS#12 file has no private key"))?;
    {
        use rsa::pkcs8::DecodePrivateKey;
        RsaPrivateKey::from_pkcs8_der(&private_key_pkcs8)
            .map_err(|_| error("S/MIME currently uses RSA private keys"))?;
    }
    let certificate = Certificate::from_der(&certificate_der)
        .map_err(|_| error("The PKCS#12 certificate is not valid"))?;
    Ok(SmimeIdentity {
        fingerprint: fingerprint_sha256(&certificate_der),
        email: certificate_email(&certificate).unwrap_or_default(),
        certificate_der,
        private_key_pkcs8,
    })
}

pub fn export_pkcs12(identity: &SmimeIdentity, password: &str) -> Result<Vec<u8>> {
    p12::PFX::new(
        &identity.certificate_der,
        &identity.private_key_pkcs8,
        None,
        password,
        &identity.email,
    )
    .map(|pfx| pfx.to_der())
    .ok_or_else(|| error("The PKCS#12 file could not be written"))
}

pub fn sign(raw: &[u8], identity: &SmimeIdentity) -> Result<Vec<u8>> {
    check_size(raw)?;
    let content = canonical_mime(raw);
    let certificate = Certificate::from_der(&identity.certificate_der)
        .map_err(|_| error("The signing certificate is not valid"))?;
    let key = {
        use rsa::pkcs8::DecodePrivateKey;
        RsaPrivateKey::from_pkcs8_der(&identity.private_key_pkcs8)
            .map_err(|_| error("The signing key is not an RSA key"))?
    };
    let digest = Sha256::digest(&content);
    let encapsulated = EncapsulatedContentInfo {
        econtent_type: ID_DATA,
        econtent: None,
    };
    let signer = SigningKey::<Sha256>::new(key);
    let sid = SignerIdentifier::IssuerAndSerialNumber(cms::cert::IssuerAndSerialNumber {
        issuer: certificate.tbs_certificate.issuer.clone(),
        serial_number: certificate.tbs_certificate.serial_number.clone(),
    });
    let signer_info = SignerInfoBuilder::new(
        &signer,
        sid,
        sha256_algorithm(),
        &encapsulated,
        Some(digest.as_slice()),
    )
    .map_err(|err| error(&format!("The signature could not be prepared: {err}")))?;
    let mut builder = SignedDataBuilder::new(&encapsulated);
    builder
        .add_digest_algorithm(sha256_algorithm())
        .and_then(|builder| builder.add_certificate(CertificateChoices::Certificate(certificate)))
        .and_then(|builder| builder.add_signer_info::<_, Signature>(signer_info))
        .map_err(|err| error(&format!("The signature could not be built: {err}")))?;
    let signed = builder
        .build()
        .map_err(|err| error(&format!("The signature could not be built: {err}")))?;
    let signature = signed
        .to_der()
        .map_err(|_| error("The signature could not be encoded"))?;
    Ok(multipart_signed(&content, &signature))
}

pub fn encrypt(raw: &[u8], recipients: &[Certificate]) -> Result<Vec<u8>> {
    check_size(raw)?;
    if recipients.is_empty() {
        return Err(error("Encryption needs a certificate for every recipient"));
    }
    let content = canonical_mime(raw);
    let mut recipient_rngs = vec![OsRng; recipients.len()];
    let mut builder =
        EnvelopedDataBuilder::new(None, &content, ContentEncryptionAlgorithm::Aes256Cbc, None)
            .map_err(|err| error(&format!("Encryption could not start: {err}")))?;
    for (certificate, rng) in recipients.iter().zip(recipient_rngs.iter_mut()) {
        let public = rsa_public_key(certificate)?;
        let rid = RecipientIdentifier::IssuerAndSerialNumber(cms::cert::IssuerAndSerialNumber {
            issuer: certificate.tbs_certificate.issuer.clone(),
            serial_number: certificate.tbs_certificate.serial_number.clone(),
        });
        let info = KeyTransRecipientInfoBuilder::new(
            rid,
            cms::builder::KeyEncryptionInfo::Rsa(public),
            rng,
        )
        .map_err(|err| error(&format!("A recipient key could not be used: {err}")))?;
        builder
            .add_recipient_info(info)
            .map_err(|err| error(&format!("A recipient could not be added: {err}")))?;
    }
    let mut rng = OsRng;
    let enveloped = builder
        .build_with_rng(&mut rng)
        .map_err(|err| error(&format!("The message could not be encrypted: {err}")))?;
    let content_info = ContentInfo {
        content_type: const_oid::db::rfc5911::ID_ENVELOPED_DATA,
        content: der::Any::encode_from(&enveloped)
            .map_err(|_| error("The encrypted message could not be encoded"))?,
    };
    let der = content_info
        .to_der()
        .map_err(|_| error("The encrypted message could not be encoded"))?;
    Ok(pkcs7_mime(&der, "enveloped-data"))
}

pub fn open(raw: &[u8], identity: Option<&SmimeIdentity>) -> Result<OpenedSmime> {
    check_size(raw)?;
    let message = mail_parser::MessageParser::default()
        .parse(raw)
        .ok_or_else(|| error("The message is not valid MIME"))?;
    let content_type = message.content_type();
    let subtype = content_type.and_then(|kind| kind.subtype()).unwrap_or("");
    if subtype.eq_ignore_ascii_case("signed") {
        return verify_signed(&message);
    }
    if is_pkcs7(content_type) {
        let payload = pkcs7_payload(&message)?;
        let info = ContentInfo::from_der(&payload)
            .map_err(|_| error("The S/MIME payload is not valid CMS"))?;
        if info.content_type == const_oid::db::rfc5911::ID_ENVELOPED_DATA {
            let identity = identity.ok_or_else(|| {
                error("Import the S/MIME certificate that can decrypt this message")
            })?;
            let mime = decrypt_enveloped(&info, identity)?;
            return Ok(OpenedSmime {
                mime,
                status: "S/MIME: decrypted".into(),
                signer_email: None,
            });
        }
        if info.content_type == const_oid::db::rfc5911::ID_SIGNED_DATA {
            return verify_signed_data(&info, None);
        }
    }
    Err(error("This message is not S/MIME"))
}

pub fn looks_like_smime(raw: &[u8]) -> bool {
    let Some(message) = mail_parser::MessageParser::default().parse_headers(raw) else {
        return false;
    };
    let Some(kind) = message.content_type() else {
        return false;
    };
    let subtype = kind.subtype().unwrap_or("");
    if subtype.eq_ignore_ascii_case("signed") {
        return kind
            .attribute("protocol")
            .is_some_and(|protocol| protocol.eq_ignore_ascii_case("application/pkcs7-signature"));
    }
    is_pkcs7(Some(kind))
}

fn signed_part_bytes(raw: &[u8]) -> Result<Vec<u8>> {
    let text = String::from_utf8_lossy(raw);
    let boundary = text
        .split("boundary=")
        .nth(1)
        .map(|rest| {
            rest.trim_start_matches('"')
                .split(['"', ';', '\r', '\n'])
                .next()
                .unwrap_or("")
                .to_string()
        })
        .filter(|value| !value.is_empty())
        .ok_or_else(|| error("The signed message has no boundary"))?;
    let marker = format!("--{boundary}");
    let start = raw
        .windows(marker.len())
        .position(|window| window == marker.as_bytes())
        .ok_or_else(|| error("The signed message has no content part"))?;
    let after = start + marker.len();
    let body_start = raw[after..]
        .windows(2)
        .position(|window| window == b"\r\n")
        .map(|offset| after + offset + 2)
        .ok_or_else(|| error("The signed content is incomplete"))?;
    let next = format!("\r\n--{boundary}");
    let body_end = raw[body_start..]
        .windows(next.len())
        .position(|window| window == next.as_bytes())
        .map(|offset| body_start + offset)
        .ok_or_else(|| error("The signed content is incomplete"))?;
    Ok(raw[body_start..body_end].to_vec())
}

fn verify_signed(message: &mail_parser::Message<'_>) -> Result<OpenedSmime> {
    let raw = message.raw_message.as_ref();
    let signature_part = message
        .parts
        .iter()
        .find(|part| {
            part.content_type().is_some_and(|kind| {
                kind.subtype()
                    .is_some_and(|subtype| subtype.eq_ignore_ascii_case("pkcs7-signature"))
            })
        })
        .ok_or_else(|| error("The signed message has no signature part"))?;
    let signature = signature_part.contents();
    let info =
        ContentInfo::from_der(signature).map_err(|_| error("The signature is not valid CMS"))?;
    let content = signed_part_bytes(raw)?;
    verify_signed_data(&info, Some(&content))
}

fn verify_signed_data(info: &ContentInfo, detached: Option<&[u8]>) -> Result<OpenedSmime> {
    let signed = info
        .content
        .decode_as::<cms::signed_data::SignedData>()
        .map_err(|_| error("The signature is not SignedData"))?;
    let signer = signed
        .signer_infos
        .0
        .iter()
        .next()
        .ok_or_else(|| error("The signature has no signer"))?;
    let certificate = signed
        .certificates
        .as_ref()
        .and_then(|certs| {
            certs.0.iter().find_map(|choice| match choice {
                CertificateChoices::Certificate(certificate) => Some(certificate.clone()),
                _ => None,
            })
        })
        .ok_or_else(|| error("The signature does not include a certificate"))?;
    let content = if let Some(detached) = detached {
        detached.to_vec()
    } else {
        signed
            .encap_content_info
            .econtent
            .as_ref()
            .map(|content| content.value().to_vec())
            .ok_or_else(|| error("The signed content is missing"))?
    };
    let digest = Sha256::digest(&content);
    if let Some(attrs) = &signer.signed_attrs {
        let expected = attrs
            .iter()
            .find(|attr| attr.oid == const_oid::db::rfc5911::ID_MESSAGE_DIGEST)
            .and_then(|attr| attr.values.iter().next())
            .and_then(|value| value.decode_as::<OctetString>().ok())
            .ok_or_else(|| error("The signature has no message digest"))?;
        if expected.as_bytes() != digest.as_slice() {
            return Err(error("The signature does not match the message"));
        }
        let signed_bytes = attrs
            .to_der()
            .map_err(|_| error("The signed attributes could not be read"))?;
        verify_rsa(&certificate, &signed_bytes, signer.signature.as_bytes())?;
    } else {
        verify_rsa(&certificate, &content, signer.signature.as_bytes())?;
    }
    let email = certificate_email(&certificate);
    let status = match &email {
        Some(email) => format!("S/MIME: valid signature from {email}"),
        None => "S/MIME: valid signature".into(),
    };
    Ok(OpenedSmime {
        mime: content,
        status,
        signer_email: email,
    })
}

fn decrypt_enveloped(info: &ContentInfo, identity: &SmimeIdentity) -> Result<Vec<u8>> {
    let enveloped = info
        .content
        .decode_as::<cms::enveloped_data::EnvelopedData>()
        .map_err(|_| error("The encrypted message is not EnvelopedData"))?;
    let key = {
        use rsa::pkcs8::DecodePrivateKey;
        RsaPrivateKey::from_pkcs8_der(&identity.private_key_pkcs8)
            .map_err(|_| error("The decryption key is not an RSA key"))?
    };
    let certificate = Certificate::from_der(&identity.certificate_der)
        .map_err(|_| error("The decryption certificate is not valid"))?;
    let mut content_key = None;
    for recipient in enveloped.recip_infos.0.iter() {
        let cms::enveloped_data::RecipientInfo::Ktri(trans) = recipient else {
            continue;
        };
        let matches = match &trans.rid {
            RecipientIdentifier::IssuerAndSerialNumber(id) => {
                id.issuer == certificate.tbs_certificate.issuer
                    && id.serial_number == certificate.tbs_certificate.serial_number
            }
            RecipientIdentifier::SubjectKeyIdentifier(_) => true,
        };
        if !matches {
            continue;
        }
        content_key = key.decrypt(Pkcs1v15Encrypt, trans.enc_key.as_bytes()).ok();
        if content_key.is_some() {
            break;
        }
    }
    let content_key =
        content_key.ok_or_else(|| error("This certificate cannot decrypt the message"))?;
    let encrypted = enveloped
        .encrypted_content
        .encrypted_content
        .as_ref()
        .ok_or_else(|| error("The encrypted content is missing"))?;
    let iv = enveloped
        .encrypted_content
        .content_enc_alg
        .parameters
        .as_ref()
        .and_then(|params| params.decode_as::<OctetString>().ok())
        .ok_or_else(|| error("The encrypted message has no IV"))?;
    aes256_cbc_decrypt(&content_key, iv.as_bytes(), encrypted.as_bytes())
}

fn aes256_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
    type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
    if key.len() != 32 || iv.len() != 16 {
        return Err(error("The content key is not AES-256"));
    }
    Aes256CbcDec::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(data)
        .map_err(|_| error("The encrypted content could not be decrypted"))
}

fn verify_rsa(certificate: &Certificate, message: &[u8], signature: &[u8]) -> Result<()> {
    let public = rsa_public_key(certificate)?;
    let verifier = VerifyingKey::<Sha256>::new(public);
    let signature =
        Signature::try_from(signature).map_err(|_| error("The signature bytes are not RSA"))?;
    verifier
        .verify(message, &signature)
        .map_err(|_| error("The signature is not valid"))
}

fn rsa_public_key(certificate: &Certificate) -> Result<RsaPublicKey> {
    let spki = certificate
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| error("The certificate public key could not be read"))?;
    {
        use rsa::pkcs8::DecodePublicKey;
        RsaPublicKey::from_public_key_der(&spki)
            .map_err(|_| error("S/MIME currently uses RSA certificates"))
    }
}

fn certificate_email(certificate: &Certificate) -> Option<String> {
    let extensions = certificate.tbs_certificate.extensions.as_ref()?;
    for extension in extensions {
        if extension.extn_id != const_oid::db::rfc5280::ID_CE_SUBJECT_ALT_NAME {
            continue;
        }
        let names =
            x509_cert::ext::pkix::SubjectAltName::from_der(extension.extn_value.as_bytes()).ok()?;
        for name in names.0 {
            if let x509_cert::ext::pkix::name::GeneralName::Rfc822Name(email) = name {
                return Some(email.as_str().to_ascii_lowercase());
            }
        }
    }
    None
}

fn sha256_algorithm() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ID_SHA_256,
        parameters: None,
    }
}

fn multipart_signed(content: &[u8], signature: &[u8]) -> Vec<u8> {
    let boundary = format!("flectar-smime-{:032x}", rand::random::<u128>());
    let mut out = format!(
        "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=\"sha-256\"; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n"
    )
    .into_bytes();
    out.extend_from_slice(content);
    out.extend_from_slice(
        format!(
            "\r\n--{boundary}\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(base64_lines(signature).as_bytes());
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

fn pkcs7_mime(der: &[u8], smime_type: &str) -> Vec<u8> {
    let mut out = format!(
        "Content-Type: application/pkcs7-mime; smime-type={smime_type}; name=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7m\"\r\n\r\n"
    )
    .into_bytes();
    out.extend_from_slice(base64_lines(der).as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

fn base64_lines(bytes: &[u8]) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn pkcs7_payload(message: &mail_parser::Message<'_>) -> Result<Vec<u8>> {
    let part = message
        .parts
        .iter()
        .find(|part| is_pkcs7(part.content_type()))
        .unwrap_or(message.root_part());
    let bytes = part.contents();
    if bytes.starts_with(b"-----BEGIN") {
        pem_bytes(std::str::from_utf8(bytes).unwrap_or(""), "PKCS7")
    } else if bytes.first() == Some(&0x30) {
        Ok(bytes.to_vec())
    } else {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(
                bytes
                    .iter()
                    .copied()
                    .filter(|b| !b.is_ascii_whitespace())
                    .collect::<Vec<_>>(),
            )
            .map_err(|_| error("The S/MIME payload is not readable"))
    }
}

fn is_pkcs7(kind: Option<&mail_parser::ContentType<'_>>) -> bool {
    kind.is_some_and(|kind| {
        kind.subtype().is_some_and(|subtype| {
            subtype.eq_ignore_ascii_case("pkcs7-mime")
                || subtype.eq_ignore_ascii_case("x-pkcs7-mime")
        })
    })
}

fn canonical_mime(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 8);
    for (index, &byte) in raw.iter().enumerate() {
        if byte == b'\n' && (index == 0 || raw[index - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(byte);
    }
    out
}

fn check_size(raw: &[u8]) -> Result<()> {
    if raw.len() > MAX_SMIME_BYTES {
        Err(error("The message exceeds the 25 MiB S/MIME limit"))
    } else {
        Ok(())
    }
}

fn pem_bytes(pem: &str, label: &str) -> Result<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| error("The PEM block is missing"))?
        + begin.len();
    let stop = pem[start..]
        .find(&end)
        .ok_or_else(|| error("The PEM block is incomplete"))?
        + start;
    use base64::Engine;
    let body: String = pem[start..stop]
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| error("The PEM block is not valid base64"))
}

fn pem_armor(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        base64_lines(der).replace('\r', "")
    )
}

pub async fn load_identity(
    store: CredentialStoreHandle,
    account_id: i64,
) -> Result<Option<SmimeIdentity>> {
    match credentials::load_async(store.clone(), account_id, Slot::SmimePkcs12).await {
        Ok(encoded) => {
            let password = credentials::load_async(store, account_id, Slot::SmimePassword)
                .await
                .unwrap_or_default();
            let bytes = decode_store(&encoded)?;
            Ok(Some(import_pkcs12(&bytes, &password)?))
        }
        Err(err) if credentials::is_missing(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

pub async fn store_identity(
    store: CredentialStoreHandle,
    account_id: i64,
    pkcs12: &[u8],
    password: &str,
) -> Result<SmimeIdentity> {
    let identity = import_pkcs12(pkcs12, password)?;
    credentials::store_async(
        store.clone(),
        account_id,
        Slot::SmimePkcs12,
        encode_store(pkcs12),
    )
    .await?;
    credentials::store_async(store, account_id, Slot::SmimePassword, password.to_string()).await?;
    Ok(identity)
}

fn encode_store(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn decode_store(value: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|_| error("The stored S/MIME identity is damaged"))
}

// Keep Address in the module's public signing check without unused warnings
// when only the type is named by callers.
#[allow(dead_code)]
fn _address_marker(_: &Address) {}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::traits::PublicKeyParts;

    fn identity(email: &str) -> SmimeIdentity {
        let mut rng = OsRng;
        let key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa");
        let pkcs8 = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let pem = key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .expect("pkcs8 pem");
        let key_pair = rcgen::KeyPair::from_pem(&pem).expect("rcgen key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = vec![rcgen::SanType::Rfc822Name(email.try_into().unwrap())];
        let certificate = params.self_signed(&key_pair).unwrap();
        let certificate_der = certificate.der().as_ref().to_vec();
        SmimeIdentity {
            fingerprint: fingerprint_sha256(&certificate_der),
            certificate_der,
            private_key_pkcs8: pkcs8,
            email: email.into(),
        }
    }

    #[test]
    fn sign_verify_encrypt_and_decrypt_round_trip() {
        let sender = identity("maya@example.org");
        let recipient = identity("jonas@example.org");
        let raw = b"From: maya@example.org\r\nTo: jonas@example.org\r\nSubject: Hi\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello\r\n";
        let signed = sign(raw, &sender).unwrap();
        assert!(looks_like_smime(&signed));
        let opened = open(&signed, None).unwrap();
        assert!(
            opened.status.contains("maya@example.org"),
            "{}",
            opened.status
        );
        assert!(String::from_utf8_lossy(&opened.mime).contains("Hello"));

        let certificate = Certificate::from_der(&recipient.certificate_der).unwrap();
        let encrypted = encrypt(raw, &[certificate]).unwrap();
        assert!(looks_like_smime(&encrypted));
        let decrypted = open(&encrypted, Some(&recipient)).unwrap();
        assert!(String::from_utf8_lossy(&decrypted.mime).contains("Hello"));

        let archive = export_pkcs12(&sender, "secret").unwrap();
        let imported = import_pkcs12(&archive, "secret").unwrap();
        assert_eq!(imported.email, "maya@example.org");
        assert!(import_pkcs12(&archive, "wrong").is_err());
    }

    #[test]
    fn pkcs12_round_trip_keeps_the_key() {
        let mut rng = OsRng;
        let key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa");
        let pkcs8 = key.to_pkcs8_der().unwrap();
        // p12 stores whatever certificate bytes it is given. Use a DER prefix
        // that import rejects later only if the certificate parser runs; this
        // test checks the archive password and key bag.
        let cert = b"not-a-cert";
        let pfx = p12::PFX::new(cert, pkcs8.as_bytes(), None, "secret", "maya").unwrap();
        let der = pfx.to_der();
        let parsed = p12::PFX::parse(&der).unwrap();
        assert!(parsed.verify_mac("secret"));
        assert!(!parsed.verify_mac("wrong"));
        let keys = parsed.key_bags("secret").unwrap();
        assert_eq!(keys[0], pkcs8.as_bytes());
        let _ = key.n();
    }

    #[test]
    fn recipient_map_rejects_a_bad_address() {
        let mut policy = SmimeSecurity {
            recipient_certificates: BTreeMap::from([(
                "not an address".into(),
                "-----BEGIN CERTIFICATE-----\nMAo=\n-----END CERTIFICATE-----\n".into(),
            )]),
            ..Default::default()
        };
        assert!(policy.validate().is_err());
    }
}
