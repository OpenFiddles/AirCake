use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Blake2b512, Digest};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::util::{hex_encode, random_bytes};

pub type Blake2b256 = Blake2b<U32>;

fn b64_decode(value: &str, where_: &str) -> Result<Vec<u8>, String> {
    let trimmed = value.trim();
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|_| format!("{}: invalid base64", where_))
}

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn key_id_hex(key_id: &[u8]) -> String {
    let mut v = [0u8; 8];
    for (i, b) in key_id.iter().take(8).enumerate() {
        v[i] = *b;
    }
    format!("{:016X}", u64::from_le_bytes(v))
}

pub struct PublicKey {
    pub key_id: Vec<u8>,
    pub key_id_hex: String,
    pub pubkey: Vec<u8>,
    pub path: Option<String>,
}

pub fn parse_minisign_public_key(text: &str, where_: &str) -> Result<PublicKey, String> {
    let lines: Vec<&str> = text.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
    if lines.is_empty() {
        return Err(format!("{}: empty public key file", where_));
    }
    let encoded = if lines[0].starts_with("untrusted comment:") {
        if lines.len() < 2 {
            return Err(format!("{}: missing base64 public key", where_));
        }
        lines[1]
    } else {
        lines[0]
    };
    let raw = b64_decode(encoded, where_)?;
    if raw.len() != 42 {
        return Err(format!("{}: bad minisign public key length ({} bytes, want 42)", where_, raw.len()));
    }
    if &raw[..2] != b"Ed" {
        return Err(format!("{}: unsupported minisign key algorithm '{}'", where_, String::from_utf8_lossy(&raw[..2])));
    }
    Ok(PublicKey {
        key_id: raw[2..10].to_vec(),
        key_id_hex: key_id_hex(&raw[2..10]),
        pubkey: raw[10..42].to_vec(),
        path: None,
    })
}

pub fn load_trusted_key_file(path: &Path) -> Result<PublicKey, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read trusted key {}: {}", path.display(), e))?;
    let mut key = parse_minisign_public_key(&text, &format!("trusted key {}", path.display()))?;
    key.path = Some(path.to_string_lossy().to_string());
    Ok(key)
}

pub struct SignatureFile {
    pub alg: Vec<u8>,
    pub key_id: Vec<u8>,
    pub key_id_hex: String,
    pub sig: Vec<u8>,
    pub trusted_comment: String,
    pub global_sig: Vec<u8>,
}

pub fn parse_minisign_signature(text: &str, where_: &str) -> Result<SignatureFile, String> {
    let mut lines: Vec<String> = text.lines().map(|l| l.trim_end_matches('\r').to_string()).collect();
    while lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.pop();
    }
    if lines.len() < 4 {
        return Err(format!("{}: not a minisign signature file (need 4 lines)", where_));
    }
    if lines.len() > 4 && lines[4..].iter().any(|l| !l.trim().is_empty()) {
        return Err(format!("{}: unexpected data after the minisign signature", where_));
    }
    if !lines[0].starts_with("untrusted comment:") {
        return Err(format!("{}: first line is not an untrusted comment", where_));
    }
    if !lines[2].starts_with("trusted comment:") {
        return Err(format!("{}: third line is not a trusted comment", where_));
    }
    let mut trusted_comment = lines[2]["trusted comment:".len()..].to_string();
    if let Some(stripped) = trusted_comment.strip_prefix(' ') {
        trusted_comment = stripped.to_string();
    }
    let raw = b64_decode(&lines[1], where_)?;
    if raw.len() != 74 {
        return Err(format!("{}: bad signature length ({} bytes, want 74)", where_, raw.len()));
    }
    let alg = raw[..2].to_vec();
    let key_id = raw[2..10].to_vec();
    let sig = raw[10..].to_vec();
    if alg != b"ED" && alg != b"Ed" {
        return Err(format!("{}: unsupported signature algorithm '{}'", where_, String::from_utf8_lossy(&alg)));
    }
    let global_sig = b64_decode(&lines[3], where_)?;
    if global_sig.len() != 64 {
        return Err(format!("{}: bad global signature length ({} bytes, want 64)", where_, global_sig.len()));
    }
    Ok(SignatureFile {
        key_id_hex: key_id_hex(&key_id),
        alg,
        key_id,
        sig,
        trusted_comment,
        global_sig,
    })
}

fn verifying_key(pubkey: &[u8]) -> Option<VerifyingKey> {
    let arr: [u8; 32] = pubkey.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

fn ed_verify(pubkey: &[u8], message: &[u8], sig_bytes: &[u8]) -> bool {
    let vk = match verifying_key(pubkey) {
        Some(v) => v,
        None => return false,
    };
    let arr: [u8; 64] = match sig_bytes.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let sig = Signature::from_bytes(&arr);
    vk.verify(message, &sig).is_ok()
}

pub fn verify_minisign(data: &[u8], signature_text: &str, keys: &[PublicKey]) -> Result<(), String> {
    if keys.is_empty() {
        return Err("no trusted keys configured".into());
    }
    let sig = parse_minisign_signature(signature_text, "signature")?;
    let mut trusted: Vec<String> = keys.iter().map(|k| k.key_id_hex.clone()).collect();
    trusted.sort();
    trusted.dedup();
    let matches: Vec<&PublicKey> = keys.iter().filter(|k| k.key_id == sig.key_id).collect();
    if matches.is_empty() {
        return Err(format!(
            "signature is from key {}, which is not trusted (trusted keys: {})",
            sig.key_id_hex,
            if trusted.is_empty() { "none".to_string() } else { trusted.join(", ") }
        ));
    }
    let message: Vec<u8> = if sig.alg == b"ED" {
        let mut h = Blake2b512::new();
        h.update(data);
        h.finalize().to_vec()
    } else {
        data.to_vec()
    };
    let mut failures = Vec::new();
    for key in matches {
        if !ed_verify(&key.pubkey, &message, &sig.sig) {
            failures.push("bad Ed25519 signature (the index or signature was changed)".to_string());
            continue;
        }
        let mut comment_msg = sig.sig.clone();
        comment_msg.extend_from_slice(sig.trusted_comment.as_bytes());
        if !ed_verify(&key.pubkey, &comment_msg, &sig.global_sig) {
            failures.push("bad trusted-comment signature (the signature file was changed)".to_string());
            continue;
        }
        return Ok(());
    }
    Err(format!(
        "signature from key {} is invalid: {}",
        sig.key_id_hex,
        failures.first().cloned().unwrap_or_else(|| "invalid signature".into())
    ))
}

pub struct SecretKey {
    pub key_id: Vec<u8>,
    pub key_id_hex: String,
    pub seed: Vec<u8>,
    pub pubkey: Vec<u8>,
    pub path: Option<String>,
}

pub fn load_minisign_secret_key(path: &Path) -> Result<SecretKey, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read minisign secret key {}: {}", path.display(), e))?;
    let lines: Vec<&str> = text.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
    if lines.is_empty() {
        return Err(format!("{}: empty secret key file", path.display()));
    }
    let encoded = if lines[0].starts_with("untrusted comment:") && lines.len() > 1 {
        lines[1]
    } else {
        lines[0]
    };
    let raw = b64_decode(encoded, &format!("secret key {}", path.display()))?;
    if raw.len() != 158 {
        return Err(format!(
            "{}: bad minisign secret key length ({} bytes, want 158)",
            path.display(),
            raw.len()
        ));
    }
    let alg = &raw[0..2];
    let kdf = &raw[2..4];
    let chk_alg = &raw[4..6];
    if alg != b"Ed" {
        return Err(format!("{}: unsupported minisign key algorithm '{}'", path.display(), String::from_utf8_lossy(alg)));
    }
    if chk_alg != b"B2" {
        return Err(format!("{}: unsupported minisign checksum algorithm '{}'", path.display(), String::from_utf8_lossy(chk_alg)));
    }
    if kdf != b"\0\0" {
        return Err(format!(
            "{}: passphrase-protected minisign secret keys are not supported; make an unencrypted key with `minisign -G -W` or `aircake keygen`",
            path.display()
        ));
    }
    let key_id = raw[54..62].to_vec();
    let sk = &raw[62..126];
    let checksum = &raw[126..158];
    let seed = sk[..32].to_vec();
    let public = sk[32..64].to_vec();
    let seed_arr: [u8; 32] = seed.clone().try_into().unwrap();
    let signing = SigningKey::from_bytes(&seed_arr);
    let derived = signing.verifying_key().to_bytes().to_vec();
    if derived != public {
        return Err(format!("{}: secret key seed and public key do not match", path.display()));
    }
    let mut h = Blake2b256::new();
    h.update(b"Ed");
    h.update(&key_id);
    h.update(sk);
    let expected = h.finalize().to_vec();
    if checksum != vec![0u8; 32].as_slice() && checksum != expected.as_slice() {
        return Err(format!("{}: secret key checksum mismatch (wrong or corrupt key)", path.display()));
    }
    Ok(SecretKey {
        key_id_hex: key_id_hex(&key_id),
        key_id,
        seed,
        pubkey: public,
        path: Some(path.to_string_lossy().to_string()),
    })
}

pub fn generate_minisign_keypair() -> (String, String, String) {
    let seed = random_bytes(32);
    let key_id = random_bytes(8);
    let seed_arr: [u8; 32] = seed.clone().try_into().unwrap();
    let signing = SigningKey::from_bytes(&seed_arr);
    let public = signing.verifying_key().to_bytes().to_vec();
    let sk = [seed.as_slice(), public.as_slice()].concat();
    let mut h = Blake2b256::new();
    h.update(b"Ed");
    h.update(&key_id);
    h.update(&sk);
    let checksum = h.finalize().to_vec();
    let mut raw = Vec::new();
    raw.extend_from_slice(b"Ed");
    raw.extend_from_slice(b"\0\0");
    raw.extend_from_slice(b"B2");
    raw.extend_from_slice(&[0u8; 32]);
    raw.extend_from_slice(&0u64.to_le_bytes());
    raw.extend_from_slice(&0u64.to_le_bytes());
    raw.extend_from_slice(&key_id);
    raw.extend_from_slice(&sk);
    raw.extend_from_slice(&checksum);
    let secret_text = format!(
        "untrusted comment: minisign unencrypted secret key\n{}\n",
        b64_encode(&raw)
    );
    let mut pubraw = Vec::new();
    pubraw.extend_from_slice(b"Ed");
    pubraw.extend_from_slice(&key_id);
    pubraw.extend_from_slice(&public);
    let public_text = format!(
        "untrusted comment: minisign public key {}\n{}\n",
        key_id_hex(&key_id),
        b64_encode(&pubraw)
    );
    (secret_text, public_text, key_id_hex(&key_id))
}

pub fn sign_index_bytes(
    data: &[u8],
    secret: &SecretKey,
    file_name: &str,
    trusted_comment: Option<&str>,
    untrusted_comment: &str,
) -> Result<String, String> {
    let default_comment;
    let trusted_comment = match trusted_comment {
        Some(c) => c,
        None => {
            let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            default_comment = format!("timestamp:{}\tfile:{}\thashed", ts, file_name);
            &default_comment
        }
    };
    if trusted_comment.contains('\n') || trusted_comment.contains('\r') {
        return Err("trusted comment must be one line".into());
    }
    let mut h = Blake2b512::new();
    h.update(data);
    let digest = h.finalize();
    let seed_arr: [u8; 32] = secret.seed.clone().try_into().map_err(|_| "bad seed")?;
    let signing = SigningKey::from_bytes(&seed_arr);
    let sig = signing.sign(&digest).to_bytes().to_vec();
    let mut payload = Vec::new();
    payload.extend_from_slice(b"ED");
    payload.extend_from_slice(&secret.key_id);
    payload.extend_from_slice(&sig);
    let mut global_msg = sig.clone();
    global_msg.extend_from_slice(trusted_comment.as_bytes());
    let global_sig = signing.sign(&global_msg).to_bytes().to_vec();
    Ok(format!(
        "untrusted comment: {}\n{}\ntrusted comment: {}\n{}\n",
        untrusted_comment,
        b64_encode(&payload),
        trusted_comment,
        b64_encode(&global_sig)
    ))
}

#[allow(dead_code)]
pub fn hex_id(key_id: &[u8]) -> String {
    let mut v = [0u8; 8];
    for (i, b) in key_id.iter().take(8).enumerate() {
        v[i] = *b;
    }
    hex_encode(&v)
}
