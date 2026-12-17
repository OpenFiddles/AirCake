use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::minisign::{verify_minisign, PublicKey};
use crate::util::{
    fsync_dir, load_json, machine, percent_encode, read_config, root_prefix, paths, DEFAULT_INDEX,
    MAX_PACKAGE_BYTES, PACKAGE_PREFIX,
};

pub struct ForgeClient {
    pub config: BTreeMap<String, String>,
    pub tokens: BTreeMap<String, Option<String>>,
    pub bb_user: Option<String>,
    agent: ureq::Agent,
}

pub const NOT_FOUND_PREFIX: &str = "\u{0}NOTFOUND:";

impl ForgeClient {
    pub fn new() -> Self {
        let config = read_config();
        let mut tokens = BTreeMap::new();
        for host in ["bitbucket", "github", "gitlab"] {
            let var = Self::token_var_for(&config, host);
            tokens.insert(host.to_string(), std::env::var(var).ok());
        }
        let bb_var = config
            .get("bitbucket_user_env")
            .cloned()
            .unwrap_or_else(|| "AIRCAKE_BITBUCKET_USER".into());
        let bb_user = std::env::var(bb_var).ok();
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(30))
            .build();
        ForgeClient { config, tokens, bb_user, agent }
    }

    fn token_var_for(config: &BTreeMap<String, String>, host: &str) -> String {
        let default = if host == "bitbucket" { "AIRCAKE_BITBUCKET_TOKEN" } else { "AIRCAKE_TOKEN" };
        config.get(&format!("{}_token_env", host)).cloned().unwrap_or_else(|| default.into())
    }

    pub fn token_var(&self, host: &str) -> String {
        Self::token_var_for(&self.config, host)
    }

    pub fn index_spec(&self) -> String {
        if let Ok(v) = std::env::var("AIRCAKE_INDEX") {
            if !v.is_empty() {
                return v;
            }
        }
        if let Some(v) = self.config.get("index") {
            if !v.is_empty() {
                return v.clone();
            }
        }
        DEFAULT_INDEX.to_string()
    }

    fn auth_header(&self, host: &str) -> Option<String> {
        let token = self.tokens.get(host).and_then(|t| t.clone())?;
        if host == "bitbucket" {
            if let Some(user) = &self.bb_user {
                let pair = base64::engine::general_purpose::STANDARD
                    .encode(format!("{}:{}", user, token));
                return Some(format!("Basic {}", pair));
            }
        }
        Some(format!("Bearer {}", token))
    }

    pub fn get(&self, url: &str, host: &str, missing_not_found: bool) -> Result<Vec<u8>, String> {
        let mut req = self.agent.get(url).set(
            "User-Agent",
            &format!("AirCake-FlairiumOS/2.0 (musl; {}; Plasma6)", machine()),
        );
        if let Some(auth) = self.auth_header(host) {
            req = req.set("Authorization", &auth);
        }
        match req.call() {
            Ok(resp) => {
                let mut data = Vec::new();
                resp.into_reader()
                    .read_to_end(&mut data)
                    .map_err(|e| format!("{}: {}", url, e))?;
                Ok(data)
            }
            Err(ureq::Error::Status(code, _resp)) => {
                if missing_not_found && code == 404 {
                    return Err(format!("{}{}", NOT_FOUND_PREFIX, url));
                }
                if host == "bitbucket" && matches!(code, 401 | 403 | 404) {
                    if self.tokens.get("bitbucket").and_then(|t| t.as_ref()).is_some() {
                        return Err(format!(
                            "Bitbucket rejected the token (HTTP {}). Check {}: it must be an Atlassian API token with the read:repository:bitbucket scope.",
                            code,
                            self.token_var("bitbucket")
                        ));
                    }
                    return Err(format!(
                        "Bitbucket said no (HTTP {}). The openfiddles/flairium-packages repository is public, so this mirror may be private or wrong: check the index in /etc/aircake.conf, or set {} to an Atlassian API token with the read:repository:bitbucket scope.",
                        code,
                        self.token_var("bitbucket")
                    ));
                }
                Err(format!("{}: HTTP {}", url, code))
            }
            Err(e) => Err(format!("{}: {}", url, e)),
        }
    }

    pub fn parse(&self, raw: &str) -> Result<(String, String, String, String, String), String> {
        let (host, rest) = match raw.split_once(':') {
            Some((h, r)) => (h.to_lowercase(), r),
            None => ("github".to_string(), raw),
        };
        let (repo_path, ref_) = match rest.split_once('@') {
            Some((r, f)) => (r, f.to_string()),
            None => (rest, "main".to_string()),
        };
        let parts: Vec<&str> = repo_path.split('/').filter(|p| !p.is_empty()).collect();
        if parts.len() < 2 {
            return Err(format!(
                "Not a repository path: {} (want owner/repo or workspace/repo/package)",
                raw
            ));
        }
        let sub = parts[2..].join("/");
        Ok((host, parts[0].to_string(), parts[1].to_string(), ref_, sub))
    }

    pub fn prefix(&self, host: &str, sub: &str) -> String {
        if host == "bitbucket" && !sub.is_empty() {
            format!("{}/{}", PACKAGE_PREFIX, sub)
        } else {
            String::new()
        }
    }

    pub fn fetch_raw(&self, raw_spec: &str, filepath: &str, missing_not_found: bool) -> Result<String, String> {
        let (host, owner, repo, ref_, sub) = self.parse(raw_spec)?;
        let path = if sub.is_empty() { filepath.to_string() } else { format!("{}/{}", sub, filepath) };
        let url = match host.as_str() {
            "github" => format!("https://raw.githubusercontent.com/{}/{}/{}/{}", owner, repo, ref_, path),
            "bitbucket" => format!(
                "https://api.bitbucket.org/2.0/repositories/{}/{}/src/{}/{}",
                owner, repo, ref_, path
            ),
            _ => {
                let p = percent_encode(&format!("{}/{}", owner, repo));
                let f = percent_encode(&path);
                format!("https://gitlab.com/{}/repository/files/{}/raw?ref={}", p, f, ref_)
            }
        };
        let data = self.get(&url, &host, missing_not_found)?;
        String::from_utf8(data).map_err(|e| format!("{}: invalid UTF-8: {}", url, e))
    }

    pub fn get_sha(&self, host: &str, owner: &str, repo: &str, ref_: &str) -> Result<String, String> {
        let url = match host {
            "github" => format!("https://api.github.com/repos/{}/{}/commits/{}", owner, repo, ref_),
            "bitbucket" => format!(
                "https://api.bitbucket.org/2.0/repositories/{}/{}/commit/{}",
                owner, repo, ref_
            ),
            _ => {
                let p = percent_encode(&format!("{}/{}", owner, repo));
                format!("https://gitlab.com/{}/repository/commits/{}", p, ref_)
            }
        };
        let data = self.get(&url, host, false)?;
        let v: Value = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
        let key = if host == "github" { "sha" } else if host == "bitbucket" { "hash" } else { "id" };
        v.get(key)
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("{}: no commit hash in response", url))
    }

    pub fn fetch_zip(&self, host: &str, owner: &str, repo: &str, sha: &str) -> Result<Vec<u8>, String> {
        let url = match host {
            "github" => format!("https://github.com/{}/{}/zipball/{}", owner, repo, sha),
            "bitbucket" => format!("https://bitbucket.org/{}/{}/get/{}.zip", owner, repo, sha),
            _ => {
                let p = percent_encode(&format!("{}/{}", owner, repo));
                format!("https://gitlab.com/{}/repository/archive.zip?sha={}", p, sha)
            }
        };
        self.get(&url, host, false)
    }

    pub fn fetch_index_bytes(&self, spec: &str) -> Result<Vec<u8>, String> {
        if spec.starts_with("https://") || spec.starts_with("http://") {
            self.get(spec, "generic", false)
        } else {
            Ok(self.fetch_raw(spec, "index.json", false)?.into_bytes())
        }
    }

    pub fn fetch_index_signature(&self, spec: &str) -> Result<Vec<u8>, String> {
        if spec.starts_with("https://") || spec.starts_with("http://") {
            self.get(&format!("{}.minisig", spec), "generic", true)
        } else {
            Ok(self.fetch_raw(spec, "index.json.minisig", true)?.into_bytes())
        }
    }

    pub fn read_index_spec(
        &self,
        spec: &str,
        source_name: &str,
        trusted_keys: Option<&[PublicKey]>,
    ) -> Result<BTreeMap<String, Value>, String> {
        let fail = |reason: String| -> String {
            format!("source '{}' ({}): {}; refusing the index", source_name, spec, reason)
        };
        let index_bytes = self.fetch_index_bytes(spec)?;
        let signature_bytes = match self.fetch_index_signature(spec) {
            Ok(b) => b,
            Err(e) if e.starts_with(NOT_FOUND_PREFIX) => {
                return Err(fail(
                    "index signature is missing (expected index.json.minisig); refusing the unsigned index".into(),
                ));
            }
            Err(e) => return Err(e),
        };
        if signature_bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(fail(
                "index signature is missing (expected index.json.minisig); refusing the unsigned index".into(),
            ));
        }
        let owned_keys;
        let keys: &[PublicKey] = match trusted_keys {
            Some(k) => k,
            None => {
                owned_keys = crate::sources::load_trusted_keys_for_source(source_name, spec, None)?;
                &owned_keys
            }
        };
        let signature_text = String::from_utf8(signature_bytes)
            .map_err(|e| fail(format!("index signature is not valid UTF-8: {}", e)))?;
        verify_minisign(&index_bytes, &signature_text, keys).map_err(|e| fail(e))?;
        let data: Value = serde_json::from_slice(&index_bytes).map_err(|e| {
            format!("Index at {} is not valid JSON: {}", spec, e)
        })?;
        let packages_val = data.get("packages").cloned().unwrap_or_else(|| data.clone());
        let packages = packages_val
            .as_object()
            .ok_or_else(|| format!("Index at {} has no packages object", spec))?
            .clone();
        Ok(packages.into_iter().collect())
    }

    pub fn fetch_archive(&self, entry: &Value) -> Result<(Vec<u8>, String, String), String> {
        let source = entry.get("source").and_then(|v| v.as_str()).unwrap_or("");
        if source.is_empty() {
            let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("");
            return Err(format!("Package {} has no source to fetch from", name));
        }
        let (host, owner, repo, ref_, sub) = self.parse(source)?;
        let sha = self.get_sha(&host, &owner, &repo, &ref_)?;
        let zip = self.fetch_zip(&host, &owner, &repo, &sha)?;
        Ok((zip, sha, self.prefix(&host, &sub)))
    }

    pub fn fetch_url_airp(&self, entry: &Value) -> Result<Vec<u8>, String> {
        let url = entry.get("url").and_then(|v| v.as_str()).unwrap_or("");
        let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let version = entry.get("version").and_then(|v| v.as_str()).unwrap_or("");
        println!("[AirCake] Fetching {} {} from {}", name, version, url);
        let data = self.get(url, "generic", false)?;
        if data.len() as u64 > MAX_PACKAGE_BYTES + 16 * 1024 * 1024 {
            return Err(format!("{}: downloaded .airp is too large", name));
        }
        if let Some(size) = entry.get("size").and_then(|v| v.as_i64()) {
            if size > 0 && data.len() as i64 != size {
                return Err(format!(
                    "{}: size mismatch (index says {} bytes, downloaded {}). Refusing to install.",
                    name,
                    size,
                    data.len()
                ));
            }
        }
        let actual = crate::util::hex_encode(&Sha256::digest(&data));
        let expected = entry.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
        if actual != expected {
            return Err(format!(
                "{}: .airp hash mismatch (index says {}…, downloaded {}…). Refusing to install.",
                name,
                &expected[..expected.len().min(12)],
                &actual[..12]
            ));
        }
        Ok(data)
    }
}

#[allow(dead_code)]
fn _unused(_: &Path, _: fn(&Path, &Value)) {
    let _ = fsync_dir;
    let _ = load_json;
    let _ = root_prefix;
    let _ = paths;
}
