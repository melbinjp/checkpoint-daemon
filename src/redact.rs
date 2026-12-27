//! Secret redaction and sensitive-path filtering.
//! Every journal entry, STATE.md line, and shadow commit message passes through
//! this module so secret values never land on disk or in git objects.

use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

struct RedactPatterns {
    pem: Regex,
    tokens: Regex,
    db_uri: Regex,
    bearer: Regex,
    kv_quoted: Regex,
    kv_unquoted: Regex,
}

fn patterns() -> &'static RedactPatterns {
    static PATS: OnceLock<RedactPatterns> = OnceLock::new();
    PATS.get_or_init(|| RedactPatterns {
        pem: Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid pem regex"),
        tokens: Regex::new(
            r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[0-9A-Za-z-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b",
        )
        .expect("valid token regex"),
        db_uri: Regex::new(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:)([^@\s]+)(@)",
        )
        .expect("valid db uri regex"),
        bearer: Regex::new(r"(?i)(\bBearer\s+)([A-Za-z0-9._~+/=-]{16,})")
            .expect("valid bearer regex"),
        kv_quoted: Regex::new(
            r#"(?i)(['"]?[A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|access[_-]?key)['"]?\s*[:=]\s*['"])([^'"\s]{12,})(['"])"#,
        )
        .expect("valid quoted kv regex"),
        kv_unquoted: Regex::new(
            r#"(?i)(\b[A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|access[_-]?key)\s*[:=]\s*)([^\s'",;{}\[\]()]{12,})"#,
        )
        .expect("valid unquoted kv regex"),
    })
}

/// Mask known secret token patterns in text before persistence.
pub fn redact_secrets(input: &str) -> String {
    let p = patterns();
    let s1 = p.pem.replace_all(input, "[REDACTED_PRIVATE_KEY]");
    let s2 = p.tokens.replace_all(&s1, "[REDACTED_SECRET]");
    let s3 = p.db_uri.replace_all(&s2, "${1}[REDACTED_SECRET]${3}");
    let s4 = p.bearer.replace_all(&s3, "${1}[REDACTED_SECRET]");
    let s5 = p.kv_quoted.replace_all(&s4, "${1}[REDACTED_SECRET]${3}");
    let s6 = p.kv_unquoted.replace_all(&s5, "${1}[REDACTED_SECRET]");
    s6.into_owned()
}

/// Return true if a relative path should never be watched or snapshotted.
pub fn is_ignored_or_sensitive_rel(rel: &Path) -> bool {
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    if parts.is_empty() {
        return true;
    }

    // Ignore build/VCS/cache/secrets directories anywhere in the path.
    for dir in &parts[..parts.len().saturating_sub(1)] {
        if matches!(
            dir.as_str(),
            ".git"
                | ".hg"
                | ".svn"
                | ".checkpoints"
                | "target"
                | "node_modules"
                | ".venv"
                | "venv"
                | "__pycache__"
                | ".pytest_cache"
                | ".mypy_cache"
                | ".ruff_cache"
                | "dist"
                | "build"
                | ".next"
                | ".nuxt"
                | "coverage"
                | "secrets"
                | ".worktrees"
                | ".quarantine"
        ) {
            return true;
        }
    }

    let name = parts.last().map(String::as_str).unwrap_or("");
    if matches!(
        name,
        ".env.example"
            | ".env.sample"
            | ".env.template"
            | "tokens.json"
            | "design-tokens.json"
            | "tokens.css"
            | "tokenizer.json"
            | "tokenizer_config.json"
    ) || name.ends_with(".tokens.json")
        || name.ends_with(".example")
        || name.ends_with(".sample")
        || name.ends_with(".template")
    {
        return false;
    }

    if name == ".env"
        || name.starts_with(".env.")
        || matches!(name, ".envrc" | ".npmrc" | ".pypirc" | ".netrc")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
        || name.ends_with(".jks")
        || name.ends_with(".keystore")
        || name.starts_with("id_rsa")
        || name.starts_with("id_ed25519")
        || name.starts_with("id_ecdsa")
        || name.starts_with("secrets.")
        || name.starts_with("secret.")
        || name.starts_with("credentials.")
        || name.starts_with("credential.")
        || name.contains("client_secret")
        || name.contains("service_account")
        || name.contains("service-account")
    {
        return true;
    }

    false
}

/// Return true if a repository carries a private/client isolation marker.
pub fn has_private_marker(repo: &Path) -> bool {
    for marker in [".private-project", ".client-private", ".no-transcripts"] {
        if repo.join(marker).is_file() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_db_uris_and_kv_secrets() {
        let fake_gh = format!("{}{}", "ghp_", "1234567890abcdefghij1234567890");
        let fake_db = format!(
            "{}{}",
            "postgres://admin:", "Sup3rS3cretPass@db.example:5432/app"
        );
        let fake_kv_quoted = format!("{}{}", "OPENAI_API_KEY=\"", "real_secret_value_123456\"");
        let fake_kv_bare = format!("{}{}", "PASSWORD=", "MyBareSecretPass123");
        let combined = format!("{fake_gh} {fake_db} {fake_kv_quoted} {fake_kv_bare}");
        let out = redact_secrets(&combined);
        assert!(!out.contains(&fake_gh));
        assert!(!out.contains("Sup3rS3cretPass"));
        assert!(!out.contains("real_secret_value_123456"));
        assert!(!out.contains("MyBareSecretPass123"));
        assert!(out.contains("[REDACTED_SECRET]"));
    }

    #[test]
    fn sensitive_filter_blocks_secrets_but_keeps_design_tokens() {
        assert!(is_ignored_or_sensitive_rel(Path::new(".env")));
        assert!(is_ignored_or_sensitive_rel(Path::new(".env.local")));
        assert!(is_ignored_or_sensitive_rel(Path::new("secrets/prod.json")));
        assert!(is_ignored_or_sensitive_rel(Path::new("keys/server.pem")));
        assert!(is_ignored_or_sensitive_rel(Path::new(
            ".checkpoints/STATE.md"
        )));
        assert!(!is_ignored_or_sensitive_rel(Path::new(".env.example")));
        assert!(!is_ignored_or_sensitive_rel(Path::new(
            "design/tokens.json"
        )));
        assert!(!is_ignored_or_sensitive_rel(Path::new("src/main.rs")));
    }
}
