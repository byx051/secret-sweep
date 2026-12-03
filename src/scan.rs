use crate::rules::{entropy, Class, Severity, RULES};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub rule: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub secret: String,
}

impl Finding {
    pub fn redacted(&self) -> String {
        let keep: String = self.secret.chars().take(6).collect();
        format!("{}{}", keep, "*".repeat(self.secret.chars().count().saturating_sub(6).min(12)))
    }
}

pub struct Options {
    pub entropy: f64,
    pub generic: bool,
    pub max_bytes: u64,
    pub exclude: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options { entropy: 3.5, generic: true, max_bytes: 5 << 20, exclude: vec![] }
    }
}

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".next", ".cache"];
const IGNORE_MARK: &str = "secret-sweep:ignore";
const GENERIC_KEYS: &[&str] = &["api_key", "apikey", "api-key", "secret", "token", "password", "passwd", "pwd", "auth", "private_key", "access_key", "client_secret", "webhook"];
const PLACEHOLDERS: &[&str] = &["example", "changeme", "your_", "your-", "xxxx", "placeholder", "dummy", "<", "${", "{{", "process.env", "os.environ", "getenv", "redacted", "****"];

fn boundary_ok(line: &[u8], start: usize) -> bool {
    start == 0 || !(line[start - 1].is_ascii_alphanumeric() || line[start - 1] == b'_')
}

fn take(line: &[u8], from: usize, class: Class) -> usize {
    let mut end = from;
    while end < line.len() && class.has(line[end]) {
        end += 1;
    }
    end
}

/// scan one line, returning (rule id, name, severity, column, secret)
pub fn scan_line(line: &str, opts: &Options) -> Vec<(&'static str, &'static str, Severity, usize, String)> {
    let mut out = vec![];
    if line.contains(IGNORE_MARK) {
        return out;
    }
    let b = line.as_bytes();
    let mut covered: Vec<(usize, usize)> = vec![];

    for rule in RULES {
        for p in rule.prefixes {
            let mut from = 0;
            while let Some(i) = line[from..].find(p) {
                let start = from + i;
                from = start + p.len();
                // url based rules may sit right after "https://", token rules need a clean left edge
                if !p.contains('/') && !boundary_ok(b, start) {
                    continue;
                }
                let end = take(b, start + p.len(), rule.class);
                let body = end - start - p.len();
                if body < rule.min || body > rule.max {
                    continue;
                }
                // exact length tokens must not continue as a longer word
                if rule.min == rule.max && end < b.len() && (b[end].is_ascii_alphanumeric()) {
                    continue;
                }
                out.push((rule.id, rule.name, rule.severity, start + 1, line[start..end].to_string()));
                covered.push((start, end));
            }
        }
    }

    // telegram bot token: 8-10 digits, ":AA", 33 more chars
    let mut from = 0;
    while let Some(i) = line[from..].find(":AA") {
        let colon = from + i;
        from = colon + 3;
        let mut ds = colon;
        while ds > 0 && b[ds - 1].is_ascii_digit() {
            ds -= 1;
        }
        let digits = colon - ds;
        let end = take(b, colon + 1, Class::Base64Url);
        if (8..=10).contains(&digits) && boundary_ok(b, ds) && end - colon - 1 == 35 {
            out.push(("telegram-bot-token", "Telegram bot token", Severity::High, ds + 1, line[ds..end].to_string()));
            covered.push((ds, end));
        }
    }

    // json web token
    let mut from = 0;
    while let Some(i) = line[from..].find("eyJ") {
        let start = from + i;
        from = start + 3;
        if !boundary_ok(b, start) {
            continue;
        }
        let end = take(b, start, Class::Dotted);
        let tok = &line[start..end];
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3 && parts[1].starts_with("eyJ") && parts.iter().all(|p| p.len() >= 10) {
            out.push(("jwt", "JSON web token", Severity::Medium, start + 1, tok.to_string()));
            covered.push((start, end));
            from = end;
        }
    }

    if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") && !line.contains("PUBLIC") {
        let s = line.find("-----BEGIN").unwrap();
        let e = line.find("PRIVATE KEY-----").unwrap() + 16;
        out.push(("private-key", "private key", Severity::High, s + 1, line[s..e.max(s)].to_string()));
        return out;
    }

    if opts.generic && out.is_empty() {
        if let Some(f) = generic(line, opts.entropy) {
            if !covered.iter().any(|(s, e)| f.0 >= *s && f.0 < *e) {
                out.push(("generic-secret", "high entropy secret assignment", Severity::Low, f.0 + 1, f.1));
            }
        }
    }
    out
}

/// key = "value" or key: 'value' where the key name looks secret and the value looks random.
/// the operator has to follow the key name directly, so `secret-sweep ... src="https://..."` does not count.
fn generic(line: &str, min_entropy: f64) -> Option<(usize, String)> {
    let lower = line.to_ascii_lowercase();
    let lb = lower.as_bytes();
    for k in GENERIC_KEYS {
        let mut from = 0;
        while let Some(i) = lower[from..].find(k) {
            let start = from + i;
            from = start + k.len();
            if start > 0 && (lb[start - 1].is_ascii_alphanumeric()) && lb[start - 1] != b'_' {
                continue;
            }
            // rest of the identifier, then an optional closing quote, spaces and the operator
            let mut j = start + k.len();
            while j < lb.len() && (lb[j].is_ascii_alphanumeric() || lb[j] == b'_' || lb[j] == b'-' || lb[j] == b'.') {
                j += 1;
            }
            if j < lb.len() && matches!(lb[j], b'"' | b'\'') {
                j += 1;
            }
            while j < lb.len() && lb[j] == b' ' {
                j += 1;
            }
            if j + 1 < lb.len() && lb[j] == b':' && lb[j + 1] == b'=' {
                j += 1;
            }
            if j >= lb.len() || !matches!(lb[j], b'=' | b':') {
                continue;
            }
            j += 1;
            if j < lb.len() && lb[j] == b'>' {
                j += 1;
            }
            while j < lb.len() && lb[j] == b' ' {
                j += 1;
            }
            if let Some(v) = quoted(line, j, min_entropy) {
                return Some((j, v));
            }
        }
    }
    None
}

fn quoted(line: &str, at: usize, min_entropy: f64) -> Option<String> {
    let rest = &line[at..];
    let q = rest.chars().next()?;
    if q != '"' && q != '\'' && q != '`' {
        return None;
    }
    let inner = &rest[1..];
    let val = &inner[..inner.find(q)?];
    let lv = val.to_ascii_lowercase();
    if val.len() < 12 || val.len() > 200 || val.contains(' ') || val.contains("://") || PLACEHOLDERS.iter().any(|p| lv.contains(p)) {
        return None;
    }
    let kinds = [val.bytes().any(|c| c.is_ascii_lowercase()), val.bytes().any(|c| c.is_ascii_uppercase()), val.bytes().any(|c| c.is_ascii_digit())];
    if kinds.iter().filter(|&&k| k).count() < 2 || entropy(val) < min_entropy {
        return None;
    }
    Some(val.to_string())
}

fn is_binary(buf: &[u8]) -> bool {
    buf.iter().take(8192).any(|&c| c == 0)
}

pub fn scan_text(name: &str, text: &str, opts: &Options) -> Vec<Finding> {
    let mut out = vec![];
    for (n, line) in text.lines().enumerate() {
        for (rule, rname, sev, col, secret) in scan_line(line, opts) {
            out.push(Finding { rule, name: rname, severity: sev, file: name.to_string(), line: n + 1, col, secret });
        }
    }
    out
}

pub fn scan_file(path: &Path, display: &str, opts: &Options) -> Vec<Finding> {
    let Ok(meta) = fs::metadata(path) else { return vec![] };
    if meta.len() > opts.max_bytes {
        return vec![];
    }
    let mut buf = vec![];
    if fs::File::open(path).and_then(|mut f| f.read_to_end(&mut buf)).is_err() || is_binary(&buf) {
        return vec![];
    }
    scan_text(display, &String::from_utf8_lossy(&buf), opts)
}

pub fn walk(root: &Path, opts: &Options) -> (Vec<PathBuf>, usize) {
    let mut files = vec![];
    let mut stack = vec![root.to_path_buf()];
    let mut skipped = 0;
    while let Some(dir) = stack.pop() {
        if dir.is_file() {
            files.push(dir);
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            let rel = p.to_string_lossy().replace('\\', "/");
            if opts.exclude.iter().any(|x| rel.contains(x.as_str())) {
                skipped += 1;
                continue;
            }
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if SKIP_DIRS.contains(&name.as_str()) {
                    skipped += 1;
                } else {
                    stack.push(p);
                }
            } else if ft.is_file() {
                files.push(p);
            }
        }
    }
    files.sort();
    (files, skipped)
}
