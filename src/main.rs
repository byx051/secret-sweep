mod rules;
mod scan;

use scan::{scan_file, walk, Finding, Options};
use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const HELP: &str = "secret-sweep: find leaked api keys, tokens and private keys in files and folders

usage: secret-sweep [options] [path ...]   (default path: .)
  --json              print json
  --show              print secrets in full instead of redacted
  --no-generic        only use the named token rules, skip high entropy assignments
  --entropy <n>       minimum entropy for generic secrets (default 3.5)
  --exclude <text>    skip paths containing this text (repeatable)
  --min <level>       only report low, medium or high and above (default low)
  --rules             list the built in rules
  --no-color          plain output
  -V, --version       print version

exit code is 1 when anything is found, so it drops straight into ci.
add `secret-sweep:ignore` to a line to silence it.";

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut paths: Vec<String> = vec![];
    let (mut json, mut show, mut color) = (false, false, std::io::stdout().is_terminal());
    let mut min = rules::Severity::Low;
    let mut opts = Options::default();
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{HELP}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("secret-sweep {VERSION}");
                return ExitCode::SUCCESS;
            }
            "--rules" => {
                for r in rules::RULES {
                    println!("{:<20} {:<7} {}  ({})", r.id, r.severity.as_str(), r.name, r.prefixes.join(", "));
                }
                println!("telegram-bot-token   high    Telegram bot token");
                println!("jwt                  medium  JSON web token");
                println!("private-key          high    PEM private key");
                println!("generic-secret       low     secret looking name assigned a random looking value");
                return ExitCode::SUCCESS;
            }
            "--json" => json = true,
            "--show" => show = true,
            "--no-color" => color = false,
            "--no-generic" => opts.generic = false,
            "--entropy" => opts.entropy = args.next().and_then(|v| v.parse().ok()).unwrap_or(3.5),
            "--exclude" => opts.exclude.extend(args.next()),
            "--min" => {
                min = match args.next().as_deref() {
                    Some("high") => rules::Severity::High,
                    Some("medium") => rules::Severity::Medium,
                    _ => rules::Severity::Low,
                }
            }
            s if s.starts_with('-') => {
                eprintln!("unknown option {s}\n\n{HELP}");
                return ExitCode::from(2);
            }
            _ => paths.push(a),
        }
    }
    if paths.is_empty() {
        paths.push(".".into());
    }

    let mut files = vec![];
    for p in &paths {
        let (f, _) = walk(Path::new(p), &opts);
        files.extend(f);
    }
    let total = files.len();
    let queue = Arc::new(Mutex::new(files));
    let found = Arc::new(Mutex::new(Vec::<Finding>::new()));
    let opts = Arc::new(opts);
    let workers = thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(16);
    let handles: Vec<_> = (0..workers)
        .map(|_| {
            let (q, f, o) = (queue.clone(), found.clone(), opts.clone());
            thread::spawn(move || loop {
                let Some(p) = q.lock().unwrap().pop() else { break };
                let display = p.to_string_lossy().trim_start_matches("./").replace('\\', "/");
                let hits = scan_file(&p, &display, &o);
                if !hits.is_empty() {
                    f.lock().unwrap().extend(hits);
                }
            })
        })
        .collect();
    for h in handles {
        let _ = h.join();
    }
    let mut found = Arc::try_unwrap(found).unwrap().into_inner().unwrap();
    found.retain(|f| f.severity >= min);
    found.sort_by(|a, b| (&a.file, a.line, a.col).cmp(&(&b.file, b.line, b.col)));

    if json {
        let items: Vec<String> = found
            .iter()
            .map(|f| {
                let s = if show { f.secret.clone() } else { f.redacted() };
                format!(
                    "{{\"rule\":\"{}\",\"name\":\"{}\",\"severity\":\"{}\",\"file\":\"{}\",\"line\":{},\"col\":{},\"secret\":\"{}\"}}",
                    f.rule, f.name, f.severity.as_str(), esc(&f.file), f.line, f.col, esc(&s)
                )
            })
            .collect();
        println!("{{\"files_scanned\":{},\"findings\":[{}]}}", total, items.join(","));
    } else {
        let c = |code: &str, s: &str| if color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() };
        println!();
        for f in &found {
            let sev = match f.severity {
                rules::Severity::High => c("31", "high  "),
                rules::Severity::Medium => c("33", "medium"),
                rules::Severity::Low => c("2", "low   "),
            };
            let s = if show { f.secret.clone() } else { f.redacted() };
            println!("  {} {}:{}:{}", sev, f.file, f.line, f.col);
            println!("         {} {}", c("2", f.name), s);
        }
        let msg = format!("{} file{} scanned, {} finding{}", total, if total == 1 { "" } else { "s" }, found.len(), if found.len() == 1 { "" } else { "s" });
        println!("\n  {}\n", if found.is_empty() { c("32", &msg) } else { c("1", &msg) });
    }
    if found.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

#[cfg(test)]
mod tests {
    use crate::rules::entropy;
    use crate::scan::{scan_line, scan_text, walk, Options};

    fn ids(line: &str) -> Vec<&'static str> {
        scan_line(line, &Options::default()).into_iter().map(|x| x.0).collect()
    }

    // test fixtures are built at runtime so this file does not trip scanners itself
    fn fake(prefix: &str, n: usize) -> String {
        let pool = "aB3dE5fG7hJ9kLmN2pQ4rS6tU8vW0xYz";
        format!("{}{}", prefix, pool.chars().cycle().take(n).collect::<String>())
    }

    #[test]
    fn named_tokens() {
        assert_eq!(ids(&format!("token = \"{}\"", fake("ghp_", 36))), vec!["github-token"]);
        assert_eq!(ids(&format!("AWS={}", fake("AKIA", 16).to_uppercase())), vec!["aws-access-key"]);
        assert_eq!(ids(&fake("AIza", 35)), vec!["google-api"]);
        assert_eq!(ids(&format!("key: {}", fake("sk_live_", 30))), vec!["stripe-live"]);
        assert_eq!(ids(&format!("{}:AA{}", "123456789", fake("", 33))), vec!["telegram-bot-token"]);
    }

    #[test]
    fn wrong_lengths_and_edges_are_ignored() {
        assert!(ids(&fake("ghp_", 20)).is_empty());
        assert!(ids(&format!("x{}", fake("ghp_", 36))).is_empty());
        assert!(ids(&fake("AIza", 40)).is_empty());
    }

    #[test]
    fn jwt_and_private_key() {
        let jwt = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.{}", fake("", 43));
        assert_eq!(ids(&format!("auth: Bearer {jwt}")), vec!["jwt"]);
        let pem = format!("{}BEGIN RSA PRIVATE KEY{}", "-----", "-----");
        assert_eq!(ids(&pem), vec!["private-key"]);
        assert!(ids(&format!("{}BEGIN PUBLIC KEY{}", "-----", "-----")).is_empty());
    }

    #[test]
    fn generic_needs_entropy_and_skips_placeholders() {
        assert_eq!(ids("client_secret = \"q8Zt1LmV0xR7cP2wN5kD\""), vec!["generic-secret"]);
        assert!(ids("password = \"changeme12345\"").is_empty());
        assert!(ids("api_key = \"aaaaaaaaaaaaaaaa\"").is_empty());
        assert!(ids("token = process.env.TOKEN").is_empty());
        assert!(ids("secret = \"your_secret_here_123\"").is_empty());
        assert_eq!(ids("\"api_key\": \"q8Zt1LmV0xR7cP2wN5kD\","), vec!["generic-secret"]);
        assert_eq!(ids("const authToken := 'q8Zt1LmV0xR7cP2wN5kD'"), vec!["generic-secret"]); // secret-sweep:ignore (test fixture)
        // a secret looking word earlier on the line must not adopt an unrelated value
        assert!(ids("<a href=\"https://github.com/byx051/secret-sweep/releases\"><img src=\"https://img.shields.io/x?a=Bq9\">").is_empty());
        assert!(ids("tokens are cool, id = \"q8Zt1LmV0xR7cP2wN5kD\"").is_empty());
    }

    #[test]
    fn ignore_marker() {
        assert!(ids(&format!("{} // secret-sweep:ignore", fake("ghp_", 36))).is_empty());
    }

    #[test]
    fn scan_text_reports_lines() {
        let text = format!("one\ntwo {}\nthree", fake("glpat-", 20));
        let f = scan_text("a.env", &text, &Options::default());
        assert_eq!((f.len(), f[0].line, f[0].col), (1, 2, 5));
        assert!(f[0].redacted().starts_with("glpat-") && f[0].redacted().ends_with('*'));
    }

    #[test]
    fn walk_skips_noise_dirs() {
        let dir = std::env::temp_dir().join(format!("ss-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("node_modules/x.js"), "x").unwrap();
        std::fs::write(dir.join("src/a.py"), "x").unwrap();
        std::fs::write(dir.join("bin.dat"), [0u8, 1, 2]).unwrap();
        let (files, skipped) = walk(&dir, &Options::default());
        assert_eq!(files.len(), 2);
        assert_eq!(skipped, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn entropy_math() {
        assert_eq!(entropy("aaaa"), 0.0);
        assert!((entropy("ab") - 1.0).abs() < 1e-9);
    }
}
