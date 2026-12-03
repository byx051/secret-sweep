//! detection rules. no regex crate: every rule is a literal prefix plus a
//! character class and a length range, which is fast and easy to audit.

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Class {
    Alnum,
    UpperNum,
    Base64Url, // A-Z a-z 0-9 _ -
    Dotted,    // Base64Url plus .
    Path,      // Base64Url plus /
}

impl Class {
    pub fn has(self, c: u8) -> bool {
        let base = c.is_ascii_alphanumeric();
        match self {
            Class::Alnum => base,
            Class::UpperNum => c.is_ascii_uppercase() || c.is_ascii_digit(),
            Class::Base64Url => base || c == b'_' || c == b'-',
            Class::Dotted => base || c == b'_' || c == b'-' || c == b'.',
            Class::Path => base || c == b'_' || c == b'-' || c == b'/',
        }
    }
}

pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    pub prefixes: &'static [&'static str],
    pub class: Class,
    pub min: usize,
    pub max: usize,
    pub severity: Severity,
}

#[derive(Clone, Copy, PartialEq, PartialOrd, Debug)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

use Severity::*;

pub const RULES: &[Rule] = &[
    Rule { id: "aws-access-key", name: "AWS access key id", prefixes: &["AKIA", "ASIA"], class: Class::UpperNum, min: 16, max: 16, severity: High },
    Rule { id: "github-token", name: "GitHub token", prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], class: Class::Alnum, min: 36, max: 36, severity: High },
    Rule { id: "github-pat", name: "GitHub fine grained token", prefixes: &["github_pat_"], class: Class::Base64Url, min: 82, max: 82, severity: High },
    Rule { id: "gitlab-token", name: "GitLab token", prefixes: &["glpat-"], class: Class::Base64Url, min: 20, max: 20, severity: High },
    Rule { id: "slack-token", name: "Slack token", prefixes: &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"], class: Class::Base64Url, min: 10, max: 120, severity: High },
    Rule { id: "slack-webhook", name: "Slack webhook", prefixes: &["https://hooks.slack.com/services/"], class: Class::Path, min: 20, max: 80, severity: Medium },
    Rule { id: "discord-webhook", name: "Discord webhook", prefixes: &["discord.com/api/webhooks/", "discordapp.com/api/webhooks/"], class: Class::Path, min: 60, max: 120, severity: Medium },
    Rule { id: "stripe-live", name: "Stripe live key", prefixes: &["sk_live_", "rk_live_"], class: Class::Alnum, min: 24, max: 120, severity: High },
    Rule { id: "google-api", name: "Google API key", prefixes: &["AIza"], class: Class::Base64Url, min: 35, max: 35, severity: Medium },
    Rule { id: "openai-key", name: "OpenAI key", prefixes: &["sk-proj-", "sk-svcacct-"], class: Class::Base64Url, min: 40, max: 200, severity: High },
    Rule { id: "anthropic-key", name: "Anthropic key", prefixes: &["sk-ant-"], class: Class::Base64Url, min: 40, max: 200, severity: High },
    Rule { id: "npm-token", name: "npm token", prefixes: &["npm_"], class: Class::Alnum, min: 36, max: 36, severity: High },
    Rule { id: "pypi-token", name: "PyPI token", prefixes: &["pypi-AgEIcHlwaS5vcmc"], class: Class::Base64Url, min: 50, max: 300, severity: High },
    Rule { id: "sendgrid-key", name: "SendGrid key", prefixes: &["SG."], class: Class::Dotted, min: 66, max: 66, severity: High },
    Rule { id: "huggingface-token", name: "Hugging Face token", prefixes: &["hf_"], class: Class::Alnum, min: 34, max: 34, severity: Medium },
];

/// shannon entropy in bits per character
pub fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / n;
        -p * p.log2()
    }).sum()
}
