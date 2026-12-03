# secret-sweep

<p>
  <a href="https://github.com/byx051/secret-sweep/releases"><img src="https://img.shields.io/github/v/release/byx051/secret-sweep?style=flat-square&labelColor=000&color=222&label=release" alt="release"></a>
  <a href="https://github.com/byx051/secret-sweep/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/byx051/secret-sweep/ci.yml?style=flat-square&labelColor=000&label=tests" alt="tests"></a>
  <img src="https://img.shields.io/badge/rust-2021-222?style=flat-square&labelColor=000" alt="rust">
  <img src="https://img.shields.io/badge/dependencies-0-222?style=flat-square&labelColor=000" alt="zero dependencies">
  <img src="https://img.shields.io/github/license/byx051/secret-sweep?style=flat-square&labelColor=000&color=222" alt="license">
</p>

find leaked api keys, tokens and private keys before someone else does. secret-sweep walks a folder or repo on every core, skips binaries and noise like node_modules and .git, and reports each hit with file, line and a redacted preview. written in rust with zero dependencies, so the binary is small and starts instantly.

## install

binaries for linux, macos (intel and apple silicon) and windows are on [releases](https://github.com/byx051/secret-sweep/releases), or:

```bash
cargo install --git https://github.com/byx051/secret-sweep
```

## use

```
$ secret-sweep ~/projects/bot

  high   .env:1:4
         GitHub token ghp_wz************
  high   src/config.js:12:18
         Telegram bot token 712345************
  low    settings.py:40:18
         high entropy secret assignment q8Zt1L************

  214 files scanned, 3 findings
```

exit code is 1 when anything is found, so drop it into ci or a pre-commit hook:

```bash
secret-sweep --min medium .
```

| flag | |
| --- | --- |
| `--json` | json output |
| `--show` | print secrets in full instead of redacted |
| `--min low\|medium\|high` | minimum severity |
| `--no-generic` | only named token rules |
| `--entropy 3.5` | threshold for generic secrets |
| `--exclude text` | skip paths containing text, repeatable |
| `--rules` | list every rule |

add `secret-sweep:ignore` to a line to silence it.

## what it finds

aws access keys, github tokens (classic and fine grained), gitlab, slack tokens and webhooks, discord webhooks, telegram bot tokens, stripe live keys, google api keys, openai and anthropic keys, npm and pypi tokens, sendgrid, hugging face, json web tokens, pem private keys, and any secret looking variable (`api_key`, `client_secret`, `password` ...) assigned a high entropy value. placeholders like `changeme`, `your_key_here` or `process.env.X` are ignored.

rules are plain prefix plus character class plus length checks, no regex engine, see [`src/rules.rs`](src/rules.rs).

## license

mit
