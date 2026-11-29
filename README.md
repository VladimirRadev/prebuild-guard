# prebuild-guard

`prebuild-guard` is a static scanner that you run **before** `cargo build` or `npm install` on a repository you
do not trust: a bounty target, a "test task" from a recruiter, a library from a link. It looks for code that steals
keys (Solana keypairs first of all) or that plants malware, and for the places where a repository can make your
machine run code without asking: build scripts, install scripts, git hooks and editor tasks that run when a folder opens.

**prebuild-guard never executes the code it scans.** It reads files as bytes and text. It never builds,
installs, evaluates or follows anything it scans: symbolic links are reported, not followed.

## Install from source

You need a Rust toolchain (stable, 1.100 or newer).

```sh
git clone <this repository>
cd prebuild-guard
cargo install --path .
```

## Usage

```sh
prebuild-guard scan path/to/untrusted-repo
prebuild-guard scan path/to/repo --format sarif --output results.sarif
prebuild-guard scan path/to/repo --fail-on medium
prebuild-guard rules
```

```
prebuild-guard scan <PATH> [--format human|json|sarif] [--output FILE] [--deps] [--deps-only] [--offline]
    [--rules FILE]... [--exclude GLOB]... [--include-node-modules] [--respect-ignore-file]
    [--fail-on info|low|medium|high|critical]
```

| Option | Meaning |
|---|---|
| `--format` | `human` (default): findings grouped by severity, one line each: `SEVERITY rule_id path:line title`. `json`: the full scan result. `sarif`: SARIF 2.1.0 for GitHub code scanning. |
| `--output FILE` | Write the report to FILE instead of standard output. |
| `--deps`, `--deps-only`, `--offline` | Also scan (or only scan) the source of the dependencies pinned in `Cargo.lock` / `package-lock.json`. `--offline` uses only the local cache. |
| `--rules FILE` | Load an extra rule pack (TOML, same format as `rules/default.toml`). Can be repeated. |
| `--exclude GLOB` | Skip paths, gitignore style: `vendor` skips every `vendor` folder; `/docs` skips only the top-level one. Can be repeated. |
| `--include-node-modules` | Also scan `node_modules/` (skipped by default). |
| `--respect-ignore-file` | Apply the repository's own `.prebuildguardignore`. Without this flag the file is **not** applied, because an untrusted repository could use it to hide files; it is reported as PG-REPO-002 instead. Use the flag only on your own repository. |
| `--fail-on LEVEL` | Exit code 1 when any finding is at or above LEVEL (default `high`). |

Exit codes: `0` = no finding at or above `--fail-on`, `1` = at least one, `2` = error (bad arguments, unreadable path,
invalid rule pack).

What is read: every file under PATH except `node_modules/` (unless asked), `target/` folders that are real cargo build
output (they hold `CACHEDIR.TAG` or `.rustc_info.json`; a planted `target/` folder is scanned), and the inside of `.git/`,
where only `hooks/*` (not `*.sample`), `config` and `info/attributes` are read. Text checks apply to files up to 2 MB;
UTF-16 files are decoded. Snippets in reports are at most 200 characters long. Long base58/base64 runs are shown as
`<redacted>`, and invisible characters are shown as `<U+XXXX>`.

## Rules

Run `prebuild-guard rules` for the full built-in list. Rules from the repository and regex packs:

| Id | Severity | What it flags |
|---|---|---|
| PG-NPM-001 | High / Medium | `package.json` `preinstall`, `install` or `postinstall` script (High) or `prepare` script (Medium): npm runs it on `npm install`. |
| PG-NPM-002 | High | A lifecycle script that uses curl, wget, `node -e`, PowerShell, base64 or a pipe into `sh`. |
| PG-RUST-001 | Info | A Cargo build script (`build.rs` or `package.build`): it runs during `cargo build`. |
| PG-RUST-002 | Info | A procedural macro crate (`[lib] proc-macro = true`): it runs inside the compiler. |
| PG-GIT-001 | High | An active hook in `.git/hooks`. |
| PG-GIT-002 | Medium / High | A `filter=` attribute in `.gitattributes`; High when `.git/config` defines the filter's command. |
| PG-GIT-003 | High / Medium | A `.gitmodules` URL using `ext::`, `file://` or a local path (High), or an unknown host (Medium). |
| PG-GIT-004 | High | `.git/config` sets `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.pager` or a `!` alias. |
| PG-IDE-001 | High | A `.vscode/tasks.json` task with `"runOn": "folderOpen"`. |
| PG-IDE-002 | High / Medium | `devcontainer.json` `initializeCommand` (runs on the host, High) or `postCreate`/`postStart`/`postAttach` command (Medium). |
| PG-BIN-001 | Medium | An ELF, PE or Mach-O executable in the tree. |
| PG-REPO-001 | High | A symbolic link that points outside the scanned folder. |
| PG-REPO-002 | Medium / Info | The repository ships `.prebuildguardignore` (Medium when not applied, Info with `--respect-ignore-file`). |
| PG-SHELL-001 | High | A download piped into a shell: `curl … \| sh`, `sh -c "$(curl …)"`, PowerShell `iwr … \| iex`. |
| PG-OBF-001 | Low | A base64 or hex run of 200+ characters in a source or script file (lock files are ignored). |
| PG-JS-201 | High | `eval(` or `new Function(` within 200 characters of `atob` / `Buffer.from(…, 'base64')`. |
| PG-AI-001 | Medium | Prompt-injection phrases aimed at AI coding agents ("ignore previous instructions", "do not tell the user", …). |
| PG-AI-002 | High / Medium | Zero-width or bidirectional-control characters; High in AI-agent instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`). |
| PG-SEC-001 | Medium | References to secret stores: `~/.ssh`, `id_rsa`, `.aws/credentials`, browser `Login Data` / `Local State`, MetaMask and Phantom extension folders. |

The Rust build-script and JavaScript analyzers (PG-RUST-0xx, PG-JS-0xx), the Solana rules (PG-SOL-xxx) and the
dependency checks (PG-DEP-xxx) are listed by `prebuild-guard rules`.

### Rule packs

```toml
[[rule]]
id = "PG-SHELL-001"
title = "Download piped into a shell"
severity = "high"                 # info | low | medium | high | critical
kinds = ["shell", "package_json"] # optional; file kinds in snake_case
paths = ["**/Makefile"]           # optional globs
pattern = '(?i)\b(curl|wget)\b[^\n|]{0,300}\|\s*(sudo\s+)?(ba|z)?sh\b'
message = "Fetches remote code and runs it in a shell."
```

A rule applies to a file when the file's kind is listed in `kinds` **or** its path matches one of `paths`. With neither
key, the rule applies to every text file. Each rule reports at most 20 matches per file.

## Licence

Apache-2.0 OR MIT, at your option.

## AI use

Code written with AI assistance (Claude), reviewed by the maintainer.
