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
prebuild-guard scan path/to/repo --min-severity high
prebuild-guard rules
```

```
prebuild-guard scan <PATH> [--format human|json|sarif] [--output FILE] [--deps] [--deps-only] [--offline]
    [--rules FILE]... [--exclude GLOB]... [--include-node-modules] [--respect-ignore-file]
    [--fail-on info|low|medium|high|critical] [--min-severity info|low|medium|high|critical]
```

| Option | Meaning |
|---|---|
| `--format` | `human` (default): findings grouped by severity, one line each: `SEVERITY rule_id path:line title`. `json`: the full scan result. `sarif`: SARIF 2.1.0 for GitHub code scanning. |
| `--output FILE` | Write the report to FILE instead of standard output. |
| `--deps`, `--deps-only`, `--offline` | Also scan (or only scan) the source of the dependencies pinned in `Cargo.lock` and `package-lock.json` (or `npm-shrinkwrap.json`, which npm installs from when it exists). `yarn.lock`, `pnpm-lock.yaml`, `bun.lock*` and lock files below the root are reported as not scanned (PG-DEP-002). `--offline` uses only the local cache. |
| `--rules FILE` | Load an extra rule pack (TOML, same format as `rules/default.toml`). Can be repeated. |
| `--exclude GLOB` | Skip paths, gitignore style: `vendor` skips every `vendor` folder; `/docs` skips only the top-level one. Can be repeated. |
| `--include-node-modules` | Also scan `node_modules/` (skipped by default). |
| `--respect-ignore-file` | Apply the repository's own `.prebuildguardignore`. Without this flag the file is **not** applied, because an untrusted repository could use it to hide files; it is reported as PG-REPO-002 instead. Use the flag only on your own repository. |
| `--fail-on LEVEL` | Exit code 1 when any finding is at or above LEVEL (default `high`). |
| `--min-severity LEVEL` | Write only the findings at or above LEVEL to the report, in every format (default `info`: all findings). The human report's summary line says how many were left out, for example `2 finding(s) (2 high; 1 below high not shown)`. The filter does not change the exit code: `--fail-on` counts every finding, so a High finding still exits 1 with `--min-severity critical`. |

Exit codes: `0` = no finding at or above `--fail-on`, `1` = at least one (whether or not `--min-severity` shows it),
`2` = error (bad arguments, unreadable path, invalid rule pack).

What is read: every file under PATH except `node_modules/` (unless asked), `target/` folders that are real cargo build
output (they hold `CACHEDIR.TAG` or `.rustc_info.json`; a planted `target/` folder is scanned, and a skipped one is reported
as PG-REPO-003), and the inside of `.git/`, where only `hooks/*` (not `*.sample`), `config` and `info/attributes` are read.
Inside a skipped `target/` or `node_modules/` folder, the files that run anyway are still read: build scripts and the files
they load, files that npm lifecycle scripts, VS Code tasks or dev container commands run, and `package.build` paths.
Dependency scans never skip `target/`. Embedded bare git repositories (a folder with `HEAD`, `objects/` and `refs/`) and the
folder a `.git` file points to (`gitdir: <path>`, inside PATH) are read like `.git/`.

Text checks read at most 2 MB of each file; a longer text file is checked on its first 2 MB and reported as PG-REPO-004.
Files that are parsed structurally (`package.json`, `Cargo.toml`, `Cargo.lock`, `package-lock.json`, `npm-shrinkwrap.json`,
`.gitmodules`, `.gitattributes`, git config files, `.vscode/tasks.json`, `devcontainer.json`) are read in full up to 16 MB,
so padding cannot push a script out of view; a larger one is reported as PG-REPO-004 at High, and a larger lock file is not
used for `--deps` (PG-DEP-002).
A file with NUL bytes is still text when the rest is valid UTF-8 (the NULs are removed), so a NUL byte cannot hide a script.
UTF-16 files are decoded. Snippets in reports are at most 200 characters long. Long base58/base64 runs are shown as
`<redacted>`, and invisible characters are shown as `<U+XXXX>`. The human report also writes control characters in file
names (for example terminal escape sequences) as `<U+XXXX>`; JSON and SARIF keep the real names.

SARIF locations are relative to the current working directory, so GitHub code scanning finds them when PATH is a
subfolder. Findings inside a dependency's source point at the lock file entry of that dependency; the `deps/...` path is in
the message and in a logical location.

## Rules

Run `prebuild-guard rules` for the full built-in list. Rules from the repository and regex packs:

| Id | Severity | What it flags |
|---|---|---|
| PG-NPM-001 | Medium | A `package.json` script that npm runs on `npm install`: `preinstall`, `install`, `postinstall`, `prepublish`, `preprepare`, `prepare` or `postprepare`. |
| PG-NPM-002 | High | A lifecycle script that uses curl, wget, `node -e`, PowerShell, base64 or a pipe into `sh`. |
| PG-NPM-003 | Medium | A `binding.gyp` next to `package.json`: `npm install` runs node-gyp, which builds native code. |
| PG-RUST-001 | Info | A Cargo build script (`build.rs` next to a `[package]` Cargo.toml, or `package.build`): it runs during `cargo build`. |
| PG-RUST-002 | Info | A procedural macro crate (`[lib] proc-macro = true`): it runs inside the compiler. |
| PG-GIT-001 | High | An active hook in `.git/hooks` (or in an embedded bare repository or `gitdir:` target). |
| PG-GIT-002 | Medium / High / Info | A `filter=` attribute in `.gitattributes`; High when `.git/config` defines the filter's command; Info for `filter=lfs` with the standard git-lfs commands. |
| PG-GIT-003 | High / Medium | A `.gitmodules` URL using `ext::`, `file://` or a local path (High), or an unknown host (Medium). |
| PG-GIT-004 | High | A git config key that runs a command: `core.hooksPath`, `core.fsmonitor` (a command, not a boolean), `core.sshCommand`, `core.pager`, `core.editor`, `core.gitProxy`, `diff.external`, `diff.<driver>.textconv`, `merge.<driver>.driver`, `filter.<driver>.process`, `credential.helper`, `gpg.program`, `sequence.editor`, or a `!` alias. |
| PG-GIT-005 | Medium / High | `include.path` or `includeIf.<condition>.path` in a git config; High when the included repository file sets a PG-GIT-004 key. |
| PG-IDE-001 | High | A `.vscode/tasks.json` task with `"runOn": "folderOpen"`. |
| PG-IDE-002 | High / Medium | `devcontainer.json` `initializeCommand` (runs on the host, High) or `onCreate`/`updateContent`/`postCreate`/`postStart`/`postAttach` command (Medium). |
| PG-BIN-001 | Low / Medium | An ELF, PE or Mach-O executable in the tree (Low); Medium when it is a git hook or an npm lifecycle script, a VS Code task or a dev container command runs it. |
| PG-REPO-001 | High | A symbolic link that points outside the scanned folder. |
| PG-REPO-002 | Medium / Info | The repository ships `.prebuildguardignore` (Medium when not applied, Info with `--respect-ignore-file`). |
| PG-REPO-003 | Low | A cargo build directory was skipped (with its file count). |
| PG-REPO-004 | Low / Medium / High | A text file over the size limit was checked only on its first part; Medium when a build or install step runs it; High for a manifest (see above) over 16 MB. |
| PG-SHELL-001 | High | A download piped into a shell (`curl … \| sh`, `sh -c "$(curl …)"`, PowerShell `iwr … \| iex`) in shell scripts, package.json, git hooks, VS Code tasks, dev containers, Makefiles and source files. Never in Markdown or other docs. |
| PG-SHELL-002 | Medium | The same in `.github/workflows/*.yml` and Dockerfiles, where installing a toolchain this way is common. |
| PG-OBF-001 | Low | A base64 or hex run of 200+ characters in a source or script file (lock files are ignored). |
| PG-JS-201 | High | `eval(` or `new Function(` within 200 characters of `atob` / `Buffer.from(…, 'base64')`. |
| PG-AI-001 | Medium | Prompt-injection phrases aimed at AI coding agents ("ignore previous instructions", "do not tell the user", …). |
| PG-AI-002 | High / Medium | Zero-width, bidirectional-control and tag characters (U+E0000–U+E007F, U+061C, U+180E, …); High in AI-agent instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.clinerules` and `.clinerules/`, `.github/copilot-instructions.md`). A joiner inside an emoji sequence (👨‍🦰) is not reported. |
| PG-SEC-001 | Low | References to secret stores: `~/.ssh`, `id_rsa`, `.aws/credentials`, browser `Login Data` / `Local State`, MetaMask and Phantom extension folders. Comment lines are skipped. |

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
key, the rule applies to every text file. Each rule reports at most 20 matches per file. `skip_comment_lines = true` drops
matches on lines whose first non-space characters are `//`, `#`, `*` or `/*`.

## GitHub Action

```yaml
- uses: actions/checkout@<sha>
  with:
    persist-credentials: false
- uses: <owner>/prebuild-guard@<sha>
  with:
    path: .
    deps: true
    fail-on: high
    min-severity: medium
    exclude: |
      tests/**
      vendor/**
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan, relative to the workspace. |
| `deps` | `true` | Also download, verify and scan the dependency sources. |
| `fail-on` | `high` | Fail the step when a finding at or above this severity exists. |
| `min-severity` | `medium` | Show only findings at or above this severity in the log and in the SARIF upload (passed as `--min-severity` to both scanner runs). `fail-on` still counts every finding; set `min-severity` at or below `fail-on` to see every finding that can fail the step. |
| `respect-ignore-file` | `false` | Apply the scanned repository's own `.prebuildguardignore`. Keep `false` for code you do not trust. |
| `exclude` | (empty) | Paths to skip, one glob per line; each line becomes one `--exclude`. |
| `upload-sarif` | `true` | Upload the SARIF report to code scanning (needs `security-events: write`). |

The action never runs code from the scanned repository, and it is set up so the checkout cannot make it do so. The scanner
is built in the action's own folder with `RUSTUP_TOOLCHAIN=stable`: otherwise rustup would honour a `rust-toolchain.toml`
in the checkout, and a toolchain `path` there could be the repository's own `cargo`, which would run before the scan and
could plant a fake scanner. The scanner is installed under `$RUNNER_TEMP` and called by that absolute path, never looked
up on `PATH`. Inputs reach the scripts only through environment variables.

## Licence

Apache-2.0 OR MIT, at your option.

## AI use

Code written with AI assistance (Claude), reviewed by the maintainer.
