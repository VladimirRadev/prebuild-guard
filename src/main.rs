use clap::{Parser, Subcommand, ValueEnum};
use prebuild_guard::model::{Origin, Severity};
use prebuild_guard::scan::{ScanOptions, ScanResult};
use prebuild_guard::{deps, report, rules, scan};
use std::path::PathBuf;
use std::process::ExitCode;

/// Static scanner for untrusted repositories. It never executes the code it scans.
#[derive(Parser)]
#[command(name = "prebuild-guard", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a directory before you build or install it.
    Scan(ScanArgs),
    /// List every built-in rule (id, severity, title).
    Rules,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Human,
    Json,
    Sarif,
}

/// A severity on the command line (`--fail-on`, `--min-severity`).
#[derive(Clone, Copy, ValueEnum)]
enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(s: SeverityArg) -> Self {
        match s {
            SeverityArg::Info => Severity::Info,
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Directory to scan.
    path: PathBuf,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    format: Format,
    /// Write the report to FILE instead of standard output.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Also scan the sources of the dependencies named in Cargo.lock / package-lock.json.
    #[arg(long)]
    deps: bool,
    /// Scan only the dependency sources, not the repository itself.
    #[arg(long)]
    deps_only: bool,
    /// Do not download dependency sources; use the local cache only.
    #[arg(long)]
    offline: bool,
    /// Extra rule pack (TOML); may be repeated.
    #[arg(long = "rules", value_name = "FILE")]
    rules: Vec<PathBuf>,
    /// Glob of paths to skip; may be repeated.
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// Also scan node_modules/.
    #[arg(long)]
    include_node_modules: bool,
    /// Apply the repository's own .prebuildguardignore. Use it only for a repository you trust;
    /// without it the file is reported (PG-REPO-002) and not applied.
    #[arg(long)]
    respect_ignore_file: bool,
    /// Exit with code 1 when a finding at or above this severity exists (counted before
    /// --min-severity is applied).
    #[arg(long, value_enum, default_value_t = SeverityArg::High)]
    fail_on: SeverityArg,
    /// Write only the findings at or above this severity to the report. The exit code still
    /// counts every finding (see --fail-on).
    #[arg(long, value_enum, default_value_t = SeverityArg::Info)]
    min_severity: SeverityArg,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {}", report::terminal_safe(&format!("{err:#}")));
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
        Command::Rules => {
            for r in rules::all_rule_meta() {
                println!(
                    "{:<14} {:<8} {}",
                    r.id,
                    format!("{:?}", r.severity).to_lowercase(),
                    r.title
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Scan(args) => scan_cmd(args),
    }
}

fn scan_cmd(args: ScanArgs) -> anyhow::Result<ExitCode> {
    let opts = ScanOptions {
        extra_rule_files: args.rules.clone(),
        exclude: args.exclude.clone(),
        include_node_modules: args.include_node_modules,
        respect_ignore_file: args.respect_ignore_file,
        ..ScanOptions::default()
    };
    anyhow::ensure!(
        args.path.is_dir(),
        "{} is not a directory",
        args.path.display()
    );
    let mut result = if args.deps_only {
        ScanResult {
            root: args.path.display().to_string(),
            files_scanned: 0,
            findings: Vec::new(),
            lock_entries: Vec::new(),
        }
    } else {
        scan::scan_path(&args.path, Origin::Repository, &opts)?
    };
    if args.deps || args.deps_only {
        let deps_opts = deps::DepsOptions {
            offline: args.offline,
            ..deps::DepsOptions::default()
        };
        let dep = deps::scan_dependencies(&args.path, &opts, &deps_opts)?;
        result.files_scanned += dep.files_scanned;
        result.findings.extend(dep.findings);
        result.lock_entries.extend(dep.lock_entries);
        scan::sort_findings(&mut result.findings);
    }
    // The exit code is decided on every finding, before --min-severity removes any.
    let threshold: Severity = args.fail_on.into();
    let failed = result.findings.iter().any(|f| f.severity >= threshold);
    let hidden = report::retain_min_severity(&mut result, args.min_severity.into());
    let text = match args.format {
        Format::Human => report::render_human(&result, hidden),
        Format::Json => report::render_json(&result),
        Format::Sarif => report::render_sarif(&result),
    };
    match &args.output {
        Some(path) => std::fs::write(path, text)?,
        None => print!("{text}"),
    }
    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
