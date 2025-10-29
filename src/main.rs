use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum as ClapValueEnum};
use flate2::read::GzDecoder;
use indicatif::{ProgressBar, ProgressStyle};
use regex::Regex;
use std::{collections::HashMap, fs::File, io::{self, BufRead, BufReader, Read}, path::PathBuf};

#[derive(Parser)]
#[command(name = "rust-log-analyzer")] 
#[command(about = "Fast CLI to analyze web logs", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    #[arg(short, long)]
    input: Vec<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    #[arg(long, default_value_t=false)]
    quiet: bool,
}

#[derive(Subcommand)]
enum Commands {
    Stats,
    Top { #[arg(value_enum)] kind: TopKind, #[arg(short, long, default_value_t = 10)] n: usize },
    StatusCodes,
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ClapValueEnum)]
enum TopKind { Paths, Ips, Agents }

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ClapValueEnum)]
enum Format { Text, Json }

#[derive(Default)]
struct Counters {
    total: u64,
    bytes: u64,
    methods: HashMap<String, u64>,
    statuses: HashMap<u16, u64>,
    paths: HashMap<String, u64>,
    ips: HashMap<String, u64>,
    agents: HashMap<String, u64>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut lines = Vec::new();
    if cli.input.is_empty() {
        let stdin = io::stdin();
        for l in stdin.lock().lines() { lines.push(l?); }
    } else {
        for p in cli.input { read_file_lines(p, &mut lines)?; }
    }
    let re = Regex::new(r"^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] \"(?P<method>\S+) (?P<path>\S+) \S+\" (?P<status>\d{3}) (?P<bytes>\d+|-) \"(?P<ref>[^\"]*)\" \"(?P<agent>[^\"]*)\"")?;
    let re = re.expect("invalid regex");
    let pb = if cli.quiet { None } else {
        let pb = ProgressBar::new(lines.len() as u64);
        pb.set_style(ProgressStyle::with_template("{spinner:.green} {pos}/{len} {bar:40.cyan/blue} {elapsed}").unwrap());
        Some(pb)
    };
    let mut c = Counters::default();
    if let Some(pb) = &pb { for l in lines { if let Some(caps) = re.captures(&l) { update_counters(&mut c, &caps); } pb.inc(1); } pb.finish_and_clear(); } else { for l in lines { if let Some(caps) = re.captures(&l) { update_counters(&mut c, &caps); } } }
    match cli.command {
        Commands::Stats => print_stats(&c, matches!(cli.format, Format::Json)),
        Commands::Top { kind, n } => print_top(&c, kind, n, matches!(cli.format, Format::Json)),
        Commands::StatusCodes => print_status_codes(&c, matches!(cli.format, Format::Json)),
    }
    Ok(())
}

fn read_file_lines(path: PathBuf, out: &mut Vec<String>) -> Result<()> {
    if let Some(ext) = path.extension() { if ext == "gz" { let f = File::open(&path)?; let mut d = GzDecoder::new(f); let mut s = String::new(); d.read_to_string(&mut s)?; out.extend(s.lines().map(|x| x.to_string())); return Ok(()); } }
    let f = File::open(&path)?; let r = BufReader::new(f); for l in r.lines() { out.push(l?); } Ok(())
}

fn update_counters(c: &mut Counters, caps: &regex::Captures) {
    c.total += 1;
    let method = caps.name("method").map(|m| m.as_str()).unwrap_or("");
    *c.methods.entry(method.to_string()).or_insert(0) += 1;
    let status = caps.name("status").and_then(|m| m.as_str().parse::<u16>().ok()).unwrap_or(0);
    *c.statuses.entry(status).or_insert(0) += 1;
    let path = caps.name("path").map(|m| m.as_str()).unwrap_or("");
    *c.paths.entry(path.to_string()).or_insert(0) += 1;
    let ip = caps.name("ip").map(|m| m.as_str()).unwrap_or("");
    *c.ips.entry(ip.to_string()).or_insert(0) += 1;
    let agent = caps.name("agent").map(|m| m.as_str()).unwrap_or("");
    *c.agents.entry(agent.to_string()).or_insert(0) += 1;
    let bytes = caps.name("bytes").map(|m| m.as_str()).unwrap_or("-");
    if let Ok(b) = bytes.parse::<u64>() { c.bytes += b; }
}

fn print_stats(c: &Counters, json: bool) {
    if json {
        let mut methods: Vec<_> = c.methods.iter().collect();
        methods.sort_by_key(|(_, v)| std::cmp::Reverse(**v));
        let methods_obj: std::collections::BTreeMap<_, _> = methods.into_iter().map(|(k,v)| (k.clone(), *v)).collect();
        let out = serde_json::json!({
            "requests": c.total,
            "bytes": c.bytes,
            "unique_ips": c.ips.len(),
            "methods": methods_obj,
        });
        println!("{}", out);
        return;
    }
    println!("requests\t{}", c.total);
    println!("bytes\t{}", c.bytes);
    println!("unique_ips\t{}", c.ips.len());
    let mut methods: Vec<_> = c.methods.iter().collect();
    methods.sort_by_key(|(_, v)| std::cmp::Reverse(**v));
    println!("methods");
    for (m, n) in methods { println!("  {}\t{}", m, n); }
}

fn print_top(c: &Counters, kind: TopKind, n: usize, json: bool) {
    match kind {
        TopKind::Paths => print_kv(&c.paths, n, json),
        TopKind::Ips => print_kv(&c.ips, n, json),
        TopKind::Agents => print_kv(&c.agents, n, json),
    }
}

fn print_kv(m: &HashMap<String, u64>, n: usize, json: bool) {
    let mut v: Vec<_> = m.iter().collect();
    v.sort_by_key(|(_, v)| std::cmp::Reverse(**v));
    if json {
        let arr: Vec<_> = v.into_iter().take(n).map(|(k,c)| serde_json::json!({"key": k, "count": c})).collect();
        println!("{}", serde_json::Value::Array(arr));
        return;
    }
    for (k, c) in v.into_iter().take(n) { println!("{}\t{}", c, k); }
}

fn print_status_codes(c: &Counters, json: bool) {
    let mut v: Vec<_> = c.statuses.iter().collect();
    v.sort_by_key(|(k, _)| **k);
    if json {
        let arr: Vec<_> = v.into_iter().map(|(code,n)| serde_json::json!({"status": code, "count": n})).collect();
        println!("{}", serde_json::Value::Array(arr));
        return;
    }
    for (code, n) in v { println!("{}\t{}", code, n); }
}
