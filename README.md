# rust-log-analyzer

Simple CLI to analyze Nginx/Apache access logs without pulling in heavy tooling. This parses common/combined logs, streams from files or stdin, and prints useful summaries.

## Local Setup
- Prereqs: recent Rust toolchain (`rustup`)
- Optional: `gzip` if you want to produce `.gz` logs; the CLI can read `.gz` directly

Run examples:
```
cargo run -- --input access.log stats
cargo run -- --input access.log.1.gz top paths -n 20
cat access.log | cargo run -- status-codes
```

Global flags:
- `--format {text,json}` unified output format (default: text)
- `--quiet` to hide progress bars

## Commands
- `stats` – totals, bytes, unique IPs, method breakdown
- `top paths|ips|agents` – top N occurrences
- `status-codes` – counts per status code

## Input
- Plain files, `.gz` compressed files, or stdin
- Designed for the combined log format

## Examples
```
cargo run -- --input access.log stats
cargo run -- --input access.log.1.gz top ips -n 50
cat access.log | cargo run -- status-codes
```

## JSON Examples for CLI Output
These examples mirror what the CLI prints, represented as JSON for reference.

`stats`:
```
{
  "requests": 123456,
  "bytes": 987654321,
  "unique_ips": 4321,
  "methods": { "GET": 110000, "POST": 12000, "HEAD": 1456 }
}
```

`top paths -n 5`:
```
[
  { "path": "/", "count": 12000 },
  { "path": "/api/v1/items", "count": 8200 },
  { "path": "/favicon.ico", "count": 5000 },
  { "path": "/login", "count": 4200 },
  { "path": "/api/v1/users", "count": 3900 }
]
```

`top ips -n 3`:
```
[
  { "ip": "203.0.113.11", "count": 2300 },
  { "ip": "198.51.100.5", "count": 1900 },
  { "ip": "192.0.2.44", "count": 1700 }
]
```

`status-codes`:
```
{
  "200": 110000,
  "301": 1200,
  "404": 1800,
  "500": 320
}
```

## Notes
- For custom formats you can point it at stdin after preprocessing
- Output is tab-separated by default; use `--format json` for NDJSON
