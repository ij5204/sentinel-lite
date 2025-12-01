# Sentinel Lite

A lightweight log monitoring and threat detection tool for analyzing web server and authentication logs.

## Features

- **Log Parsing**: Support for nginx access logs and auth logs
- **Threat Detection**:
  - Brute-force attack detection
  - Port scanning/probing detection
  - Rare user agent detection
- **Reporting**: Generate reports in JSONL, CSV, and HTML formats
- **Actions**: Automated IP blocking scripts

## Installation

```bash
pip install -r requirements.txt
```

## Configuration

Edit `config/config.yaml` to customize:
- Detection thresholds
- Time windows
- Report formats
- Whitelist IPs

## Usage

Basic usage:
```bash
python -m sentinel.logwatch --auth-log data/sample_auth.log --access-log data/sample_access.log
```

With custom config:
```bash
python -m sentinel.logwatch --config config/config.yaml --auth-log /var/log/auth.log
```

Generate HTML report:
```bash
python -m sentinel.logwatch --auth-log data/sample_auth.log --format html --output reports/threat_report.html
```

## Command Line Options

- `--auth-log PATH`: Path to auth.log file
- `--access-log PATH`: Path to nginx access.log file
- `--config PATH`: Path to config file (default: config/config.yaml)
- `--format FORMAT`: Output format: jsonl, csv, or html (default: jsonl)
- `--output PATH`: Output file path
- `--block`: Execute IP blocking actions
- `--verbose`: Enable verbose logging

## Detection Methods

### Brute-Force Detection
Detects multiple failed authentication attempts from the same IP within a time window.

### Probing Detection
Identifies port scanning or service probing by detecting requests to non-existent endpoints.

### Rare User Agent Detection
Flags suspicious or uncommon user agents that may indicate automated attacks.

## Project Structure

```
sentinel-lite/
├─ sentinel/          # Core modules
├─ config/           # Configuration files
├─ actions/          # Action scripts
├─ data/             # Sample log files
├─ reports/          # Generated reports
└─ tests/            # Unit tests
```

## License

MIT License
