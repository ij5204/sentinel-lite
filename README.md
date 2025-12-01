# Sentinel-Lite

**Sentinel-Lite** is a lightweight log-analysis and intrusion-detection tool designed for developers, sysadmins, and security students.  
It processes authentication and access logs, detects suspicious activity (brute-force attacks, probing, rare user agents), and produces structured reports (JSONL, CSV, or HTML).

---

## Features

### 🔍 Log Parsing
- Supports **auth logs** and **Nginx/Apache access logs**
- gzip (`.gz`) handling
- Timestamps, IP extraction, user agent parsing

### 🚨 Detection Modules
- **Brute-force login attempts**
- **Repeated probing** from the same IP
- **Rare / suspicious User-Agents**
- Simple anomaly scoring

### 📊 Reporting
- Structured output in:
  - **JSONL**
  - **CSV**
  - **HTML summary**
- Saves reports to the `reports/` directory

### ⚙️ Configuration
- YAML config file at `config/config.yaml`
- IP whitelist at `config/whitelist.txt`

---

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

## Installation

```bash
git clone https://github.com/yourusername/sentinel-lite.git
cd sentinel-lite
python3 -m venv venv
source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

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


## License

MIT License
