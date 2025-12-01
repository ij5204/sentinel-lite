# Sentinel Lite - Quick Start Guide

## Installation

### Basic Installation
```bash
pip install -r requirements.txt
```

### Development Installation
```bash
pip install -e .
```

## Quick Start

### 1. Run Demo
```bash
python demo.py
```

### 2. Analyze Your Logs

#### Auth Logs Only
```bash
python -m sentinel.logwatch --auth-log /var/log/auth.log
```

#### Access Logs Only
```bash
python -m sentinel.logwatch --access-log /var/log/nginx/access.log
```

#### Both Logs
```bash
python -m sentinel.logwatch \
  --auth-log /var/log/auth.log \
  --access-log /var/log/nginx/access.log
```

### 3. Generate Different Report Formats

#### JSONL (default)
```bash
python -m sentinel.logwatch \
  --auth-log data/sample_auth.log \
  --format jsonl \
  --output reports/threats.jsonl
```

#### CSV
```bash
python -m sentinel.logwatch \
  --auth-log data/sample_auth.log \
  --format csv \
  --output reports/threats.csv
```

#### HTML
```bash
python -m sentinel.logwatch \
  --auth-log data/sample_auth.log \
  --format html \
  --output reports/threats.html
```

## Configuration

Edit `config/config.yaml` to customize detection thresholds:

```yaml
brute_force:
  threshold: 5              # Number of failed attempts
  time_window: "5m"         # Time window

probing:
  threshold: 10             # Unique paths accessed
  not_found_threshold: 5    # Number of 404s

rare_user_agent:
  min_occurrence: 2
  rare_threshold: 0.01      # 1% threshold
```

## Whitelist

Add trusted IPs to `config/whitelist.txt`:

```
# Internal network
192.168.1.0/24
127.0.0.1

# Office IP
203.0.113.10
```

## Automated Blocking

To automatically block detected IPs (requires root):

```bash
sudo python -m sentinel.logwatch \
  --auth-log /var/log/auth.log \
  --block
```

This will execute `actions/block_ips.sh` to block high-severity threats.

## Running Tests

```bash
python -m unittest tests.test_parsers -v
```

## Scheduling with Cron

Add to crontab to run every hour:

```bash
0 * * * * /usr/bin/python3 /path/to/sentinel-lite/sentinel/logwatch.py --auth-log /var/log/auth.log --access-log /var/log/nginx/access.log --format html --output /var/www/html/threats.html
```

## Common Use Cases

### 1. Monitor SSH Brute-Force Attacks
```bash
python -m sentinel.logwatch --auth-log /var/log/auth.log --format html
```

### 2. Detect Web Scanners
```bash
python -m sentinel.logwatch --access-log /var/log/nginx/access.log
```

### 3. Daily Security Report
```bash
python -m sentinel.logwatch \
  --auth-log /var/log/auth.log \
  --access-log /var/log/nginx/access.log \
  --format html \
  --output /var/reports/security-$(date +%Y%m%d).html
```

### 4. Alert on High-Severity Threats
```bash
#!/bin/bash
python -m sentinel.logwatch --auth-log /var/log/auth.log --format jsonl | \
  jq 'select(.severity=="high")' | \
  mail -s "Security Alert" admin@example.com
```

## Troubleshooting

### Permission Denied
If you get permission errors reading logs:
```bash
sudo chmod +r /var/log/auth.log
# Or run as root
sudo python -m sentinel.logwatch --auth-log /var/log/auth.log
```

### No Threats Detected
- Check your whitelist - you may have accidentally whitelisted all IPs
- Verify log format matches expected format
- Use `--verbose` flag for debugging

### Module Not Found
Make sure you're in the project directory or install the package:
```bash
pip install -e .
```

## Getting Help

Run with `--help` to see all options:
```bash
python -m sentinel.logwatch --help
```
