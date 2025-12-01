"""
Sentinel Lite - Main entrypoint
"""

import argparse
import sys
import yaml
import logging
from pathlib import Path
from datetime import timedelta

from .parsers import parse_nginx_log, parse_auth_log, iter_parsed_logs
from .detectors import BruteForceDetector, ProbingDetector, RareUserAgentDetector
from .report import write_jsonl_report, write_csv_report, write_html_report
from .utils import load_whitelist, parse_time_window


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('sentinel')


def load_config(config_path: str) -> dict:
    """Load configuration from YAML file."""
    with open(config_path, 'r') as f:
        return yaml.safe_load(f)


def analyze_auth_logs(auth_log_path: str, config: dict, whitelist: set):
    """Analyze authentication logs for brute-force attacks."""
    logger.info(f"Analyzing auth logs: {auth_log_path}")
    
    threshold = config.get('brute_force', {}).get('threshold', 5)
    time_window_str = config.get('brute_force', {}).get('time_window', '5m')
    time_window = parse_time_window(time_window_str)
    
    detector = BruteForceDetector(threshold=threshold, time_window=time_window)
    
    count = 0
    for entry in iter_parsed_logs(auth_log_path, parse_auth_log):
        detector.add_event(
            ip=entry['ip'],
            timestamp=entry['timestamp'],
            user=entry['user'],
            event_type=entry['event_type']
        )
        count += 1
    
    logger.info(f"Processed {count} auth log entries")
    return detector


def analyze_access_logs(access_log_path: str, config: dict, whitelist: set):
    """Analyze nginx access logs for probing and rare user agents."""
    logger.info(f"Analyzing access logs: {access_log_path}")
    
    probing_threshold = config.get('probing', {}).get('threshold', 10)
    not_found_threshold = config.get('probing', {}).get('not_found_threshold', 5)
    
    probing_detector = ProbingDetector(
        threshold=probing_threshold,
        not_found_threshold=not_found_threshold
    )
    
    ua_detector = RareUserAgentDetector(
        min_occurrence=config.get('rare_user_agent', {}).get('min_occurrence', 2),
        rare_threshold=config.get('rare_user_agent', {}).get('rare_threshold', 0.01)
    )
    
    count = 0
    for entry in iter_parsed_logs(access_log_path, parse_nginx_log):
        probing_detector.add_request(
            ip=entry['ip'],
            timestamp=entry['timestamp'],
            path=entry['path'],
            status=entry['status']
        )
        
        ua_detector.add_request(
            ip=entry['ip'],
            user_agent=entry['user_agent'],
            timestamp=entry['timestamp']
        )
        count += 1
    
    logger.info(f"Processed {count} access log entries")
    return probing_detector, ua_detector


def main():
    """Main entrypoint."""
    parser = argparse.ArgumentParser(
        description='Sentinel Lite - Log monitoring and threat detection'
    )
    
    parser.add_argument('--auth-log', help='Path to auth.log file')
    parser.add_argument('--access-log', help='Path to nginx access.log file')
    parser.add_argument('--config', default='config/config.yaml',
                       help='Path to configuration file (default: config/config.yaml)')
    parser.add_argument('--format', choices=['jsonl', 'csv', 'html'], default='jsonl',
                       help='Output format (default: jsonl)')
    parser.add_argument('--output', help='Output file path')
    parser.add_argument('--block', action='store_true', help='Execute IP blocking actions')
    parser.add_argument('--verbose', action='store_true', help='Enable verbose logging')
    
    args = parser.parse_args()
    
    if args.verbose:
        logger.setLevel(logging.DEBUG)
    
    # Check if at least one log file is provided
    if not args.auth_log and not args.access_log:
        print("\nERROR: At least one log file must be provided.")
        print("\nUsage:")
        print("  python -m sentinel.logwatch --auth-log /var/log/auth.log")
        print("  python -m sentinel.logwatch --access-log /var/log/nginx/access.log")
        print("\nFor demo:")
        print("  python demo.py\n")
        sys.exit(1)
    
    # Load configuration
    try:
        config = load_config(args.config)
        if args.verbose:
            logger.info(f"Loaded configuration from {args.config}")
    except FileNotFoundError:
        if args.verbose:
            logger.warning(f"Config file not found: {args.config}, using defaults")
        config = {}
    except Exception as e:
        print(f"\nWARNING: Could not load config file: {e}")
        print("Using default settings.\n")
        config = {}
    
    # Load whitelist
    whitelist_path = config.get('whitelist_file', 'config/whitelist.txt')
    whitelist = load_whitelist(whitelist_path)
    if args.verbose:
        logger.info(f"Loaded {len(whitelist)} whitelisted IPs")
    
    # Collect all threats
    all_threats = []
    
    print("\nStarting analysis...")
    
    # Analyze auth logs if provided
    if args.auth_log:
        try:
            if args.verbose:
                print(f"Analyzing auth log: {args.auth_log}")
            bf_detector = analyze_auth_logs(args.auth_log, config, whitelist)
            bf_threats = bf_detector.detect(whitelist)
            all_threats.extend(bf_threats)
            if args.verbose:
                logger.info(f"Detected {len(bf_threats)} brute-force threats")
        except Exception as e:
            print(f"WARNING: Could not analyze auth log: {e}")
            if args.verbose:
                import traceback
                traceback.print_exc()
    
    # Analyze access logs if provided
    if args.access_log:
        try:
            if args.verbose:
                print(f"Analyzing access log: {args.access_log}")
            probing_detector, ua_detector = analyze_access_logs(
                args.access_log, config, whitelist
            )
            
            probing_threats = probing_detector.detect(whitelist)
            all_threats.extend(probing_threats)
            if args.verbose:
                logger.info(f"Detected {len(probing_threats)} probing threats")
            
            ua_threats = ua_detector.detect(whitelist)
            all_threats.extend(ua_threats)
            if args.verbose:
                logger.info(f"Detected {len(ua_threats)} rare user agent threats")
        except Exception as e:
            print(f"WARNING: Could not analyze access log: {e}")
            if args.verbose:
                import traceback
                traceback.print_exc()
    
    # Generate report
    if args.verbose:
        logger.info(f"Total threats detected: {len(all_threats)}")
    
    if args.output:
        output_path = args.output
    else:
        ext_map = {'jsonl': 'jsonl', 'csv': 'csv', 'html': 'html'}
        output_path = f"reports/threats.{ext_map[args.format]}"
    
    try:
        if args.format == 'jsonl':
            write_jsonl_report(all_threats, output_path)
        elif args.format == 'csv':
            write_csv_report(all_threats, output_path)
        elif args.format == 'html':
            write_html_report(all_threats, output_path)
        
        if args.verbose:
            logger.info(f"Report written to {output_path}")
    except Exception as e:
        print(f"\nERROR: Could not save report: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)
    
    # Execute blocking actions if requested
    if args.block and all_threats:
        print()
        print("Executing IP blocking actions...")
        
        ips_to_block = set()
        for threat in all_threats:
            if threat.get('severity') == 'high':
                ips_to_block.add(threat['ip'])
        
        if ips_to_block:
            print(f"Blocking {len(ips_to_block)} high-severity IP address{'es' if len(ips_to_block) != 1 else ''}...")
            
            import subprocess
            block_script = 'actions/block_ips.sh'
            
            if Path(block_script).exists():
                try:
                    subprocess.run([block_script] + list(ips_to_block), check=True)
                    print("IP blocking completed successfully.")
                except subprocess.CalledProcessError as e:
                    logger.error(f"Error executing block script: {e}")
                    print("ERROR: Failed to block some IP addresses.")
            else:
                logger.warning(f"Block script not found: {block_script}")
                print(f"WARNING: Block script not found at {block_script}")
        else:
            print("No high-severity threats to block.")
    
    # Print summary
    severity_counts = {'high': 0, 'medium': 0, 'low': 0}
    for threat in all_threats:
        severity = threat.get('severity', 'low')
        if severity in severity_counts:
            severity_counts[severity] += 1
    
    print()
    if len(all_threats) == 0:
        print("Analysis complete. No threats detected.")
        print(f"Report saved to: {output_path}")
    else:
        print(f"Analysis complete. Found {len(all_threats)} potential threat{'s' if len(all_threats) != 1 else ''}:")
        print()
        
        if severity_counts['high'] > 0:
            print(f"  HIGH:   {severity_counts['high']} - Immediate attention recommended")
        if severity_counts['medium'] > 0:
            print(f"  MEDIUM: {severity_counts['medium']} - Review when possible")
        if severity_counts['low'] > 0:
            print(f"  LOW:    {severity_counts['low']} - Informational")
        
        print()
        print(f"Detailed report: {output_path}")
        
        if severity_counts['high'] > 0:
            print()
            print("WARNING: High severity threats require immediate attention.")
    
    print()


if __name__ == '__main__':
    main()
```

**Example Output:**
```
Starting analysis...
Analyzing auth log: data/sample_auth.log
Analyzing access log: data/sample_access.log

Analysis complete. Found 4 potential threats:

  HIGH:   2 - Immediate attention recommended
  MEDIUM: 2 - Review when possible

Detailed report: reports/demo_report.html

WARNING: High severity threats require immediate attention.