#!/usr/bin/env python3
"""
Demo script showing Sentinel Lite capabilities
"""

import os
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent))

from sentinel.logwatch import main


def print_header(text):
    """Print a formatted header."""
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70 + "\n")


if __name__ == '__main__':
    print_header("SENTINEL LITE - DEMO")
    
    print("This demo will analyze sample logs and generate threat reports.")
    print("Sample data includes:")
    print("  - Brute-force SSH attacks")
    print("  - Web scanning/probing attempts")
    print("  - Suspicious user agents")
    print()
    
    # Check if sample data exists
    auth_log = "data/sample_auth.log"
    access_log = "data/sample_access.log"
    
    if not os.path.exists(auth_log):
        print(f"Error: {auth_log} not found")
        sys.exit(1)
    
    if not os.path.exists(access_log):
        print(f"Error: {access_log} not found")
        sys.exit(1)
    
    print("Running analysis...")
    print()
    
    # Override sys.argv to simulate command line arguments
    sys.argv = [
        'sentinel.logwatch',
        '--auth-log', auth_log,
        '--access-log', access_log,
        '--format', 'html',
        '--output', 'reports/demo_report.html',
        '--verbose'
    ]
    
    # Run main
    main()
    
    print("\n" + "=" * 70)
    print("Demo complete!")
    print()
    print("Generated reports:")
    print("  - reports/demo_report.html")
    print()
    print("To analyze your own logs:")
    print("  python -m sentinel.logwatch --auth-log /var/log/auth.log --access-log /var/log/nginx/access.log")
    print("=" * 70 + "\n")
