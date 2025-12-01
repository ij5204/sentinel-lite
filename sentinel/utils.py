"""
Utility functions for Sentinel Lite
"""

import gzip
import os
from datetime import datetime, timedelta
from typing import Iterator, Union


def open_log_file(filepath: str, mode: str = 'rt'):
    """
    Open a log file, handling gzipped files automatically.
    
    Args:
        filepath: Path to the log file
        mode: File mode (default: 'rt' for text reading)
    
    Returns:
        File handle
    """
    if filepath.endswith('.gz'):
        return gzip.open(filepath, mode)
    return open(filepath, mode, encoding='utf-8', errors='replace')


def iter_log_lines(filepath: str) -> Iterator[str]:
    """
    Iterate over lines in a log file.
    
    Args:
        filepath: Path to the log file
    
    Yields:
        Individual log lines
    """
    with open_log_file(filepath) as f:
        for line in f:
            line = line.strip()
            if line:
                yield line


def parse_time_window(window_str: str) -> timedelta:
    """
    Parse a time window string like '5m', '1h', '2d' into a timedelta.
    
    Args:
        window_str: Time window string (e.g., '5m', '1h', '2d')
    
    Returns:
        timedelta object
    """
    unit = window_str[-1].lower()
    value = int(window_str[:-1])
    
    if unit == 's':
        return timedelta(seconds=value)
    elif unit == 'm':
        return timedelta(minutes=value)
    elif unit == 'h':
        return timedelta(hours=value)
    elif unit == 'd':
        return timedelta(days=value)
    else:
        raise ValueError(f"Unknown time unit: {unit}")


def load_whitelist(filepath: str) -> set:
    """
    Load IP whitelist from a file.
    
    Args:
        filepath: Path to whitelist file
    
    Returns:
        Set of whitelisted IPs
    """
    whitelist = set()
    if os.path.exists(filepath):
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    whitelist.add(line)
    return whitelist


def format_timestamp(dt: datetime) -> str:
    """
    Format datetime for output.
    
    Args:
        dt: datetime object
    
    Returns:
        Formatted timestamp string
    """
    return dt.strftime('%Y-%m-%d %H:%M:%S')


def ensure_dir(filepath: str):
    """
    Ensure directory exists for the given filepath.
    
    Args:
        filepath: File path
    """
    directory = os.path.dirname(filepath)
    if directory and not os.path.exists(directory):
        os.makedirs(directory)
