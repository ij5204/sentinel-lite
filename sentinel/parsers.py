"""
Log parsers for nginx access logs and auth logs
"""

import re
from datetime import datetime
from typing import Dict, Optional, Iterator
from dateutil import parser as date_parser


# Regex patterns
NGINX_PATTERN = re.compile(
    r'(?P<ip>[\d\.]+) - - \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d+) (?P<bytes>\d+) "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"'
)

AUTH_FAILED_PATTERN = re.compile(
    r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*'
    r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d\.]+)'
)

AUTH_ACCEPTED_PATTERN = re.compile(
    r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*'
    r'Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d\.]+)'
)


def parse_nginx_log(line: str) -> Optional[Dict]:
    """
    Parse a single nginx access log line.
    
    Args:
        line: Log line string
    
    Returns:
        Dictionary with parsed fields or None if parsing fails
    """
    match = NGINX_PATTERN.match(line)
    if not match:
        return None
    
    data = match.groupdict()
    
    # Parse timestamp
    try:
        # Nginx format: 01/Jan/2024:12:00:00 +0000
        data['timestamp'] = datetime.strptime(
            data['timestamp'].split()[0], 
            '%d/%b/%Y:%H:%M:%S'
        )
    except ValueError:
        return None
    
    # Convert numeric fields
    data['status'] = int(data['status'])
    data['bytes'] = int(data['bytes'])
    
    return data


def parse_auth_log(line: str) -> Optional[Dict]:
    """
    Parse a single auth log line.
    
    Args:
        line: Log line string
    
    Returns:
        Dictionary with parsed fields or None if parsing fails
    """
    # Try failed password pattern
    match = AUTH_FAILED_PATTERN.search(line)
    if match:
        data = match.groupdict()
        data['event_type'] = 'failed'
        data['timestamp'] = _parse_syslog_timestamp(data['timestamp'])
        return data
    
    # Try accepted pattern
    match = AUTH_ACCEPTED_PATTERN.search(line)
    if match:
        data = match.groupdict()
        data['event_type'] = 'accepted'
        data['timestamp'] = _parse_syslog_timestamp(data['timestamp'])
        return data
    
    return None


def _parse_syslog_timestamp(timestamp_str: str) -> datetime:
    """
    Parse syslog timestamp format (e.g., 'Jan 15 14:30:45').
    
    Args:
        timestamp_str: Timestamp string
    
    Returns:
        datetime object
    """
    # Syslog doesn't include year, so we add current year
    current_year = datetime.now().year
    timestamp_str = f"{timestamp_str} {current_year}"
    
    try:
        dt = datetime.strptime(timestamp_str, '%b %d %H:%M:%S %Y')
        
        # If parsed date is in the future, it's probably from last year
        if dt > datetime.now():
            dt = dt.replace(year=current_year - 1)
        
        return dt
    except ValueError:
        # Fallback to dateutil parser
        return date_parser.parse(timestamp_str)


def iter_parsed_logs(filepath: str, parser_func) -> Iterator[Dict]:
    """
    Iterate over parsed log entries from a file.
    
    Args:
        filepath: Path to log file
        parser_func: Parser function (parse_nginx_log or parse_auth_log)
    
    Yields:
        Parsed log entry dictionaries
    """
    from .utils import iter_log_lines
    
    for line in iter_log_lines(filepath):
        parsed = parser_func(line)
        if parsed:
            yield parsed
