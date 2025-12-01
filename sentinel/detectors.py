"""
Threat detection algorithms
"""

from collections import defaultdict, Counter
from datetime import datetime, timedelta
from typing import Dict, List, Set


class BruteForceDetector:
    """Detect brute-force authentication attacks."""
    
    def __init__(self, threshold: int = 5, time_window: timedelta = timedelta(minutes=5)):
        """
        Initialize brute-force detector.
        
        Args:
            threshold: Number of failed attempts to trigger detection
            time_window: Time window for counting attempts
        """
        self.threshold = threshold
        self.time_window = time_window
        self.failed_attempts = defaultdict(list)
    
    def add_event(self, ip: str, timestamp: datetime, user: str, event_type: str):
        """
        Add an authentication event.
        
        Args:
            ip: Source IP address
            timestamp: Event timestamp
            user: Username
            event_type: 'failed' or 'accepted'
        """
        if event_type == 'failed':
            self.failed_attempts[ip].append({
                'timestamp': timestamp,
                'user': user
            })
    
    def detect(self, whitelist: Set[str] = None) -> List[Dict]:
        """
        Detect brute-force attacks.
        
        Args:
            whitelist: Set of whitelisted IPs to exclude
        
        Returns:
            List of detected threats
        """
        whitelist = whitelist or set()
        threats = []
        
        for ip, attempts in self.failed_attempts.items():
            if ip in whitelist:
                continue
            
            # Sort by timestamp
            attempts.sort(key=lambda x: x['timestamp'])
            
            # Count attempts in time window
            for i, attempt in enumerate(attempts):
                window_start = attempt['timestamp']
                window_end = window_start + self.time_window
                
                # Count attempts in this window
                window_attempts = [
                    a for a in attempts[i:]
                    if window_start <= a['timestamp'] <= window_end
                ]
                
                if len(window_attempts) >= self.threshold:
                    users_targeted = list(set(a['user'] for a in window_attempts))
                    
                    threats.append({
                        'type': 'brute_force',
                        'ip': ip,
                        'severity': 'high',
                        'count': len(window_attempts),
                        'first_seen': window_attempts[0]['timestamp'],
                        'last_seen': window_attempts[-1]['timestamp'],
                        'users_targeted': users_targeted,
                        'description': f"Brute-force attack: {len(window_attempts)} failed login attempts"
                    })
                    break  # Only report once per IP
        
        return threats


class ProbingDetector:
    """Detect port scanning and service probing."""
    
    def __init__(self, threshold: int = 10, not_found_threshold: int = 5):
        """
        Initialize probing detector.
        
        Args:
            threshold: Number of unique paths to trigger detection
            not_found_threshold: Number of 404s to trigger detection
        """
        self.threshold = threshold
        self.not_found_threshold = not_found_threshold
        self.ip_paths = defaultdict(set)
        self.ip_404s = defaultdict(list)
        self.ip_timestamps = defaultdict(list)
    
    def add_request(self, ip: str, timestamp: datetime, path: str, status: int):
        """
        Add a web request event.
        
        Args:
            ip: Source IP address
            timestamp: Request timestamp
            path: Request path
            status: HTTP status code
        """
        self.ip_paths[ip].add(path)
        self.ip_timestamps[ip].append(timestamp)
        
        if status == 404:
            self.ip_404s[ip].append({
                'timestamp': timestamp,
                'path': path
            })
    
    def detect(self, whitelist: Set[str] = None) -> List[Dict]:
        """
        Detect probing attempts.
        
        Args:
            whitelist: Set of whitelisted IPs to exclude
        
        Returns:
            List of detected threats
        """
        whitelist = whitelist or set()
        threats = []
        
        for ip, paths in self.ip_paths.items():
            if ip in whitelist:
                continue
            
            not_found_count = len(self.ip_404s[ip])
            timestamps = sorted(self.ip_timestamps[ip])
            
            # High number of 404s suggests scanning
            if not_found_count >= self.not_found_threshold:
                threats.append({
                    'type': 'probing',
                    'ip': ip,
                    'severity': 'medium',
                    'count': not_found_count,
                    'unique_paths': len(paths),
                    'first_seen': timestamps[0] if timestamps else None,
                    'last_seen': timestamps[-1] if timestamps else None,
                    'sample_paths': list(self.ip_404s[ip][:5]),
                    'description': f"Probing detected: {not_found_count} not-found requests to {len(paths)} paths"
                })
            
            # High number of unique paths suggests scanning
            elif len(paths) >= self.threshold:
                threats.append({
                    'type': 'probing',
                    'ip': ip,
                    'severity': 'low',
                    'count': len(timestamps),
                    'unique_paths': len(paths),
                    'first_seen': timestamps[0] if timestamps else None,
                    'last_seen': timestamps[-1] if timestamps else None,
                    'description': f"Path scanning: {len(paths)} unique paths accessed"
                })
        
        return threats


class RareUserAgentDetector:
    """Detect rare or suspicious user agents."""
    
    # Common legitimate user agent patterns
    COMMON_PATTERNS = [
        'Mozilla/', 'Chrome/', 'Safari/', 'Firefox/', 'Edge/',
        'Googlebot', 'Bingbot', 'curl', 'wget'
    ]
    
    def __init__(self, min_occurrence: int = 2, rare_threshold: float = 0.01):
        """
        Initialize rare user agent detector.
        
        Args:
            min_occurrence: Minimum occurrences to not be considered rare
            rare_threshold: Percentage threshold for rarity (0.01 = 1%)
        """
        self.min_occurrence = min_occurrence
        self.rare_threshold = rare_threshold
        self.user_agents = Counter()
        self.ip_user_agents = defaultdict(list)
    
    def add_request(self, ip: str, user_agent: str, timestamp: datetime):
        """
        Add a request with user agent.
        
        Args:
            ip: Source IP address
            user_agent: User agent string
            timestamp: Request timestamp
        """
        self.user_agents[user_agent] += 1
        self.ip_user_agents[ip].append({
            'user_agent': user_agent,
            'timestamp': timestamp
        })
    
    def _is_common(self, user_agent: str) -> bool:
        """Check if user agent matches common patterns."""
        return any(pattern in user_agent for pattern in self.COMMON_PATTERNS)
    
    def detect(self, whitelist: Set[str] = None) -> List[Dict]:
        """
        Detect rare user agents.
        
        Args:
            whitelist: Set of whitelisted IPs to exclude
        
        Returns:
            List of detected threats
        """
        whitelist = whitelist or set()
        threats = []
        
        total_requests = sum(self.user_agents.values())
        if total_requests == 0:
            return threats
        
        for ip, requests in self.ip_user_agents.items():
            if ip in whitelist:
                continue
            
            rare_agents = []
            
            for req in requests:
                ua = req['user_agent']
                count = self.user_agents[ua]
                percentage = count / total_requests
                
                # Skip if it's a common pattern
                if self._is_common(ua):
                    continue
                
                # Check if it's rare
                if count < self.min_occurrence or percentage < self.rare_threshold:
                    rare_agents.append(ua)
            
            if rare_agents:
                unique_rare = list(set(rare_agents))
                
                threats.append({
                    'type': 'rare_user_agent',
                    'ip': ip,
                    'severity': 'low',
                    'count': len(rare_agents),
                    'unique_agents': len(unique_rare),
                    'user_agents': unique_rare[:3],  # Sample
                    'first_seen': requests[0]['timestamp'],
                    'last_seen': requests[-1]['timestamp'],
                    'description': f"Rare user agent: {len(unique_rare)} uncommon user agent(s)"
                })
        
        return threats
