"""
Unit tests for Sentinel Lite parsers
"""

import unittest
from datetime import datetime
from sentinel.parsers import parse_nginx_log, parse_auth_log


class TestNginxParser(unittest.TestCase):
    """Test nginx log parser."""
    
    def test_valid_nginx_log(self):
        """Test parsing a valid nginx log line."""
        line = '192.168.1.1 - - [15/Nov/2024:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"'
        result = parse_nginx_log(line)
        
        self.assertIsNotNone(result)
        self.assertEqual(result['ip'], '192.168.1.1')
        self.assertEqual(result['method'], 'GET')
        self.assertEqual(result['path'], '/index.html')
        self.assertEqual(result['status'], 200)
        self.assertEqual(result['bytes'], 1234)
        self.assertIsInstance(result['timestamp'], datetime)
    
    def test_invalid_nginx_log(self):
        """Test parsing an invalid nginx log line."""
        line = 'This is not a valid log line'
        result = parse_nginx_log(line)
        
        self.assertIsNone(result)
    
    def test_nginx_404_status(self):
        """Test parsing nginx log with 404 status."""
        line = '203.0.113.1 - - [15/Nov/2024:10:00:00 +0000] "GET /missing HTTP/1.1" 404 150 "-" "curl/7.68.0"'
        result = parse_nginx_log(line)
        
        self.assertIsNotNone(result)
        self.assertEqual(result['status'], 404)


class TestAuthParser(unittest.TestCase):
    """Test auth log parser."""
    
    def test_failed_password(self):
        """Test parsing failed password attempt."""
        line = 'Nov 15 10:23:45 server sshd[12345]: Failed password for invalid user admin from 203.0.113.50 port 54321 ssh2'
        result = parse_auth_log(line)
        
        self.assertIsNotNone(result)
        self.assertEqual(result['ip'], '203.0.113.50')
        self.assertEqual(result['user'], 'admin')
        self.assertEqual(result['event_type'], 'failed')
        self.assertIsInstance(result['timestamp'], datetime)
    
    def test_accepted_password(self):
        """Test parsing accepted password."""
        line = 'Nov 15 10:25:12 server sshd[12351]: Accepted password for ubuntu from 198.51.100.10 port 49152 ssh2'
        result = parse_auth_log(line)
        
        self.assertIsNotNone(result)
        self.assertEqual(result['ip'], '198.51.100.10')
        self.assertEqual(result['user'], 'ubuntu')
        self.assertEqual(result['event_type'], 'accepted')
    
    def test_invalid_auth_log(self):
        """Test parsing invalid auth log line."""
        line = 'This is not a valid auth log line'
        result = parse_auth_log(line)
        
        self.assertIsNone(result)


if __name__ == '__main__':
    unittest.main()
