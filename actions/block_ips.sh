#!/bin/bash
#
# Sentinel Lite - IP Blocking Script
# This script blocks malicious IPs using iptables
#

set -e

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "Error: This script must be run as root"
    exit 1
fi

# Log file
LOG_FILE="/var/log/sentinel-blocks.log"

# Function to log messages
log_message() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"
}

# Function to block an IP
block_ip() {
    local ip=$1
    
    # Check if IP is already blocked
    if iptables -L INPUT -v -n | grep -q "$ip"; then
        log_message "IP $ip is already blocked"
        return
    fi
    
    # Block the IP
    iptables -A INPUT -s "$ip" -j DROP
    
    if [ $? -eq 0 ]; then
        log_message "Successfully blocked IP: $ip"
    else
        log_message "Failed to block IP: $ip"
    fi
}

# Main execution
log_message "Starting IP blocking process"

# Check if any IPs were provided
if [ $# -eq 0 ]; then
    echo "Usage: $0 <ip1> [ip2] [ip3] ..."
    exit 1
fi

# Block each IP
for ip in "$@"; do
    block_ip "$ip"
done

# Save iptables rules (Ubuntu/Debian)
if command -v iptables-save > /dev/null; then
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
fi

log_message "IP blocking process completed. Blocked $# IP(s)"

echo ""
echo "================================================"
echo "Sentinel Lite - IP Blocking Complete"
echo "================================================"
echo "Blocked IPs: $#"
echo "Log file: $LOG_FILE"
echo "================================================"
