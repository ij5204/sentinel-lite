"""
Report generation in multiple formats
"""

import json
import csv
from typing import List, Dict
from datetime import datetime
from jinja2 import Template


def write_jsonl_report(threats: List[Dict], output_path: str):
    """
    Write threats to JSONL format.
    
    Args:
        threats: List of threat dictionaries
        output_path: Output file path
    """
    from .utils import ensure_dir
    
    ensure_dir(output_path)
    
    with open(output_path, 'w') as f:
        for threat in threats:
            # Convert datetime objects to strings
            threat_copy = _serialize_threat(threat.copy())
            f.write(json.dumps(threat_copy) + '\n')


def write_csv_report(threats: List[Dict], output_path: str):
    """
    Write threats to CSV format.
    
    Args:
        threats: List of threat dictionaries
        output_path: Output file path
    """
    from .utils import ensure_dir, format_timestamp
    
    ensure_dir(output_path)
    
    if not threats:
        return
    
    with open(output_path, 'w', newline='') as f:
        # Collect all possible fields
        fieldnames = set()
        for threat in threats:
            fieldnames.update(threat.keys())
        
        fieldnames = sorted(fieldnames)
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        
        for threat in threats:
            # Convert complex objects to strings
            row = {}
            for key, value in threat.items():
                if isinstance(value, datetime):
                    row[key] = format_timestamp(value)
                elif isinstance(value, list):
                    # Serialize list items
                    serialized_list = []
                    for item in value:
                        if isinstance(item, dict):
                            serialized_list.append(_serialize_dict(item))
                        elif isinstance(item, datetime):
                            serialized_list.append(format_timestamp(item))
                        else:
                            serialized_list.append(item)
                    row[key] = json.dumps(serialized_list)
                elif isinstance(value, dict):
                    row[key] = json.dumps(_serialize_dict(value))
                else:
                    row[key] = value
            writer.writerow(row)


def write_html_report(threats: List[Dict], output_path: str, title: str = "Sentinel Lite Threat Report"):
    """
    Write threats to HTML format.
    
    Args:
        threats: List of threat dictionaries
        output_path: Output file path
        title: Report title
    """
    from .utils import ensure_dir, format_timestamp
    
    ensure_dir(output_path)
    
    # Prepare data for template
    threats_data = []
    for threat in threats:
        threat_copy = threat.copy()
        
        # Format timestamps
        if 'first_seen' in threat_copy and isinstance(threat_copy['first_seen'], datetime):
            threat_copy['first_seen'] = format_timestamp(threat_copy['first_seen'])
        if 'last_seen' in threat_copy and isinstance(threat_copy['last_seen'], datetime):
            threat_copy['last_seen'] = format_timestamp(threat_copy['last_seen'])
        
        # Format lists
        if 'users_targeted' in threat_copy:
            threat_copy['users_targeted'] = ', '.join(threat_copy['users_targeted'])
        if 'user_agents' in threat_copy:
            threat_copy['user_agents'] = threat_copy['user_agents'][:3]  # Limit display
        
        threats_data.append(threat_copy)
    
    # Group by severity
    severity_order = {'high': 0, 'medium': 1, 'low': 2}
    threats_data.sort(key=lambda x: severity_order.get(x.get('severity', 'low'), 3))
    
    # Count by type and severity
    type_counts = {}
    severity_counts = {'high': 0, 'medium': 0, 'low': 0}
    
    for threat in threats_data:
        threat_type = threat.get('type', 'unknown')
        type_counts[threat_type] = type_counts.get(threat_type, 0) + 1
        
        severity = threat.get('severity', 'low')
        if severity in severity_counts:
            severity_counts[severity] += 1
    
    html_template = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }}</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
            padding: 20px;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        
        h1 {
            color: #2c3e50;
            margin-bottom: 10px;
            font-size: 28px;
        }
        
        .timestamp {
            color: #7f8c8d;
            font-size: 14px;
            margin-bottom: 30px;
        }
        
        .summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        
        .summary-card {
            padding: 20px;
            border-radius: 6px;
            border-left: 4px solid;
        }
        
        .summary-card.high {
            background: #fee;
            border-color: #e74c3c;
        }
        
        .summary-card.medium {
            background: #fef5e7;
            border-color: #f39c12;
        }
        
        .summary-card.low {
            background: #eef;
            border-color: #3498db;
        }
        
        .summary-card h3 {
            font-size: 14px;
            color: #7f8c8d;
            margin-bottom: 5px;
            text-transform: uppercase;
        }
        
        .summary-card .count {
            font-size: 32px;
            font-weight: bold;
            color: #2c3e50;
        }
        
        .threat {
            margin-bottom: 20px;
            border: 1px solid #ddd;
            border-radius: 6px;
            overflow: hidden;
        }
        
        .threat-header {
            padding: 15px 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            cursor: pointer;
            background: #f8f9fa;
        }
        
        .threat-header:hover {
            background: #e9ecef;
        }
        
        .threat-type {
            font-weight: 600;
            color: #2c3e50;
        }
        
        .severity-badge {
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: 600;
            text-transform: uppercase;
        }
        
        .severity-high {
            background: #e74c3c;
            color: white;
        }
        
        .severity-medium {
            background: #f39c12;
            color: white;
        }
        
        .severity-low {
            background: #3498db;
            color: white;
        }
        
        .threat-details {
            padding: 20px;
            background: white;
        }
        
        .detail-row {
            display: flex;
            padding: 8px 0;
            border-bottom: 1px solid #f0f0f0;
        }
        
        .detail-row:last-child {
            border-bottom: none;
        }
        
        .detail-label {
            font-weight: 600;
            width: 150px;
            color: #7f8c8d;
        }
        
        .detail-value {
            flex: 1;
            color: #2c3e50;
        }
        
        .ip-address {
            font-family: 'Courier New', monospace;
            background: #f8f9fa;
            padding: 2px 6px;
            border-radius: 3px;
            font-weight: 600;
        }
        
        .user-agent {
            font-family: 'Courier New', monospace;
            font-size: 12px;
            background: #f8f9fa;
            padding: 4px 8px;
            border-radius: 3px;
            display: block;
            margin-top: 4px;
        }
        
        .no-threats {
            text-align: center;
            padding: 60px 20px;
            color: #7f8c8d;
        }
        
        .no-threats-icon {
            font-size: 48px;
            margin-bottom: 20px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>{{ title }}</h1>
        <div class="timestamp">Generated: {{ report_time }}</div>
        
        {% if threats %}
        <div class="summary">
            <div class="summary-card high">
                <h3>High Severity</h3>
                <div class="count">{{ severity_counts.high }}</div>
            </div>
            <div class="summary-card medium">
                <h3>Medium Severity</h3>
                <div class="count">{{ severity_counts.medium }}</div>
            </div>
            <div class="summary-card low">
                <h3>Low Severity</h3>
                <div class="count">{{ severity_counts.low }}</div>
            </div>
        </div>
        
        <h2 style="margin-bottom: 20px;">Detected Threats ({{ threats|length }})</h2>
        
        {% for threat in threats %}
        <div class="threat">
            <div class="threat-header">
                <div>
                    <span class="threat-type">{{ threat.type|replace('_', ' ')|title }}</span>
                    <span style="color: #7f8c8d; margin-left: 10px;">{{ threat.description }}</span>
                </div>
                <span class="severity-badge severity-{{ threat.severity }}">{{ threat.severity }}</span>
            </div>
            <div class="threat-details">
                <div class="detail-row">
                    <div class="detail-label">IP Address</div>
                    <div class="detail-value"><span class="ip-address">{{ threat.ip }}</span></div>
                </div>
                
                {% if threat.count %}
                <div class="detail-row">
                    <div class="detail-label">Event Count</div>
                    <div class="detail-value">{{ threat.count }}</div>
                </div>
                {% endif %}
                
                {% if threat.unique_paths %}
                <div class="detail-row">
                    <div class="detail-label">Unique Paths</div>
                    <div class="detail-value">{{ threat.unique_paths }}</div>
                </div>
                {% endif %}
                
                {% if threat.first_seen %}
                <div class="detail-row">
                    <div class="detail-label">First Seen</div>
                    <div class="detail-value">{{ threat.first_seen }}</div>
                </div>
                {% endif %}
                
                {% if threat.last_seen %}
                <div class="detail-row">
                    <div class="detail-label">Last Seen</div>
                    <div class="detail-value">{{ threat.last_seen }}</div>
                </div>
                {% endif %}
                
                {% if threat.users_targeted %}
                <div class="detail-row">
                    <div class="detail-label">Users Targeted</div>
                    <div class="detail-value">{{ threat.users_targeted }}</div>
                </div>
                {% endif %}
                
                {% if threat.user_agents %}
                <div class="detail-row">
                    <div class="detail-label">User Agents</div>
                    <div class="detail-value">
                        {% for ua in threat.user_agents %}
                        <span class="user-agent">{{ ua }}</span>
                        {% endfor %}
                    </div>
                </div>
                {% endif %}
            </div>
        </div>
        {% endfor %}
        
        {% else %}
        <div class="no-threats">
            <div class="no-threats-icon">✓</div>
            <h2>No Threats Detected</h2>
            <p>All systems appear normal</p>
        </div>
        {% endif %}
    </div>
</body>
</html>
    """
    
    template = Template(html_template)
    html_content = template.render(
        title=title,
        report_time=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        threats=threats_data,
        severity_counts=severity_counts,
        type_counts=type_counts
    )
    
    with open(output_path, 'w') as f:
        f.write(html_content)


def _serialize_threat(threat: Dict) -> Dict:
    """
    Serialize threat dictionary for JSON output.
    
    Args:
        threat: Threat dictionary
    
    Returns:
        Serialized threat dictionary
    """
    from .utils import format_timestamp
    
    serialized = {}
    for key, value in threat.items():
        if isinstance(value, datetime):
            serialized[key] = format_timestamp(value)
        elif isinstance(value, list):
            # Handle lists with datetime objects
            serialized[key] = [
                format_timestamp(item) if isinstance(item, datetime)
                else _serialize_dict(item) if isinstance(item, dict)
                else item
                for item in value
            ]
        elif isinstance(value, dict):
            serialized[key] = _serialize_dict(value)
        else:
            serialized[key] = value
    return serialized


def _serialize_dict(d: Dict) -> Dict:
    """Helper to serialize nested dictionaries."""
    from .utils import format_timestamp
    
    result = {}
    for key, value in d.items():
        if isinstance(value, datetime):
            result[key] = format_timestamp(value)
        else:
            result[key] = value
    return result
