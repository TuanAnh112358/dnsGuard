#!/usr/bin/env python3
"""
Alert Sender Module
Gửi email cảnh báo khi phát hiện tấn công DDoS DNS
"""

import smtplib
import json
import time
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
from typing import List, Dict, Optional, Set, Tuple
import os
import logging
from collections import defaultdict

class Alert:
    """Đại diện cho một alert"""
    
    def __init__(self, alert_type: str, severity: str, title: str, message: str, 
                 source_ip: str = "", details: Dict = None):
        self.alert_id = f"{alert_type}_{int(time.time())}_{hash(source_ip) % 10000}"
        self.alert_type = alert_type
        self.severity = severity  # LOW, MEDIUM, HIGH, CRITICAL
        self.title = title
        self.message = message
        self.source_ip = source_ip
        self.details = details or {}
        self.created_at = datetime.now()
        self.sent = False
        self.sent_at = None
    
    def to_dict(self) -> Dict:
        """Chuyển đổi thành dictionary"""
        return {
            'alert_id': self.alert_id,
            'alert_type': self.alert_type,
            'severity': self.severity,
            'title': self.title,
            'message': self.message,
            'source_ip': self.source_ip,
            'details': self.details,
            'created_at': self.created_at.isoformat(),
            'sent': self.sent,
            'sent_at': self.sent_at.isoformat() if self.sent_at else None
        }

class AlertSender:
    """Gửi email alerts cho các sự kiện bảo mật"""
    
    def __init__(self, config: Dict):
        self.config = config
        
        # Email settings
        self.email_config = config.get('email_settings', {})
        self.smtp_server = self.email_config.get('smtp_server', 'localhost')
        self.smtp_port = self.email_config.get('smtp_port', 25)
        self.sender_email = self.email_config.get('sender', 'dns-monitor@localhost')
        self.sender_password = self.email_config.get('password', '')
        self.use_tls = self.email_config.get('use_tls', False)
        self.use_ssl = self.email_config.get('use_ssl', False)
        
        # Recipients
        self.alert_email = config.get('alert_email', 'admin@localhost')
        self.recipients = self._parse_recipients(self.alert_email)
        
        # Alert management
        self.alerts_log_file = config.get('alerts_log', 'data/alerts_log.json')
        self.sent_alerts = []
        self.alert_cooldown = config.get('alert_cooldown_minutes', 5)  # Cooldown between same alerts
        self.max_alerts_per_hour = config.get('max_alerts_per_hour', 10)
        
        # Rate limiting
        self.last_alert_times = defaultdict(list)  # alert_type -> [timestamps]
        self.suppressed_alerts = set()  # Temporary suppression
        
        # Logging
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger(__name__)
        
        # Load existing alerts
        self._load_alerts_log()
    
    def _parse_recipients(self, recipients_str: str) -> List[str]:
        """Parse recipients string thành list"""
        if isinstance(recipients_str, list):
            return recipients_str
        
        return [email.strip() for email in recipients_str.split(',') if email.strip()]
    
    def _load_alerts_log(self):
        """Tải log alerts đã gửi"""
        try:
            if os.path.exists(self.alerts_log_file):
                with open(self.alerts_log_file, 'r') as f:
                    data = json.load(f)
                
                for alert_data in data.get('alerts', []):
                    alert = Alert(
                        alert_type=alert_data['alert_type'],
                        severity=alert_data['severity'],
                        title=alert_data['title'],
                        message=alert_data['message'],
                        source_ip=alert_data.get('source_ip', ''),
                        details=alert_data.get('details', {})
                    )
                    alert.alert_id = alert_data['alert_id']
                    alert.created_at = datetime.fromisoformat(alert_data['created_at'])
                    alert.sent = alert_data.get('sent', False)
                    if alert_data.get('sent_at'):
                        alert.sent_at = datetime.fromisoformat(alert_data['sent_at'])
                    
                    self.sent_alerts.append(alert)
                
                self.logger.info(f"Đã tải {len(self.sent_alerts)} alerts từ log")
        
        except Exception as e:
            self.logger.error(f"Lỗi tải alerts log: {e}")
    
    def _save_alerts_log(self):
        """Lưu alerts log"""
        try:
            os.makedirs(os.path.dirname(self.alerts_log_file), exist_ok=True)
            
            data = {
                'updated_at': datetime.now().isoformat(),
                'total_alerts': len(self.sent_alerts),
                'alerts': [alert.to_dict() for alert in self.sent_alerts]
            }
            
            with open(self.alerts_log_file, 'w') as f:
                json.dump(data, f, indent=2)
        
        except Exception as e:
            self.logger.error(f"Lỗi lưu alerts log: {e}")
    
    def _should_send_alert(self, alert: Alert) -> bool:
        """Kiểm tra có nên gửi alert không (rate limiting, cooldown)"""
        
        current_time = datetime.now()
        alert_key = f"{alert.alert_type}_{alert.source_ip}"
        
        # Kiểm tra suppression
        if alert_key in self.suppressed_alerts:
            return False
        
        # Kiểm tra cooldown
        recent_alerts = [a for a in self.sent_alerts 
                        if (a.alert_type == alert.alert_type and 
                            a.source_ip == alert.source_ip and 
                            a.sent and
                            current_time - a.sent_at < timedelta(minutes=self.alert_cooldown))]
        
        if recent_alerts:
            self.logger.info(f"Alert {alert_key} bị cooldown")
            return False
        
        # Kiểm tra rate limit per hour
        hour_ago = current_time - timedelta(hours=1)
        recent_hour_alerts = [a for a in self.sent_alerts 
                             if (a.sent and a.sent_at >= hour_ago)]
        
        if len(recent_hour_alerts) >= self.max_alerts_per_hour:
            self.logger.warning(f"Đạt giới hạn {self.max_alerts_per_hour} alerts/hour")
            return False
        
        return True
    
    def _create_email_content(self, alert: Alert) -> Tuple[str, str]:
        """Tạo nội dung email HTML và text"""
        
        # Text version
        text_content = f"""
DNS DDoS Monitor Alert

Severity: {alert.severity}
Alert Type: {alert.alert_type}
Time: {alert.created_at.strftime('%Y-%m-%d %H:%M:%S')}

{alert.title}

{alert.message}

Source IP: {alert.source_ip}

Details:
"""
        
        for key, value in alert.details.items():
            text_content += f"  {key}: {value}\n"
        
        text_content += f"""
Alert ID: {alert.alert_id}

---
DNS DDoS Monitoring System
"""
        
        # HTML version
        severity_colors = {
            'LOW': '#28a745',
            'MEDIUM': '#ffc107', 
            'HIGH': '#fd7e14',
            'CRITICAL': '#dc3545'
        }
        
        color = severity_colors.get(alert.severity, '#6c757d')
        
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>DNS DDoS Alert - {alert.severity}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background-color: {color}; color: white; padding: 15px; border-radius: 5px; }}
        .content {{ margin: 20px 0; }}
        .details {{ background-color: #f8f9fa; padding: 15px; border-radius: 5px; }}
        .footer {{ color: #6c757d; font-size: 12px; margin-top: 30px; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #ddd; }}
        th {{ background-color: #f2f2f2; }}
    </style>
</head>
<body>
    <div class="header">
        <h2>🚨 DNS DDoS Monitor Alert - {alert.severity}</h2>
        <p>Alert Type: {alert.alert_type}</p>
        <p>Time: {alert.created_at.strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>
    
    <div class="content">
        <h3>{alert.title}</h3>
        <p>{alert.message}</p>
        
        <p><strong>Source IP:</strong> {alert.source_ip}</p>
    </div>
    
    <div class="details">
        <h4>Alert Details:</h4>
        <table>
"""
        
        for key, value in alert.details.items():
            html_content += f"<tr><th>{key}</th><td>{value}</td></tr>"
        
        html_content += f"""
        </table>
    </div>
    
    <div class="footer">
        <p>Alert ID: {alert.alert_id}</p>
        <p>Generated by DNS DDoS Monitoring System</p>
    </div>
</body>
</html>
"""
        
        return text_content, html_content
    
    def send_alert(self, alert: Alert) -> bool:
        """Gửi một alert qua email"""
        
        if not self._should_send_alert(alert):
            return False
        
        try:
            # Tạo email message
            msg = MIMEMultipart('alternative')
            msg['From'] = self.sender_email
            msg['To'] = ', '.join(self.recipients)
            msg['Subject'] = f"[{alert.severity}] DNS DDoS Alert: {alert.title}"
            
            # Tạo nội dung
            text_content, html_content = self._create_email_content(alert)
            
            # Attach text và HTML parts
            text_part = MIMEText(text_content, 'plain', 'utf-8')
            html_part = MIMEText(html_content, 'html', 'utf-8')
            
            msg.attach(text_part)
            msg.attach(html_part)
            
            # Gửi email
            if self._send_email(msg):
                alert.sent = True
                alert.sent_at = datetime.now()
                self.sent_alerts.append(alert)
                self._save_alerts_log()
                
                self.logger.info(f"Đã gửi alert {alert.alert_id} đến {len(self.recipients)} recipients")
                return True
            else:
                return False
        
        except Exception as e:
            self.logger.error(f"Lỗi gửi alert {alert.alert_id}: {e}")
            return False
    
    def _send_email(self, msg: MIMEMultipart) -> bool:
        """Gửi email thông qua SMTP"""
        
        try:
            # Tạo SMTP connection
            if self.use_ssl:
                server = smtplib.SMTP_SSL(self.smtp_server, self.smtp_port)
            else:
                server = smtplib.SMTP(self.smtp_server, self.smtp_port)
                if self.use_tls:
                    server.starttls()
            
            # Login nếu có password
            if self.sender_password:
                server.login(self.sender_email, self.sender_password)
            
            # Gửi email
            text = msg.as_string()
            server.sendmail(self.sender_email, self.recipients, text)
            server.quit()
            
            return True
        
        except Exception as e:
            self.logger.error(f"Lỗi SMTP: {e}")
            return False
    
    def send_threat_alert(self, threat_detection) -> bool:
        """Gửi alert cho threat detection"""
        
        severity_map = {
            'LOW': 'LOW',
            'MEDIUM': 'MEDIUM', 
            'HIGH': 'HIGH',
            'CRITICAL': 'CRITICAL'
        }
        
        severity = severity_map.get(threat_detection.severity, 'MEDIUM')
        
        title = f"{threat_detection.threat_type} detected from {threat_detection.ip_address}"
        
        message = f"""
A {threat_detection.threat_type} attack has been detected from IP {threat_detection.ip_address}.

Query Count: {threat_detection.query_count}
Confidence: {threat_detection.confidence:.2f}
Detection Time: {threat_detection.detection_time.strftime('%Y-%m-%d %H:%M:%S')}

Immediate action may be required to block this IP address.
"""
        
        alert = Alert(
            alert_type=threat_detection.threat_type,
            severity=severity,
            title=title,
            message=message,
            source_ip=threat_detection.ip_address,
            details=threat_detection.details
        )
        
        return self.send_alert(alert)
    
    def send_system_alert(self, alert_type: str, title: str, message: str, 
                         severity: str = "MEDIUM", details: Dict = None) -> bool:
        """Gửi system alert"""
        
        alert = Alert(
            alert_type=alert_type,
            severity=severity,
            title=title,
            message=message,
            details=details or {}
        )
        
        return self.send_alert(alert)
    
    def send_summary_report(self, stats: Dict, period_hours: int = 24) -> bool:
        """Gửi báo cáo tóm tắt"""
        
        title = f"DNS DDoS Monitor - {period_hours}h Summary Report"
        
        message = f"""
DNS DDoS Monitoring System Summary Report
Period: Last {period_hours} hours
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

THREAT SUMMARY:
- Total Threats Detected: {stats.get('total_threats', 0)}
- Unique Source IPs: {stats.get('unique_ips', 0)}
- Blocked IPs: {stats.get('blocked_ips', 0)}

THREAT BREAKDOWN:
"""
        
        for threat_type, count in stats.get('by_type', {}).items():
            message += f"- {threat_type}: {count}\n"
        
        message += "\nSEVERITY BREAKDOWN:\n"
        for severity, count in stats.get('by_severity', {}).items():
            message += f"- {severity}: {count}\n"
        
        message += f"\nTOP THREAT IPs:\n"
        for ip, count in stats.get('top_threat_ips', [])[:5]:
            message += f"- {ip}: {count} threats\n"
        
        alert = Alert(
            alert_type="SUMMARY_REPORT",
            severity="LOW",
            title=title,
            message=message,
            details=stats
        )
        
        return self.send_alert(alert)
    
    def suppress_alerts(self, alert_types: List[str], duration_minutes: int = 60):
        """Tạm thời suppress một số loại alerts"""
        
        for alert_type in alert_types:
            self.suppressed_alerts.add(alert_type)
        
        self.logger.info(f"Suppressed alerts: {alert_types} for {duration_minutes} minutes")
        
        # Schedule unsuppression (simplified - in production use scheduler)
        # For now, just log the suppression
    
    def get_alert_stats(self, hours: int = 24) -> Dict:
        """Lấy thống kê alerts"""
        
        cutoff_time = datetime.now() - timedelta(hours=hours)
        recent_alerts = [a for a in self.sent_alerts if a.created_at >= cutoff_time]
        
        stats = {
            'total_alerts': len(recent_alerts),
            'sent_alerts': len([a for a in recent_alerts if a.sent]),
            'by_type': {},
            'by_severity': {},
            'by_hour': defaultdict(int),
            'top_source_ips': defaultdict(int)
        }
        
        for alert in recent_alerts:
            # By type
            stats['by_type'][alert.alert_type] = stats['by_type'].get(alert.alert_type, 0) + 1
            
            # By severity
            stats['by_severity'][alert.severity] = stats['by_severity'].get(alert.severity, 0) + 1
            
            # By hour
            hour_key = alert.created_at.strftime('%Y-%m-%d %H:00')
            stats['by_hour'][hour_key] += 1
            
            # By source IP
            if alert.source_ip:
                stats['top_source_ips'][alert.source_ip] += 1
        
        # Convert defaultdicts to regular dicts and sort
        stats['by_hour'] = dict(stats['by_hour'])
        stats['top_source_ips'] = dict(sorted(stats['top_source_ips'].items(), 
                                            key=lambda x: x[1], reverse=True)[:10])
        
        return stats
    
    def test_email_connection(self) -> bool:
        """Test email connection"""
        
        try:
            test_alert = Alert(
                alert_type="TEST",
                severity="LOW", 
                title="DNS DDoS Monitor Test Alert",
                message="This is a test alert to verify email configuration is working correctly.",
                details={'test': True, 'timestamp': datetime.now().isoformat()}
            )
            
            return self.send_alert(test_alert)
        
        except Exception as e:
            self.logger.error(f"Email connection test failed: {e}")
            return False

# Test function
if __name__ == "__main__":
    # Test configuration
    config = {
        'email_settings': {
            'smtp_server': 'localhost',
            'smtp_port': 25,
            'sender': 'dns-monitor@test.local',
            'use_tls': False
        },
        'alert_email': 'admin@test.local',
        'alerts_log': 'data/test_alerts_log.json',
        'alert_cooldown_minutes': 1,
        'max_alerts_per_hour': 5
    }
    
    sender = AlertSender(config)
    
    print("Testing Alert Sender:")
    
    # Test connection (will likely fail without real SMTP)
    print(f"Email connection test: {sender.test_email_connection()}")
    
    # Test system alert
    result = sender.send_system_alert(
        alert_type="TEST_ALERT",
        title="Test System Alert", 
        message="This is a test system alert",
        severity="MEDIUM",
        details={'test_key': 'test_value'}
    )
    print(f"System alert sent: {result}")
    
    # Test stats
    stats = sender.get_alert_stats()
    print(f"Alert stats: {stats['total_alerts']} total, {stats['sent_alerts']} sent")
    
    # Test summary report
    mock_stats = {
        'total_threats': 15,
        'unique_ips': 8,
        'blocked_ips': 5,
        'by_type': {'DNS_QUERY_FLOOD': 10, 'NXDOMAIN_ATTACK': 5},
        'by_severity': {'HIGH': 8, 'MEDIUM': 7},
        'top_threat_ips': [('192.168.1.100', 5), ('192.168.1.101', 3)]
    }
    
    summary_result = sender.send_summary_report(mock_stats, 24)
    print(f"Summary report sent: {summary_result}")
    
    print(f"Total alerts in log: {len(sender.sent_alerts)}")