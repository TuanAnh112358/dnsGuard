#!/usr/bin/env python3
"""
DNS DDoS Monitor - Main Program
Chương trình chính điều phối toàn bộ hệ thống giám sát và phát hiện tấn công DDoS DNS
"""

import sys
import os
import json
import time
import signal
import threading
import argparse
from datetime import datetime, timedelta
from typing import Dict, List
import logging

# Add core modules to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'core'))

# Import core modules
from log_reader import DNSLogReader
from threshold_detector import ThresholdDetector
from dga_classifier import DGAClassifier
from firewall_controller import FirewallController
from rpz_manager import RPZManager
from alert_sender import AlertSender

class DNSDDoSMonitor:
    """Main DNS DDoS monitoring system"""
    
    def __init__(self, config_file: str):
        self.config_file = config_file
        self.config = self._load_config()
        self.running = False
        self.monitor_thread = None
        
        # Setup logging
        self._setup_logging()
        self.logger = logging.getLogger(__name__)
        
        # Initialize components
        self.log_reader = None
        self.threshold_detector = None
        self.dga_classifier = None
        self.firewall_controller = None
        self.rpz_manager = None
        self.alert_sender = None
        
        # Statistics
        self.stats = {
            'start_time': None,
            'total_queries_processed': 0,
            'threats_detected': 0,
            'ips_blocked': 0,
            'domains_blocked': 0,
            'alerts_sent': 0,
            'last_activity': None
        }
        
        # Initialize all components
        self._initialize_components()
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _load_config(self) -> Dict:
        """Load configuration from file"""
        try:
            with open(self.config_file, 'r') as f:
                config = json.load(f)
            print(f"✅ Loaded configuration from {self.config_file}")
            return config
        except Exception as e:
            print(f"❌ Error loading config file {self.config_file}: {e}")
            sys.exit(1)
    
    def _setup_logging(self):
        """Setup logging configuration"""
        log_level = self.config.get('log_level', 'INFO')
        log_file = self.config.get('log_file', 'data/dns_monitor.log')
        
        # Create logs directory
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        
        # Configure logging
        logging.basicConfig(
            level=getattr(logging, log_level.upper()),
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler()
            ]
        )
    
    def _initialize_components(self):
        """Initialize all system components"""
        self.logger.info("🚀 Initializing DNS DDoS Monitor components...")
        
        try:
            # DNS Log Reader
            self.log_reader = DNSLogReader(self.config)
            self.logger.info("✅ DNS Log Reader initialized")
            
            # Threshold Detector
            self.threshold_detector = ThresholdDetector(self.config)
            self.logger.info("✅ Threshold Detector initialized")
            
            # DGA Classifier (if enabled)
            if self.config.get('use_dga_detection', True):
                self.dga_classifier = DGAClassifier(self.config)
                self.logger.info("✅ DGA Classifier initialized")
            
            # Firewall Controller (if enabled)
            if self.config.get('use_firewall_blocking', True):
                try:
                    self.firewall_controller = FirewallController(self.config)
                    self.logger.info("✅ Firewall Controller initialized")
                except Exception as e:
                    self.logger.warning(f"⚠️ Firewall Controller failed to initialize: {e}")
                    self.firewall_controller = None
            
            # RPZ Manager (if enabled)
            if self.config.get('use_rpz_filtering', True):
                try:
                    self.rpz_manager = RPZManager(self.config)
                    self.logger.info("✅ RPZ Manager initialized")
                except Exception as e:
                    self.logger.warning(f"⚠️ RPZ Manager failed to initialize: {e}")
                    self.rpz_manager = None
            
            # Alert Sender
            self.alert_sender = AlertSender(self.config)
            self.logger.info("✅ Alert Sender initialized")
            
            self.logger.info("🎉 All components initialized successfully")
            
        except Exception as e:
            self.logger.error(f"❌ Failed to initialize components: {e}")
            sys.exit(1)
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        self.logger.info(f"📡 Received signal {signum}, shutting down...")
        self.stop()
    
    def start(self):
        """Start the monitoring system"""
        if self.running:
            self.logger.warning("Monitor is already running")
            return
        
        self.logger.info("🚀 Starting DNS DDoS Monitor...")
        self.running = True
        self.stats['start_time'] = datetime.now()
        
        # Send startup alert
        self.alert_sender.send_system_alert(
            alert_type="SYSTEM_STARTUP",
            title="DNS DDoS Monitor Started",
            message=f"DNS DDoS monitoring system has started successfully at {datetime.now()}",
            severity="LOW"
        )
        
        # Start monitoring thread
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        
        self.logger.info("✅ DNS DDoS Monitor started successfully")
        
        # Start periodic tasks
        self._start_periodic_tasks()
    
    def stop(self):
        """Stop the monitoring system"""
        if not self.running:
            return
        
        self.logger.info("🛑 Stopping DNS DDoS Monitor...")
        self.running = False
        
        # Wait for monitor thread to finish
        if self.monitor_thread and self.monitor_thread.is_alive():
            self.monitor_thread.join(timeout=5)
        
        # Send shutdown alert
        self.alert_sender.send_system_alert(
            alert_type="SYSTEM_SHUTDOWN",
            title="DNS DDoS Monitor Stopped",
            message=f"DNS DDoS monitoring system has been stopped at {datetime.now()}",
            severity="LOW"
        )
        
        # Save final statistics
        self._save_statistics()
        
        self.logger.info("✅ DNS DDoS Monitor stopped")
    
    def _monitor_loop(self):
        """Main monitoring loop"""
        self.logger.info("🔍 Starting monitoring loop...")
        
        monitor_interval = self.config.get('monitor_interval_seconds', 10)
        
        while self.running:
            try:
                start_time = time.time()
                
                # Read new DNS log entries
                new_entries = self.log_reader.read_new_entries()
                
                if new_entries:
                    self.stats['total_queries_processed'] += len(new_entries)
                    self.stats['last_activity'] = datetime.now()
                    
                    self.logger.debug(f"📊 Processing {len(new_entries)} new DNS entries")
                    
                    # Analyze for threats
                    threats = self.threshold_detector.analyze_queries(new_entries)
                    
                    if threats:
                        self.stats['threats_detected'] += len(threats)
                        self.logger.warning(f"🚨 Detected {len(threats)} potential threats")
                        
                        # Process each threat
                        for threat in threats:
                            self._handle_threat(threat)
                    
                    # DGA Analysis (if enabled and we have domains)
                    if self.dga_classifier and new_entries:
                        self._analyze_dga_domains(new_entries)
                
                # Sleep for remaining interval time
                elapsed = time.time() - start_time
                sleep_time = max(0, monitor_interval - elapsed)
                time.sleep(sleep_time)
                
            except Exception as e:
                self.logger.error(f"❌ Error in monitoring loop: {e}")
                time.sleep(monitor_interval)
    
    def _handle_threat(self, threat):
        """Handle detected threat"""
        self.logger.warning(f"🚨 Processing threat: {threat.threat_type} from {threat.ip_address}")
        
        # Send alert
        if self.alert_sender.send_threat_alert(threat):
            self.stats['alerts_sent'] += 1
        
        # Block IP if necessary
        if self.threshold_detector.should_block_ip(threat):
            self._block_ip(threat.ip_address, f"{threat.threat_type} - Confidence: {threat.confidence:.2f}")
        
        # Additional actions based on threat type
        if threat.threat_type == "DNS_AMPLIFICATION":
            # More aggressive blocking for amplification attacks
            if self.firewall_controller:
                self.firewall_controller.block_ip(
                    threat.ip_address, 
                    f"Amplification attack - {threat.query_count} queries",
                    duration=7200  # 2 hours
                )
        
        elif threat.threat_type == "NXDOMAIN_ATTACK":
            # Analyze domains for potential blocking
            if self.rpz_manager and 'sample_domains' in threat.details:
                suspicious_domains = threat.details['sample_domains'][:5]  # Block top 5
                for domain in suspicious_domains:
                    self.rpz_manager.block_domain(
                        domain, 
                        f"NXDOMAIN attack from {threat.ip_address}",
                        added_by="auto_detection"
                    )
    
    def _block_ip(self, ip: str, reason: str):
        """Block an IP address"""
        blocked = False
        
        # Block via firewall
        if self.firewall_controller:
            if self.firewall_controller.block_ip(ip, reason):
                self.stats['ips_blocked'] += 1
                blocked = True
        
        # Log to threshold detector
        self.threshold_detector.block_ip(ip, reason)
        
        if blocked:
            self.logger.warning(f"🚫 Blocked IP {ip}: {reason}")
        else:
            self.logger.error(f"❌ Failed to block IP {ip}")
    
    def _analyze_dga_domains(self, dns_entries):
        """Analyze domains for DGA patterns"""
        domains = list(set(entry.query_name for entry in dns_entries))
        
        if not domains:
            return
        
        # Analyze domains
        dga_results = self.dga_classifier.predict(domains)
        dga_domains = [result for result in dga_results if result['is_dga'] and result['confidence'] > 0.7]
        
        if dga_domains:
            self.logger.warning(f"🤖 Detected {len(dga_domains)} potential DGA domains")
            
            # Block high-confidence DGA domains
            domains_to_block = [result['domain'] for result in dga_domains if result['confidence'] > 0.8]
            
            if domains_to_block and self.rpz_manager:
                results = self.rpz_manager.block_domains_batch(
                    domains_to_block,
                    "DGA detection - high confidence",
                    "dga_classifier"
                )
                
                success_count = sum(1 for success in results.values() if success)
                self.stats['domains_blocked'] += success_count
                
                if success_count > 0:
                    # Send DGA alert
                    self.alert_sender.send_system_alert(
                        alert_type="DGA_DOMAINS_BLOCKED",
                        title=f"Blocked {success_count} DGA domains",
                        message=f"Automatically blocked {success_count} domains detected as DGA-generated",
                        severity="MEDIUM",
                        details={
                            'blocked_domains': domains_to_block[:10],
                            'total_blocked': success_count
                        }
                    )
    
    def _start_periodic_tasks(self):
        """Start periodic maintenance tasks"""
        
        def periodic_cleanup():
            """Periodic cleanup task"""
            while self.running:
                try:
                    # Cleanup expired firewall rules
                    if self.firewall_controller:
                        cleaned = self.firewall_controller.cleanup_expired_rules()
                        if cleaned > 0:
                            self.logger.info(f"🧹 Cleaned {cleaned} expired firewall rules")
                    
                    # Cleanup RPZ backups
                    if self.rpz_manager:
                        cleaned = self.rpz_manager.cleanup_old_backups()
                        if cleaned > 0:
                            self.logger.info(f"🧹 Cleaned {cleaned} old RPZ backups")
                    
                    # Sleep for 1 hour
                    time.sleep(3600)
                    
                except Exception as e:
                    self.logger.error(f"Error in periodic cleanup: {e}")
                    time.sleep(3600)
        
        def periodic_reports():
            """Send periodic summary reports"""
            report_interval = self.config.get('report_interval_hours', 24)
            
            while self.running:
                try:
                    time.sleep(report_interval * 3600)  # Wait for interval
                    
                    if not self.running:
                        break
                    
                    # Generate and send summary report
                    stats = self._generate_summary_stats()
                    self.alert_sender.send_summary_report(stats, report_interval)
                    
                except Exception as e:
                    self.logger.error(f"Error in periodic reports: {e}")
        
        # Start background threads
        cleanup_thread = threading.Thread(target=periodic_cleanup, daemon=True)
        cleanup_thread.start()
        
        reports_thread = threading.Thread(target=periodic_reports, daemon=True)
        reports_thread.start()
    
    def _generate_summary_stats(self) -> Dict:
        """Generate summary statistics"""
        stats = {
            'monitoring_duration_hours': 0,
            'total_queries_processed': self.stats['total_queries_processed'],
            'threats_detected': self.stats['threats_detected'],
            'ips_blocked': self.stats['ips_blocked'],
            'domains_blocked': self.stats['domains_blocked'],
            'alerts_sent': self.stats['alerts_sent']
        }
        
        if self.stats['start_time']:
            duration = datetime.now() - self.stats['start_time']
            stats['monitoring_duration_hours'] = duration.total_seconds() / 3600
        
        # Get threat detector stats
        if self.threshold_detector:
            threat_stats = self.threshold_detector.get_threat_summary()
            stats.update({
                'total_threats': threat_stats.get('total_threats', 0),
                'unique_ips': threat_stats.get('unique_ips', 0),
                'by_type': threat_stats.get('by_type', {}),
                'by_severity': threat_stats.get('by_severity', {}),
                'top_threat_ips': threat_stats.get('top_threat_ips', [])
            })
        
        # Get firewall stats
        if self.firewall_controller:
            firewall_stats = self.firewall_controller.get_firewall_stats()
            stats['firewall_blocks'] = firewall_stats.get('total_blocked', 0)
        
        # Get RPZ stats
        if self.rpz_manager:
            rpz_stats = self.rpz_manager.get_rpz_stats()
            stats['rpz_blocked_domains'] = rpz_stats.get('total_blocked', 0)
        
        return stats
    
    def _save_statistics(self):
        """Save current statistics to file"""
        stats_file = self.config.get('stats_file', 'data/monitor_stats.json')
        
        try:
            os.makedirs(os.path.dirname(stats_file), exist_ok=True)
            
            full_stats = {
                'saved_at': datetime.now().isoformat(),
                'system_stats': self.stats,
                'summary_stats': self._generate_summary_stats()
            }
            
            with open(stats_file, 'w') as f:
                json.dump(full_stats, f, indent=2, default=str)
            
            self.logger.info(f"📊 Statistics saved to {stats_file}")
            
        except Exception as e:
            self.logger.error(f"Error saving statistics: {e}")
    
    def get_status(self) -> Dict:
        """Get current system status"""
        return {
            'running': self.running,
            'start_time': self.stats['start_time'].isoformat() if self.stats['start_time'] else None,
            'uptime_seconds': (datetime.now() - self.stats['start_time']).total_seconds() if self.stats['start_time'] else 0,
            'statistics': self.stats,
            'components': {
                'log_reader': self.log_reader is not None,
                'threshold_detector': self.threshold_detector is not None,
                'dga_classifier': self.dga_classifier is not None,
                'firewall_controller': self.firewall_controller is not None,
                'rpz_manager': self.rpz_manager is not None,
                'alert_sender': self.alert_sender is not None
            }
        }
    
    def run_interactive(self):
        """Run in interactive mode"""
        self.start()
        
        print("\n" + "="*60)
        print("🛡️  DNS DDoS Monitor - Interactive Mode")
        print("="*60)
        print("Commands:")
        print("  status  - Show system status")
        print("  stats   - Show statistics")
        print("  threats - Show recent threats")
        print("  test    - Send test alert")
        print("  stop    - Stop monitoring")
        print("  quit    - Quit program")
        print("="*60)
        
        try:
            while self.running:
                try:
                    command = input("\nmonitor> ").strip().lower()
                    
                    if command == 'status':
                        status = self.get_status()
                        print(f"Running: {status['running']}")
                        print(f"Uptime: {status['uptime_seconds']:.0f} seconds")
                        print(f"Queries processed: {status['statistics']['total_queries_processed']}")
                        print(f"Threats detected: {status['statistics']['threats_detected']}")
                        
                    elif command == 'stats':
                        stats = self._generate_summary_stats()
                        for key, value in stats.items():
                            print(f"{key}: {value}")
                    
                    elif command == 'threats':
                        if self.threshold_detector:
                            summary = self.threshold_detector.get_threat_summary(hours=1)
                            print(f"Threats in last hour: {summary['total_threats']}")
                            print(f"Unique IPs: {summary['unique_ips']}")
                            for threat_type, count in summary['by_type'].items():
                                print(f"  {threat_type}: {count}")
                    
                    elif command == 'test':
                        result = self.alert_sender.test_email_connection()
                        print(f"Test alert sent: {result}")
                    
                    elif command in ['stop', 'quit']:
                        break
                    
                    elif command == 'help':
                        print("Available commands: status, stats, threats, test, stop, quit")
                    
                    elif command:
                        print(f"Unknown command: {command}")
                        
                except EOFError:
                    break
                except KeyboardInterrupt:
                    break
        
        finally:
            self.stop()

def main():
    """Main function"""
    parser = argparse.ArgumentParser(description='DNS DDoS Monitor')
    parser.add_argument('config', help='Configuration file path')
    parser.add_argument('--daemon', action='store_true', help='Run as daemon')
    parser.add_argument('--test', action='store_true', help='Test configuration and exit')
    
    args = parser.parse_args()
    
    # Check if config file exists
    if not os.path.exists(args.config):
        print(f"❌ Configuration file not found: {args.config}")
        sys.exit(1)
    
    # Create monitor instance
    monitor = DNSDDoSMonitor(args.config)
    
    if args.test:
        # Test mode - validate configuration
        print("🧪 Testing configuration...")
        status = monitor.get_status()
        print("✅ Configuration test passed")
        
        # Test components
        if monitor.alert_sender:
            print("📧 Testing email configuration...")
            result = monitor.alert_sender.test_email_connection()
            print(f"Email test: {'✅ PASS' if result else '❌ FAIL'}")
        
        sys.exit(0)
    
    if args.daemon:
        # Daemon mode
        print("🚀 Starting DNS DDoS Monitor in daemon mode...")
        monitor.start()
        
        try:
            # Keep running until interrupted
            while monitor.running:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            monitor.stop()
    else:
        # Interactive mode
        monitor.run_interactive()

if __name__ == "__main__":
    main()