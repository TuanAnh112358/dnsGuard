#!/usr/bin/env python3
"""
Firewall Controller Module
Tự động chặn IP addresses bằng iptables
"""

import subprocess
import re
import json
import time
from datetime import datetime, timedelta
from typing import List, Dict, Set, Optional
import os
import logging

class FirewallRule:
    """Đại diện cho một firewall rule"""
    
    def __init__(self, ip: str, port: int = None, protocol: str = "tcp", 
                 action: str = "DROP", reason: str = "", duration: int = 3600):
        self.ip = ip
        self.port = port
        self.protocol = protocol
        self.action = action
        self.reason = reason
        self.created_at = datetime.now()
        self.duration = duration  # seconds
        self.rule_id = f"{ip}_{port}_{protocol}_{int(time.time())}"
    
    def is_expired(self) -> bool:
        """Kiểm tra rule đã hết hạn chưa"""
        if self.duration == 0:  # Permanent rule
            return False
        return datetime.now() > self.created_at + timedelta(seconds=self.duration)
    
    def to_dict(self) -> Dict:
        """Chuyển đổi thành dictionary"""
        return {
            'rule_id': self.rule_id,
            'ip': self.ip,
            'port': self.port,
            'protocol': self.protocol,
            'action': self.action,
            'reason': self.reason,
            'created_at': self.created_at.isoformat(),
            'duration': self.duration,
            'expires_at': (self.created_at + timedelta(seconds=self.duration)).isoformat() if self.duration > 0 else None
        }

class FirewallController:
    """Controller để quản lý firewall rules với iptables"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.chain_name = config.get('firewall_chain', 'DNS_DDOS_BLOCK')
        self.whitelist_ips = set(config.get('whitelist_ips', []))
        self.blocked_ips = {}  # ip -> FirewallRule
        self.rules_file = config.get('firewall_rules_file', 'data/firewall_rules.json')
        
        # Logging
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger(__name__)
        
        # Initialize firewall chain
        self._initialize_chain()
        self._load_existing_rules()
    
    def _initialize_chain(self):
        """Tạo custom chain cho DNS DDoS blocking"""
        try:
            # Tạo chain mới nếu chưa tồn tại
            result = subprocess.run(['iptables', '-n', '-L', self.chain_name], 
                                  capture_output=True, text=True)
            
            if result.returncode != 0:
                # Chain chưa tồn tại, tạo mới
                subprocess.run(['iptables', '-N', self.chain_name], check=True)
                self.logger.info(f"Đã tạo chain {self.chain_name}")
            
            # Thêm jump rule vào INPUT chain nếu chưa có
            result = subprocess.run(['iptables', '-C', 'INPUT', '-p', 'udp', '--dport', '53', 
                                   '-j', self.chain_name], capture_output=True)
            
            if result.returncode != 0:
                subprocess.run(['iptables', '-I', 'INPUT', '-p', 'udp', '--dport', '53', 
                              '-j', self.chain_name], check=True)
                self.logger.info(f"Đã thêm jump rule đến {self.chain_name}")
            
            # Thêm jump rule cho TCP DNS cũng
            result = subprocess.run(['iptables', '-C', 'INPUT', '-p', 'tcp', '--dport', '53', 
                                   '-j', self.chain_name], capture_output=True)
            
            if result.returncode != 0:
                subprocess.run(['iptables', '-I', 'INPUT', '-p', 'tcp', '--dport', '53', 
                              '-j', self.chain_name], check=True)
                self.logger.info(f"Đã thêm jump rule TCP đến {self.chain_name}")
                
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Lỗi khởi tạo firewall chain: {e}")
            raise
    
    def _load_existing_rules(self):
        """Tải các rules đã lưu từ file"""
        try:
            if os.path.exists(self.rules_file):
                with open(self.rules_file, 'r') as f:
                    data = json.load(f)
                
                for rule_data in data.get('rules', []):
                    rule = FirewallRule(
                        ip=rule_data['ip'],
                        port=rule_data.get('port'),
                        protocol=rule_data.get('protocol', 'tcp'),
                        action=rule_data.get('action', 'DROP'),
                        reason=rule_data.get('reason', ''),
                        duration=rule_data.get('duration', 3600)
                    )
                    rule.created_at = datetime.fromisoformat(rule_data['created_at'])
                    rule.rule_id = rule_data['rule_id']
                    
                    if not rule.is_expired():
                        self.blocked_ips[rule.ip] = rule
                
                self.logger.info(f"Đã tải {len(self.blocked_ips)} firewall rules từ file")
        
        except Exception as e:
            self.logger.error(f"Lỗi tải firewall rules: {e}")
    
    def _save_rules(self):
        """Lưu rules hiện tại vào file"""
        try:
            os.makedirs(os.path.dirname(self.rules_file), exist_ok=True)
            
            data = {
                'updated_at': datetime.now().isoformat(),
                'rules': [rule.to_dict() for rule in self.blocked_ips.values()]
            }
            
            with open(self.rules_file, 'w') as f:
                json.dump(data, f, indent=2)
        
        except Exception as e:
            self.logger.error(f"Lỗi lưu firewall rules: {e}")
    
    def block_ip(self, ip: str, reason: str = "", duration: int = 3600, 
                 port: int = 53, protocol: str = "udp") -> bool:
        """Chặn một IP address"""
        
        # Kiểm tra whitelist
        if ip in self.whitelist_ips:
            self.logger.warning(f"IP {ip} trong whitelist, không chặn")
            return False
        
        # Kiểm tra IP đã bị chặn
        if ip in self.blocked_ips:
            existing_rule = self.blocked_ips[ip]
            if not existing_rule.is_expired():
                self.logger.info(f"IP {ip} đã bị chặn từ trước")
                return True
            else:
                # Rule đã hết hạn, xóa và tạo mới
                self.unblock_ip(ip)
        
        # Validate IP address
        if not self._is_valid_ip(ip):
            self.logger.error(f"IP address không hợp lệ: {ip}")
            return False
        
        try:
            # Tạo rule object
            rule = FirewallRule(ip=ip, port=port, protocol=protocol, 
                              reason=reason, duration=duration)
            
            # Thêm iptables rule
            cmd = ['iptables', '-A', self.chain_name, '-s', ip, '-p', protocol]
            if port:
                cmd.extend(['--dport', str(port)])
            cmd.extend(['-j', 'DROP'])
            
            subprocess.run(cmd, check=True)
            
            # Lưu rule
            self.blocked_ips[ip] = rule
            self._save_rules()
            
            self.logger.info(f"Đã chặn IP {ip} - Lý do: {reason}")
            return True
            
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Lỗi chặn IP {ip}: {e}")
            return False
    
    def unblock_ip(self, ip: str) -> bool:
        """Bỏ chặn một IP address"""
        
        if ip not in self.blocked_ips:
            self.logger.warning(f"IP {ip} không bị chặn")
            return False
        
        try:
            rule = self.blocked_ips[ip]
            
            # Xóa iptables rule
            cmd = ['iptables', '-D', self.chain_name, '-s', ip, '-p', rule.protocol]
            if rule.port:
                cmd.extend(['--dport', str(rule.port)])
            cmd.extend(['-j', rule.action])
            
            subprocess.run(cmd, check=True)
            
            # Xóa khỏi danh sách
            del self.blocked_ips[ip]
            self._save_rules()
            
            self.logger.info(f"Đã bỏ chặn IP {ip}")
            return True
            
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Lỗi bỏ chặn IP {ip}: {e}")
            return False
    
    def block_ip_range(self, ip_range: str, reason: str = "", duration: int = 3600) -> bool:
        """Chặn một dải IP (CIDR notation)"""
        
        if not self._is_valid_cidr(ip_range):
            self.logger.error(f"CIDR không hợp lệ: {ip_range}")
            return False
        
        try:
            rule = FirewallRule(ip=ip_range, reason=reason, duration=duration)
            
            cmd = ['iptables', '-A', self.chain_name, '-s', ip_range, 
                   '-p', 'udp', '--dport', '53', '-j', 'DROP']
            subprocess.run(cmd, check=True)
            
            self.blocked_ips[ip_range] = rule
            self._save_rules()
            
            self.logger.info(f"Đã chặn dải IP {ip_range} - Lý do: {reason}")
            return True
            
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Lỗi chặn dải IP {ip_range}: {e}")
            return False
    
    def cleanup_expired_rules(self) -> int:
        """Xóa các rules đã hết hạn"""
        expired_ips = []
        
        for ip, rule in self.blocked_ips.items():
            if rule.is_expired():
                expired_ips.append(ip)
        
        cleaned_count = 0
        for ip in expired_ips:
            if self.unblock_ip(ip):
                cleaned_count += 1
        
        if cleaned_count > 0:
            self.logger.info(f"Đã xóa {cleaned_count} rules hết hạn")
        
        return cleaned_count
    
    def get_blocked_ips(self) -> List[Dict]:
        """Lấy danh sách IP đang bị chặn"""
        self.cleanup_expired_rules()
        return [rule.to_dict() for rule in self.blocked_ips.values()]
    
    def get_firewall_stats(self) -> Dict:
        """Lấy thống kê firewall"""
        self.cleanup_expired_rules()
        
        stats = {
            'total_blocked': len(self.blocked_ips),
            'by_reason': {},
            'by_duration': {'temporary': 0, 'permanent': 0},
            'recent_blocks': []
        }
        
        recent_cutoff = datetime.now() - timedelta(hours=24)
        
        for rule in self.blocked_ips.values():
            # Group by reason
            reason = rule.reason or 'Unknown'
            stats['by_reason'][reason] = stats['by_reason'].get(reason, 0) + 1
            
            # Group by duration
            if rule.duration == 0:
                stats['by_duration']['permanent'] += 1
            else:
                stats['by_duration']['temporary'] += 1
            
            # Recent blocks
            if rule.created_at >= recent_cutoff:
                stats['recent_blocks'].append(rule.to_dict())
        
        # Sort recent blocks by time
        stats['recent_blocks'].sort(key=lambda x: x['created_at'], reverse=True)
        stats['recent_blocks'] = stats['recent_blocks'][:20]  # Top 20
        
        return stats
    
    def flush_all_rules(self) -> bool:
        """Xóa tất cả rules trong chain"""
        try:
            subprocess.run(['iptables', '-F', self.chain_name], check=True)
            self.blocked_ips.clear()
            self._save_rules()
            
            self.logger.info(f"Đã xóa tất cả rules trong chain {self.chain_name}")
            return True
            
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Lỗi xóa rules: {e}")
            return False
    
    def _is_valid_ip(self, ip: str) -> bool:
        """Kiểm tra IP address hợp lệ"""
        pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
        if not pattern.match(ip):
            return False
        
        parts = ip.split('.')
        for part in parts:
            if int(part) > 255:
                return False
        
        return True
    
    def _is_valid_cidr(self, cidr: str) -> bool:
        """Kiểm tra CIDR notation hợp lệ"""
        if '/' not in cidr:
            return False
        
        ip, prefix = cidr.split('/')
        
        if not self._is_valid_ip(ip):
            return False
        
        try:
            prefix_len = int(prefix)
            return 0 <= prefix_len <= 32
        except ValueError:
            return False
    
    def list_current_rules(self) -> List[str]:
        """Liệt kê các rules hiện tại trong iptables"""
        try:
            result = subprocess.run(['iptables', '-n', '-L', self.chain_name, '--line-numbers'], 
                                  capture_output=True, text=True, check=True)
            return result.stdout.split('\n')
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Lỗi liệt kê rules: {e}")
            return []
    
    def backup_rules(self, backup_file: str = None) -> bool:
        """Backup iptables rules"""
        if not backup_file:
            backup_file = f"data/iptables_backup_{int(time.time())}.rules"
        
        try:
            os.makedirs(os.path.dirname(backup_file), exist_ok=True)
            
            with open(backup_file, 'w') as f:
                result = subprocess.run(['iptables-save'], stdout=f, check=True)
            
            self.logger.info(f"Đã backup iptables rules vào {backup_file}")
            return True
            
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Lỗi backup rules: {e}")
            return False
    
    def restore_rules(self, backup_file: str) -> bool:
        """Restore iptables rules từ backup"""
        try:
            with open(backup_file, 'r') as f:
                subprocess.run(['iptables-restore'], stdin=f, check=True)
            
            self.logger.info(f"Đã restore iptables rules từ {backup_file}")
            return True
            
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            self.logger.error(f"Lỗi restore rules: {e}")
            return False
    
    def add_rate_limit_rule(self, limit: str = "10/minute", burst: int = 20) -> bool:
        """Thêm rate limiting rule"""
        try:
            cmd = ['iptables', '-I', self.chain_name, '-p', 'udp', '--dport', '53',
                   '-m', 'limit', '--limit', limit, '--limit-burst', str(burst),
                   '-j', 'ACCEPT']
            
            subprocess.run(cmd, check=True)
            
            # Thêm rule DROP cho những gì vượt limit
            cmd_drop = ['iptables', '-A', self.chain_name, '-p', 'udp', '--dport', '53',
                       '-j', 'DROP']
            subprocess.run(cmd_drop, check=True)
            
            self.logger.info(f"Đã thêm rate limit rule: {limit}, burst: {burst}")
            return True
            
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Lỗi thêm rate limit rule: {e}")
            return False

# Test function
if __name__ == "__main__":
    # Cảnh báo: chỉ chạy với quyền root
    if os.geteuid() != 0:
        print("Cảnh báo: Module này cần quyền root để chạy iptables")
        print("Chạy test mode mà không thực sự thay đổi firewall...")
        
        # Mock test
        config = {
            'firewall_chain': 'DNS_DDOS_TEST',
            'whitelist_ips': ['127.0.0.1', '192.168.1.1'],
            'firewall_rules_file': 'data/test_firewall_rules.json'
        }
        
        controller = FirewallController(config)
        
        # Test các functions
        print("Testing FirewallController (mock mode):")
        print(f"Blocked IPs: {len(controller.get_blocked_ips())}")
        
        stats = controller.get_firewall_stats()
        print(f"Stats: {stats['total_blocked']} blocked IPs")
        
    else:
        # Real test với quyền root
        config = {
            'firewall_chain': 'DNS_DDOS_TEST',
            'whitelist_ips': ['127.0.0.1'],
            'firewall_rules_file': 'data/firewall_rules.json'
        }
        
        controller = FirewallController(config)
        
        # Test block IP
        test_ip = "192.168.999.999"  # Invalid IP để test
        result = controller.block_ip(test_ip, "Test blocking", 60)
        print(f"Block {test_ip}: {result}")
        
        # List rules
        rules = controller.list_current_rules()
        print(f"Current rules: {len(rules)} lines")
        
        # Stats
        stats = controller.get_firewall_stats()
        print(f"Firewall stats: {stats}")
        
        # Cleanup
        controller.cleanup_expired_rules()
        print("Cleaned up expired rules")