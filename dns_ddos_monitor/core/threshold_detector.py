#!/usr/bin/env python3
"""
Threshold Detector Module
Phát hiện IP vượt ngưỡng truy vấn DNS và các dấu hiệu tấn công DDoS
"""

import time
import json
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Set
from collections import defaultdict, deque
from dataclasses import dataclass

@dataclass
class ThreatDetection:
    """Thông tin về mối đe dọa được phát hiện"""
    ip_address: str
    threat_type: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    query_count: int
    detection_time: datetime
    details: Dict
    confidence: float

class ThresholdDetector:
    """Phát hiện các IP vượt ngưỡng và dấu hiệu tấn công DDoS"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.thresholds = config.get('thresholds', {})
        self.whitelist_ips = set(config.get('whitelist_ips', []))
        self.detection_rules = config.get('detection_rules', {})
        
        # Tracking data structures
        self.ip_query_history = defaultdict(lambda: deque(maxlen=1000))
        self.detected_threats = []
        self.blocked_ips = set()
        self.rate_limiters = defaultdict(lambda: {'count': 0, 'window_start': time.time()})
        
        # Load previously blocked IPs
        self._load_blocked_ips()
        
        # Thresholds
        self.query_threshold = self.thresholds.get('query_count', 200)
        self.time_window = self.thresholds.get('time_window_minutes', 5)
        self.nxdomain_threshold = self.detection_rules.get('nxdomain_threshold', 50)
        self.query_length_threshold = self.detection_rules.get('query_length_threshold', 50)
        
        # Rate limiting
        self.rate_limit_config = config.get('rate_limit', {})
        self.rate_limit_enabled = self.rate_limit_config.get('enabled', True)
        self.rate_limit_rps = self.rate_limit_config.get('rps', 5)
        self.rate_limit_window = self.rate_limit_config.get('window', 5)
    
    def _load_blocked_ips(self):
        """Tải danh sách IP đã bị chặn từ file"""
        blocked_ip_file = self.config.get('blocked_ip_log', 'data/blocked_ips.txt')
        try:
            with open(blocked_ip_file, 'r') as f:
                for line in f:
                    ip = line.strip()
                    if ip and not ip.startswith('#'):
                        self.blocked_ips.add(ip)
        except FileNotFoundError:
            pass
    
    def _save_blocked_ip(self, ip: str, reason: str):
        """Lưu IP bị chặn vào file"""
        blocked_ip_file = self.config.get('blocked_ip_log', 'data/blocked_ips.txt')
        timestamp = datetime.now().isoformat()
        
        try:
            with open(blocked_ip_file, 'a') as f:
                f.write(f"{ip} # {reason} - {timestamp}\n")
            self.blocked_ips.add(ip)
        except Exception as e:
            print(f"Lỗi lưu blocked IP: {e}")
    
    def analyze_queries(self, dns_entries: List) -> List[ThreatDetection]:
        """Phân tích các DNS queries và phát hiện mối đe dọa"""
        threats = []
        current_time = datetime.now()
        
        # Nhóm queries theo IP
        ip_queries = defaultdict(list)
        for entry in dns_entries:
            if entry.client_ip not in self.whitelist_ips:
                ip_queries[entry.client_ip].append(entry)
                # Thêm vào history
                self.ip_query_history[entry.client_ip].append({
                    'timestamp': entry.datetime,
                    'query_name': entry.query_name,
                    'query_type': entry.query_type,
                    'response_code': entry.response_code
                })
        
        # Phân tích từng IP
        for ip, queries in ip_queries.items():
            if ip in self.blocked_ips:
                continue
                
            # 1. Kiểm tra ngưỡng query count
            threat = self._check_query_flood(ip, queries, current_time)
            if threat:
                threats.append(threat)
            
            # 2. Kiểm tra NXDOMAIN attack
            threat = self._check_nxdomain_attack(ip, queries, current_time)
            if threat:
                threats.append(threat)
            
            # 3. Kiểm tra Amplification attack
            threat = self._check_amplification_attack(ip, queries, current_time)
            if threat:
                threats.append(threat)
            
            # 4. Kiểm tra Rate limiting
            if self.rate_limit_enabled:
                threat = self._check_rate_limit(ip, queries, current_time)
                if threat:
                    threats.append(threat)
            
            # 5. Kiểm tra Suspicious query patterns
            threat = self._check_suspicious_patterns(ip, queries, current_time)
            if threat:
                threats.append(threat)
        
        # Lưu threats được phát hiện
        self.detected_threats.extend(threats)
        
        return threats
    
    def _check_query_flood(self, ip: str, queries: List, current_time: datetime) -> ThreatDetection:
        """Kiểm tra DNS Query Flood attack"""
        # Đếm queries trong time window
        cutoff_time = current_time - timedelta(minutes=self.time_window)
        recent_queries = [q for q in queries if q.datetime >= cutoff_time]
        
        if len(recent_queries) >= self.query_threshold:
            return ThreatDetection(
                ip_address=ip,
                threat_type="DNS_QUERY_FLOOD",
                severity="HIGH" if len(recent_queries) > self.query_threshold * 2 else "MEDIUM",
                query_count=len(recent_queries),
                detection_time=current_time,
                details={
                    'queries_in_window': len(recent_queries),
                    'threshold': self.query_threshold,
                    'time_window_minutes': self.time_window,
                    'unique_domains': len(set(q.query_name for q in recent_queries)),
                    'query_types': list(set(q.query_type for q in recent_queries))
                },
                confidence=0.9 if len(recent_queries) > self.query_threshold * 1.5 else 0.7
            )
        
        return None
    
    def _check_nxdomain_attack(self, ip: str, queries: List, current_time: datetime) -> ThreatDetection:
        """Kiểm tra NXDOMAIN attack"""
        nxdomain_queries = [q for q in queries if q.response_code == 'NXDOMAIN']
        
        if len(nxdomain_queries) >= self.nxdomain_threshold:
            unique_domains = set(q.query_name for q in nxdomain_queries)
            
            return ThreatDetection(
                ip_address=ip,
                threat_type="NXDOMAIN_ATTACK",
                severity="MEDIUM" if len(nxdomain_queries) < self.nxdomain_threshold * 2 else "HIGH",
                query_count=len(nxdomain_queries),
                detection_time=current_time,
                details={
                    'nxdomain_count': len(nxdomain_queries),
                    'threshold': self.nxdomain_threshold,
                    'unique_domains': len(unique_domains),
                    'sample_domains': list(unique_domains)[:10],
                    'pattern_analysis': self._analyze_domain_patterns(list(unique_domains))
                },
                confidence=0.8
            )
        
        return None
    
    def _check_amplification_attack(self, ip: str, queries: List, current_time: datetime) -> ThreatDetection:
        """Kiểm tra DNS Amplification attack"""
        amplification_types = self.detection_rules.get('amplification_queries', ['ANY', 'TXT', 'DNSKEY'])
        amp_queries = [q for q in queries if q.query_type in amplification_types]
        
        # Ngưỡng cho amplification attack (thấp hơn vì ít queries nhưng nguy hiểm)
        amp_threshold = max(10, self.query_threshold // 10)
        
        if len(amp_queries) >= amp_threshold:
            return ThreatDetection(
                ip_address=ip,
                threat_type="DNS_AMPLIFICATION",
                severity="HIGH",
                query_count=len(amp_queries),
                detection_time=current_time,
                details={
                    'amplification_queries': len(amp_queries),
                    'threshold': amp_threshold,
                    'query_types': list(set(q.query_type for q in amp_queries)),
                    'target_domains': list(set(q.query_name for q in amp_queries)),
                    'potential_amplification_factor': self._calculate_amplification_factor(amp_queries)
                },
                confidence=0.95
            )
        
        return None
    
    def _check_rate_limit(self, ip: str, queries: List, current_time: datetime) -> ThreatDetection:
        """Kiểm tra vi phạm rate limit"""
        current_timestamp = current_time.timestamp()
        rate_limiter = self.rate_limiters[ip]
        
        # Reset window nếu cần
        if current_timestamp - rate_limiter['window_start'] >= self.rate_limit_window:
            rate_limiter['count'] = 0
            rate_limiter['window_start'] = current_timestamp
        
        rate_limiter['count'] += len(queries)
        
        # Kiểm tra vượt ngưỡng
        max_queries_per_window = self.rate_limit_rps * self.rate_limit_window
        
        if rate_limiter['count'] > max_queries_per_window * 2:  # Vượt 200% rate limit
            return ThreatDetection(
                ip_address=ip,
                threat_type="RATE_LIMIT_VIOLATION",
                severity="MEDIUM",
                query_count=rate_limiter['count'],
                detection_time=current_time,
                details={
                    'queries_in_window': rate_limiter['count'],
                    'max_allowed': max_queries_per_window,
                    'window_seconds': self.rate_limit_window,
                    'rate_limit_rps': self.rate_limit_rps
                },
                confidence=0.6
            )
        
        return None
    
    def _check_suspicious_patterns(self, ip: str, queries: List, current_time: datetime) -> ThreatDetection:
        """Kiểm tra các pattern nghi ngờ"""
        suspicious_indicators = []
        
        # 1. Queries quá dài
        long_queries = [q for q in queries if len(q.query_name) > self.query_length_threshold]
        if long_queries:
            suspicious_indicators.append(f"Long domain names: {len(long_queries)} queries")
        
        # 2. Chỉ query một loại record type
        query_types = set(q.query_type for q in queries)
        if len(query_types) == 1 and len(queries) > 20:
            suspicious_indicators.append(f"Single query type: {list(query_types)[0]}")
        
        # 3. Queries đến domains nghi ngờ
        suspicious_tlds = self.detection_rules.get('suspicious_tlds', [])
        suspicious_domains = [q for q in queries 
                            if any(q.query_name.endswith(tld) for tld in suspicious_tlds)]
        if suspicious_domains:
            suspicious_indicators.append(f"Suspicious TLDs: {len(suspicious_domains)} queries")
        
        # 4. Pattern giống DGA
        potential_dga = self._detect_potential_dga_patterns([q.query_name for q in queries])
        if potential_dga:
            suspicious_indicators.append(f"Potential DGA domains: {len(potential_dga)}")
        
        if suspicious_indicators:
            severity = "HIGH" if len(suspicious_indicators) >= 3 else "MEDIUM"
            return ThreatDetection(
                ip_address=ip,
                threat_type="SUSPICIOUS_PATTERNS",
                severity=severity,
                query_count=len(queries),
                detection_time=current_time,
                details={
                    'indicators': suspicious_indicators,
                    'long_queries': len(long_queries),
                    'suspicious_domains': len(suspicious_domains),
                    'potential_dga_domains': potential_dga,
                    'query_diversity': len(query_types)
                },
                confidence=0.7
            )
        
        return None
    
    def _analyze_domain_patterns(self, domains: List[str]) -> Dict:
        """Phân tích patterns trong danh sách domains"""
        patterns = {
            'random_like': 0,
            'numeric_subdomains': 0,
            'long_domains': 0,
            'common_patterns': []
        }
        
        for domain in domains:
            # Random-like domains
            if len(domain) > 10 and domain.replace('.', '').replace('-', '').isalnum():
                alpha_ratio = sum(c.isalpha() for c in domain) / len(domain)
                if 0.3 < alpha_ratio < 0.8:
                    patterns['random_like'] += 1
            
            # Numeric subdomains
            if any(part.isdigit() for part in domain.split('.')):
                patterns['numeric_subdomains'] += 1
            
            # Long domains
            if len(domain) > 30:
                patterns['long_domains'] += 1
        
        return patterns
    
    def _detect_potential_dga_patterns(self, domains: List[str]) -> List[str]:
        """Phát hiện domains có thể được sinh bởi DGA"""
        potential_dga = []
        
        for domain in domains:
            # Loại bỏ TLD để phân tích
            domain_parts = domain.split('.')
            if len(domain_parts) < 2:
                continue
                
            main_domain = domain_parts[0]
            
            # Kiểm tra các đặc điểm của DGA
            if (len(main_domain) > 8 and 
                main_domain.isalnum() and 
                not any(word in main_domain.lower() for word in 
                       ['www', 'mail', 'ftp', 'admin', 'test', 'dev'])):
                
                # Tính entropy
                entropy = self._calculate_entropy(main_domain)
                if entropy > 3.5:  # High entropy indicates randomness
                    potential_dga.append(domain)
        
        return potential_dga[:10]  # Trả về tối đa 10 domains
    
    def _calculate_entropy(self, string: str) -> float:
        """Tính entropy của string"""
        import math
        from collections import Counter
        
        if not string:
            return 0
        
        counter = Counter(string.lower())
        length = len(string)
        entropy = 0
        
        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _calculate_amplification_factor(self, amp_queries: List) -> Dict:
        """Tính toán hệ số khuếch đại tiềm năng"""
        factors = {
            'ANY': 10,
            'TXT': 5,
            'DNSKEY': 8,
            'RRSIG': 6
        }
        
        total_factor = 0
        query_breakdown = defaultdict(int)
        
        for query in amp_queries:
            factor = factors.get(query.query_type, 1)
            total_factor += factor
            query_breakdown[query.query_type] += 1
        
        return {
            'total_amplification_factor': total_factor,
            'average_factor': total_factor / len(amp_queries) if amp_queries else 0,
            'query_type_breakdown': dict(query_breakdown)
        }
    
    def get_threat_summary(self, hours: int = 24) -> Dict:
        """Lấy tóm tắt các mối đe dọa trong khoảng thời gian"""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        recent_threats = [t for t in self.detected_threats if t.detection_time >= cutoff_time]
        
        summary = {
            'total_threats': len(recent_threats),
            'unique_ips': len(set(t.ip_address for t in recent_threats)),
            'by_type': defaultdict(int),
            'by_severity': defaultdict(int),
            'blocked_ips': len(self.blocked_ips),
            'top_threat_ips': []
        }
        
        ip_threat_count = defaultdict(int)
        
        for threat in recent_threats:
            summary['by_type'][threat.threat_type] += 1
            summary['by_severity'][threat.severity] += 1
            ip_threat_count[threat.ip_address] += 1
        
        # Top threat IPs
        summary['top_threat_ips'] = sorted(ip_threat_count.items(), 
                                         key=lambda x: x[1], reverse=True)[:10]
        
        return summary
    
    def should_block_ip(self, threat: ThreatDetection) -> bool:
        """Quyết định có nên chặn IP không"""
        if threat.ip_address in self.whitelist_ips:
            return False
        
        if threat.ip_address in self.blocked_ips:
            return False
        
        # Chặn dựa trên severity và confidence
        if threat.severity == "CRITICAL":
            return True
        elif threat.severity == "HIGH" and threat.confidence >= 0.8:
            return True
        elif threat.threat_type in ["DNS_AMPLIFICATION", "DNS_QUERY_FLOOD"] and threat.confidence >= 0.7:
            return True
        
        return False
    
    def block_ip(self, ip: str, reason: str):
        """Đánh dấu IP cần bị chặn"""
        if ip not in self.blocked_ips and ip not in self.whitelist_ips:
            self._save_blocked_ip(ip, reason)
            print(f"Đã đánh dấu chặn IP {ip}: {reason}")

# Test function
if __name__ == "__main__":
    # Test với sample data
    from log_reader import DNSLogEntry
    
    config = {
        'thresholds': {'query_count': 10, 'time_window_minutes': 5},
        'whitelist_ips': ['127.0.0.1'],
        'detection_rules': {
            'amplification_queries': ['ANY', 'TXT'],
            'nxdomain_threshold': 5,
            'suspicious_tlds': ['.tk', '.ml']
        },
        'blocked_ip_log': 'data/blocked_ips.txt'
    }
    
    detector = ThresholdDetector(config)
    
    # Tạo sample DNS entries
    sample_entries = []
    for i in range(15):
        entry = DNSLogEntry(
            timestamp=f"27-Dec-2023 10:30:{45+i}.123",
            client_ip="192.168.1.100",
            query_name=f"test{i}.com",
            query_type="A"
        )
        sample_entries.append(entry)
    
    # Phân tích
    threats = detector.analyze_queries(sample_entries)
    
    print(f"Phát hiện {len(threats)} mối đe dọa:")
    for threat in threats:
        print(f"  {threat.threat_type}: {threat.ip_address} ({threat.severity})")
        print(f"    Queries: {threat.query_count}, Confidence: {threat.confidence}")
    
    summary = detector.get_threat_summary()
    print(f"\nTóm tắt: {summary['total_threats']} threats từ {summary['unique_ips']} IPs")