#!/usr/bin/env python3
"""
DNS Log Reader Module
Đọc và phân tích log truy vấn DNS từ BIND9
"""

import re
import json
import time
from datetime import datetime, timedelta
from typing import List, Dict, Tuple, Optional
from collections import defaultdict, deque
import os

class DNSLogEntry:
    """Đại diện cho một entry trong DNS log"""
    
    def __init__(self, timestamp: str, client_ip: str, query_name: str, 
                 query_type: str, response_code: str = "NOERROR"):
        self.timestamp = timestamp
        self.client_ip = client_ip
        self.query_name = query_name
        self.query_type = query_type
        self.response_code = response_code
        self.datetime = self._parse_timestamp(timestamp)
    
    def _parse_timestamp(self, timestamp: str) -> datetime:
        """Chuyển đổi timestamp từ BIND9 log thành datetime object"""
        try:
            # Format: 27-Dec-2023 10:30:45.123
            return datetime.strptime(timestamp.split('.')[0], "%d-%b-%Y %H:%M:%S")
        except ValueError:
            # Fallback format
            try:
                return datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                return datetime.now()
    
    def to_dict(self) -> Dict:
        """Chuyển đổi thành dictionary"""
        return {
            'timestamp': self.timestamp,
            'client_ip': self.client_ip,
            'query_name': self.query_name,
            'query_type': self.query_type,
            'response_code': self.response_code,
            'datetime': self.datetime.isoformat()
        }

class DNSLogReader:
    """Đọc và phân tích DNS query log từ BIND9"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.log_file = config.get('log_file', 'data/query.log')
        self.last_position = 0
        self.query_cache = deque(maxlen=10000)  # Cache 10k queries gần nhất
        
        # Regex patterns cho BIND9 log
        self.bind_patterns = [
            # Pattern 1: Standard query log
            re.compile(r'(\d{2}-\w{3}-\d{4}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+'
                      r'client\s+([^\s#]+)#\d+\s+'
                      r'\(([^)]+)\):\s+'
                      r'query:\s+(\S+)\s+'
                      r'IN\s+(\S+)\s+'
                      r'\+.*?\s+\(([^)]+)\)'),
            
            # Pattern 2: Response log
            re.compile(r'(\d{2}-\w{3}-\d{4}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+'
                      r'client\s+([^\s#]+)#\d+\s+'
                      r'\(([^)]+)\):\s+'
                      r'query:\s+(\S+)\s+'
                      r'IN\s+(\S+)\s+'
                      r'.*?response:\s+(\S+)'),
            
            # Pattern 3: Simple format
            re.compile(r'(\d{2}-\w{3}-\d{4}\s+\d{2}:\d{2}:\d{2})\s+'
                      r'queries:\s+info:\s+'
                      r'client\s+([^\s#]+)#\d+\s+'
                      r'\(([^)]+)\):\s+'
                      r'query:\s+(\S+)\s+'
                      r'IN\s+(\S+)')
        ]
    
    def read_new_entries(self) -> List[DNSLogEntry]:
        """Đọc các entry mới từ log file"""
        if not os.path.exists(self.log_file):
            return []
        
        entries = []
        try:
            with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
                f.seek(self.last_position)
                new_lines = f.readlines()
                self.last_position = f.tell()
                
                for line in new_lines:
                    entry = self._parse_log_line(line.strip())
                    if entry:
                        entries.append(entry)
                        self.query_cache.append(entry)
        
        except Exception as e:
            print(f"Lỗi đọc log file: {e}")
        
        return entries
    
    def _parse_log_line(self, line: str) -> Optional[DNSLogEntry]:
        """Phân tích một dòng log thành DNSLogEntry"""
        for pattern in self.bind_patterns:
            match = pattern.search(line)
            if match:
                groups = match.groups()
                if len(groups) >= 5:
                    timestamp = groups[0]
                    client_ip = groups[1]
                    query_name = groups[3] if len(groups) > 3 else groups[2]
                    query_type = groups[4] if len(groups) > 4 else groups[3]
                    response_code = groups[5] if len(groups) > 5 else "NOERROR"
                    
                    return DNSLogEntry(timestamp, client_ip, query_name, 
                                     query_type, response_code)
        
        # Fallback: thử parse format đơn giản
        if 'client' in line and 'query:' in line:
            parts = line.split()
            try:
                timestamp_idx = next(i for i, part in enumerate(parts) 
                                   if re.match(r'\d{2}-\w{3}-\d{4}', part))
                client_idx = next(i for i, part in enumerate(parts) if part == 'client')
                query_idx = next(i for i, part in enumerate(parts) if part == 'query:')
                
                if timestamp_idx < len(parts) - 1:
                    timestamp = f"{parts[timestamp_idx]} {parts[timestamp_idx + 1]}"
                    client_ip = parts[client_idx + 1].split('#')[0]
                    query_name = parts[query_idx + 1] if query_idx + 1 < len(parts) else "unknown"
                    query_type = parts[query_idx + 3] if query_idx + 3 < len(parts) else "A"
                    
                    return DNSLogEntry(timestamp, client_ip, query_name, query_type)
            except (StopIteration, IndexError):
                pass
        
        return None
    
    def get_queries_by_timeframe(self, minutes: int = 5) -> List[DNSLogEntry]:
        """Lấy các query trong khoảng thời gian gần nhất"""
        cutoff_time = datetime.now() - timedelta(minutes=minutes)
        return [entry for entry in self.query_cache 
                if entry.datetime >= cutoff_time]
    
    def get_queries_by_ip(self, ip: str, minutes: int = 5) -> List[DNSLogEntry]:
        """Lấy các query từ một IP cụ thể"""
        recent_queries = self.get_queries_by_timeframe(minutes)
        return [entry for entry in recent_queries if entry.client_ip == ip]
    
    def get_query_stats(self, minutes: int = 5) -> Dict:
        """Thống kê truy vấn theo IP và loại"""
        recent_queries = self.get_queries_by_timeframe(minutes)
        
        stats = {
            'total_queries': len(recent_queries),
            'unique_ips': len(set(q.client_ip for q in recent_queries)),
            'by_ip': defaultdict(int),
            'by_type': defaultdict(int),
            'by_response_code': defaultdict(int),
            'nxdomain_count': 0,
            'amplification_queries': 0,
            'suspicious_domains': []
        }
        
        amplification_types = self.config.get('detection_rules', {}).get(
            'amplification_queries', ['ANY', 'TXT', 'DNSKEY'])
        
        for query in recent_queries:
            stats['by_ip'][query.client_ip] += 1
            stats['by_type'][query.query_type] += 1
            stats['by_response_code'][query.response_code] += 1
            
            if query.response_code == 'NXDOMAIN':
                stats['nxdomain_count'] += 1
            
            if query.query_type in amplification_types:
                stats['amplification_queries'] += 1
            
            # Kiểm tra domain nghi ngờ
            if self._is_suspicious_domain(query.query_name):
                stats['suspicious_domains'].append({
                    'domain': query.query_name,
                    'ip': query.client_ip,
                    'timestamp': query.timestamp
                })
        
        return stats
    
    def _is_suspicious_domain(self, domain: str) -> bool:
        """Kiểm tra xem domain có nghi ngờ không"""
        suspicious_patterns = [
            r'^[a-z]{10,}\.com$',  # Domain dài chỉ có chữ thường
            r'^\d+\.[a-z]{2,10}\.com$',  # Domain bắt đầu bằng số
            r'^[a-z0-9]{20,}\..*$',  # Domain rất dài
        ]
        
        suspicious_tlds = self.config.get('detection_rules', {}).get(
            'suspicious_tlds', ['.tk', '.ml', '.ga', '.cf'])
        
        # Kiểm tra TLD nghi ngờ
        for tld in suspicious_tlds:
            if domain.endswith(tld):
                return True
        
        # Kiểm tra pattern nghi ngờ
        for pattern in suspicious_patterns:
            if re.match(pattern, domain, re.IGNORECASE):
                return True
        
        return False
    
    def export_to_json(self, filename: str, minutes: int = 60):
        """Xuất dữ liệu thành JSON file"""
        recent_queries = self.get_queries_by_timeframe(minutes)
        data = {
            'export_time': datetime.now().isoformat(),
            'timeframe_minutes': minutes,
            'total_queries': len(recent_queries),
            'queries': [query.to_dict() for query in recent_queries],
            'stats': self.get_query_stats(minutes)
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        
        print(f"Đã xuất {len(recent_queries)} queries vào {filename}")

# Test function
if __name__ == "__main__":
    # Tạo sample config
    config = {
        'log_file': 'data/query.log',
        'detection_rules': {
            'amplification_queries': ['ANY', 'TXT', 'DNSKEY'],
            'suspicious_tlds': ['.tk', '.ml', '.ga', '.cf']
        }
    }
    
    # Tạo sample log để test
    os.makedirs('data', exist_ok=True)
    sample_log = """27-Dec-2023 10:30:45.123 client 192.168.1.100#54321 (example.com): query: example.com IN A + (192.168.1.100)
27-Dec-2023 10:30:46.456 client 192.168.1.101#12345 (malicious.tk): query: malicious.tk IN ANY + (192.168.1.101)
27-Dec-2023 10:30:47.789 client 192.168.1.102#98765 (test.com): query: test.com IN A + (192.168.1.102)
"""
    
    with open('data/query.log', 'w') as f:
        f.write(sample_log)
    
    # Test log reader
    reader = DNSLogReader(config)
    entries = reader.read_new_entries()
    
    print(f"Đọc được {len(entries)} log entries:")
    for entry in entries:
        print(f"  {entry.timestamp} - {entry.client_ip} -> {entry.query_name} ({entry.query_type})")
    
    stats = reader.get_query_stats()
    print(f"\nThống kê:")
    print(f"  Tổng queries: {stats['total_queries']}")
    print(f"  Unique IPs: {stats['unique_ips']}")
    print(f"  NXDOMAIN: {stats['nxdomain_count']}")
    print(f"  Amplification queries: {stats['amplification_queries']}")