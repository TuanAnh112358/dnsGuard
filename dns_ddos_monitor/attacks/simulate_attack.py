#!/usr/bin/env python3
"""
DNS Attack Simulator
Mô phỏng các loại tấn công DDoS DNS để test hệ thống giám sát
"""

import socket
import struct
import random
import time
import threading
import json
from datetime import datetime
from typing import List, Dict, Optional
import os
import sys

# DNS packet construction
class DNSPacket:
    """Tạo DNS packets cho simulation"""
    
    def __init__(self):
        self.transaction_id = random.randint(0, 65535)
        self.flags = 0x0100  # Standard query
        self.questions = 1
        self.answer_rrs = 0
        self.authority_rrs = 0
        self.additional_rrs = 0
    
    def create_dns_query(self, domain: str, query_type: str = "A", source_ip: str = None) -> bytes:
        """Tạo DNS query packet"""
        
        # DNS Header (12 bytes)
        header = struct.pack('!HHHHHH', 
                           self.transaction_id,
                           self.flags,
                           self.questions,
                           self.answer_rrs,
                           self.authority_rrs,
                           self.additional_rrs)
        
        # DNS Question
        question = self._encode_domain(domain)
        
        # Query Type
        qtype_map = {
            'A': 1, 'NS': 2, 'CNAME': 5, 'MX': 15, 'TXT': 16, 
            'AAAA': 28, 'ANY': 255, 'DNSKEY': 48, 'RRSIG': 46
        }
        qtype = qtype_map.get(query_type.upper(), 1)
        
        question += struct.pack('!HH', qtype, 1)  # Type and Class (IN)
        
        return header + question
    
    def _encode_domain(self, domain: str) -> bytes:
        """Encode domain name cho DNS packet"""
        encoded = b''
        for part in domain.split('.'):
            if part:  # Skip empty parts
                encoded += struct.pack('!B', len(part)) + part.encode('ascii')
        encoded += b'\x00'  # Null terminator
        return encoded

class AttackSimulator:
    """Simulator cho các loại tấn công DNS"""
    
    def __init__(self, config_file: str = None):
        if config_file and os.path.exists(config_file):
            with open(config_file, 'r') as f:
                self.config = json.load(f)
        else:
            # Default config
            self.config = {
                "target_ip": "192.168.85.130",
                "target_port": 53,
                "query_per_minute": 1000,
                "spoofed_ip_range": {"start": 100, "end": 200},
                "attack_types": {
                    "dns_flood": {"enabled": True},
                    "nxdomain_attack": {"enabled": True},
                    "amplification_attack": {"enabled": True},
                    "dga_simulation": {"enabled": True}
                }
            }
        
        self.target_ip = self.config.get('target_ip', '192.168.85.130')
        self.target_port = self.config.get('target_port', 53)
        self.base_ip = self.config.get('source_ips', {}).get('base_ip', '192.168.85.')
        self.ip_range_start = self.config.get('spoofed_ip_range', {}).get('start', 100)
        self.ip_range_end = self.config.get('spoofed_ip_range', {}).get('end', 200)
        
        self.running = False
        self.stats = {
            'total_queries': 0,
            'successful_queries': 0,
            'failed_queries': 0,
            'start_time': None,
            'attack_types': {}
        }
        
        # Pre-generated data
        self.dga_domains = self._generate_dga_domains(1000)
        self.legitimate_domains = [
            'google.com', 'facebook.com', 'amazon.com', 'microsoft.com',
            'github.com', 'stackoverflow.com', 'wikipedia.org', 'youtube.com'
        ]
        self.nxdomain_targets = self._generate_nxdomain_targets(500)
    
    def _generate_random_ip(self) -> str:
        """Tạo random IP trong dải đã định"""
        last_octet = random.randint(self.ip_range_start, self.ip_range_end)
        return f"{self.base_ip}{last_octet}"
    
    def _generate_dga_domains(self, count: int) -> List[str]:
        """Tạo domains giống DGA"""
        domains = []
        tlds = ['.com', '.net', '.org', '.tk', '.ml', '.ga', '.cf']
        
        for _ in range(count):
            # Random string generation mimicking DGA
            length = random.randint(8, 20)
            domain = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=length))
            tld = random.choice(tlds)
            domains.append(domain + tld)
        
        return domains
    
    def _generate_nxdomain_targets(self, count: int) -> List[str]:
        """Tạo domains không tồn tại"""
        domains = []
        prefixes = ['nonexistent', 'fake', 'invalid', 'notreal', 'missing']
        suffixes = ['test', 'domain', 'site', 'server', 'host']
        tlds = ['.com', '.org', '.net', '.info']
        
        for _ in range(count):
            prefix = random.choice(prefixes)
            suffix = random.choice(suffixes)
            number = random.randint(1000, 9999)
            tld = random.choice(tlds)
            domains.append(f"{prefix}{number}{suffix}{tld}")
        
        return domains
    
    def dns_flood_attack(self, duration_seconds: int = 60, qps: int = 100) -> Dict:
        """Mô phỏng DNS Flood attack"""
        print(f"🚀 Starting DNS Flood Attack - {qps} QPS for {duration_seconds}s")
        
        attack_stats = {
            'attack_type': 'DNS_FLOOD',
            'start_time': datetime.now().isoformat(),
            'duration': duration_seconds,
            'target_qps': qps,
            'queries_sent': 0,
            'successful': 0,
            'failed': 0
        }
        
        start_time = time.time()
        end_time = start_time + duration_seconds
        
        while time.time() < end_time and self.running:
            try:
                # Tạo DNS query
                dns_packet = DNSPacket()
                domain = random.choice(self.legitimate_domains)
                query_types = ['A', 'AAAA', 'MX', 'NS', 'TXT']
                query_type = random.choice(query_types)
                
                packet = dns_packet.create_dns_query(domain, query_type)
                
                # Gửi query
                source_ip = self._generate_random_ip()
                success = self._send_dns_query(packet, source_ip)
                
                if success:
                    attack_stats['successful'] += 1
                else:
                    attack_stats['failed'] += 1
                
                attack_stats['queries_sent'] += 1
                self.stats['total_queries'] += 1
                
                # Rate limiting
                time.sleep(1.0 / qps)
                
            except KeyboardInterrupt:
                break
            except Exception as e:
                attack_stats['failed'] += 1
                print(f"Error in DNS flood: {e}")
        
        attack_stats['end_time'] = datetime.now().isoformat()
        attack_stats['actual_duration'] = time.time() - start_time
        attack_stats['actual_qps'] = attack_stats['queries_sent'] / attack_stats['actual_duration']
        
        self.stats['attack_types']['DNS_FLOOD'] = attack_stats
        print(f"✅ DNS Flood completed: {attack_stats['queries_sent']} queries sent")
        
        return attack_stats
    
    def nxdomain_attack(self, duration_seconds: int = 60, qps: int = 50) -> Dict:
        """Mô phỏng NXDOMAIN attack"""
        print(f"🚀 Starting NXDOMAIN Attack - {qps} QPS for {duration_seconds}s")
        
        attack_stats = {
            'attack_type': 'NXDOMAIN_ATTACK',
            'start_time': datetime.now().isoformat(),
            'duration': duration_seconds,
            'target_qps': qps,
            'queries_sent': 0,
            'successful': 0,
            'failed': 0,
            'unique_domains': set()
        }
        
        start_time = time.time()
        end_time = start_time + duration_seconds
        
        while time.time() < end_time and self.running:
            try:
                # Tạo DNS query cho domain không tồn tại
                dns_packet = DNSPacket()
                domain = random.choice(self.nxdomain_targets)
                
                # Thêm random subdomain để tăng diversity
                if random.random() < 0.5:
                    subdomain = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=6))
                    domain = f"{subdomain}.{domain}"
                
                attack_stats['unique_domains'].add(domain)
                
                packet = dns_packet.create_dns_query(domain, 'A')
                
                # Gửi query
                source_ip = self._generate_random_ip()
                success = self._send_dns_query(packet, source_ip)
                
                if success:
                    attack_stats['successful'] += 1
                else:
                    attack_stats['failed'] += 1
                
                attack_stats['queries_sent'] += 1
                self.stats['total_queries'] += 1
                
                # Rate limiting
                time.sleep(1.0 / qps)
                
            except KeyboardInterrupt:
                break
            except Exception as e:
                attack_stats['failed'] += 1
                print(f"Error in NXDOMAIN attack: {e}")
        
        attack_stats['end_time'] = datetime.now().isoformat()
        attack_stats['actual_duration'] = time.time() - start_time
        attack_stats['unique_domains_count'] = len(attack_stats['unique_domains'])
        attack_stats['unique_domains'] = list(attack_stats['unique_domains'])[:50]  # Limit for JSON
        
        self.stats['attack_types']['NXDOMAIN_ATTACK'] = attack_stats
        print(f"✅ NXDOMAIN Attack completed: {attack_stats['queries_sent']} queries sent")
        
        return attack_stats
    
    def amplification_attack(self, duration_seconds: int = 60, qps: int = 20) -> Dict:
        """Mô phỏng DNS Amplification attack"""
        print(f"🚀 Starting DNS Amplification Attack - {qps} QPS for {duration_seconds}s")
        
        attack_stats = {
            'attack_type': 'DNS_AMPLIFICATION',
            'start_time': datetime.now().isoformat(),
            'duration': duration_seconds,
            'target_qps': qps,
            'queries_sent': 0,
            'successful': 0,
            'failed': 0,
            'query_types_used': {}
        }
        
        # High amplification query types
        amp_types = ['ANY', 'TXT', 'DNSKEY', 'RRSIG']
        amp_targets = [
            'google.com', 'cloudflare.com', 'amazon.com', 
            'microsoft.com', 'facebook.com'
        ]
        
        start_time = time.time()
        end_time = start_time + duration_seconds
        
        while time.time() < end_time and self.running:
            try:
                # Tạo amplification query
                dns_packet = DNSPacket()
                domain = random.choice(amp_targets)
                query_type = random.choice(amp_types)
                
                packet = dns_packet.create_dns_query(domain, query_type)
                
                # Track query types
                attack_stats['query_types_used'][query_type] = \
                    attack_stats['query_types_used'].get(query_type, 0) + 1
                
                # Gửi query với spoofed IP
                source_ip = self._generate_random_ip()
                success = self._send_dns_query(packet, source_ip)
                
                if success:
                    attack_stats['successful'] += 1
                else:
                    attack_stats['failed'] += 1
                
                attack_stats['queries_sent'] += 1
                self.stats['total_queries'] += 1
                
                # Rate limiting (lower for amplification)
                time.sleep(1.0 / qps)
                
            except KeyboardInterrupt:
                break
            except Exception as e:
                attack_stats['failed'] += 1
                print(f"Error in amplification attack: {e}")
        
        attack_stats['end_time'] = datetime.now().isoformat()
        attack_stats['actual_duration'] = time.time() - start_time
        
        self.stats['attack_types']['DNS_AMPLIFICATION'] = attack_stats
        print(f"✅ Amplification Attack completed: {attack_stats['queries_sent']} queries sent")
        
        return attack_stats
    
    def dga_simulation(self, duration_seconds: int = 60, qps: int = 30) -> Dict:
        """Mô phỏng DGA domains"""
        print(f"🚀 Starting DGA Simulation - {qps} QPS for {duration_seconds}s")
        
        attack_stats = {
            'attack_type': 'DGA_SIMULATION',
            'start_time': datetime.now().isoformat(),
            'duration': duration_seconds,
            'target_qps': qps,
            'queries_sent': 0,
            'successful': 0,
            'failed': 0,
            'dga_domains_used': []
        }
        
        start_time = time.time()
        end_time = start_time + duration_seconds
        
        while time.time() < end_time and self.running:
            try:
                # Tạo DGA query
                dns_packet = DNSPacket()
                domain = random.choice(self.dga_domains)
                
                attack_stats['dga_domains_used'].append(domain)
                
                packet = dns_packet.create_dns_query(domain, 'A')
                
                # Gửi query
                source_ip = self._generate_random_ip()
                success = self._send_dns_query(packet, source_ip)
                
                if success:
                    attack_stats['successful'] += 1
                else:
                    attack_stats['failed'] += 1
                
                attack_stats['queries_sent'] += 1
                self.stats['total_queries'] += 1
                
                # Rate limiting
                time.sleep(1.0 / qps)
                
            except KeyboardInterrupt:
                break
            except Exception as e:
                attack_stats['failed'] += 1
                print(f"Error in DGA simulation: {e}")
        
        attack_stats['end_time'] = datetime.now().isoformat()
        attack_stats['actual_duration'] = time.time() - start_time
        attack_stats['unique_dga_domains'] = len(set(attack_stats['dga_domains_used']))
        attack_stats['dga_domains_used'] = attack_stats['dga_domains_used'][:100]  # Limit for JSON
        
        self.stats['attack_types']['DGA_SIMULATION'] = attack_stats
        print(f"✅ DGA Simulation completed: {attack_stats['queries_sent']} queries sent")
        
        return attack_stats
    
    def _send_dns_query(self, packet: bytes, source_ip: str = None) -> bool:
        """Gửi DNS query packet"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2)  # 2 second timeout
            
            # Note: IP spoofing requires raw sockets and root privileges
            # For testing purposes, we'll use regular sockets
            sock.sendto(packet, (self.target_ip, self.target_port))
            
            # Try to receive response (optional)
            try:
                response, addr = sock.recvfrom(512)
                sock.close()
                return True
            except socket.timeout:
                sock.close()
                return True  # Query was sent, timeout is acceptable
            
        except Exception as e:
            return False
    
    def run_combined_attack(self, duration_seconds: int = 300) -> Dict:
        """Chạy nhiều loại tấn công cùng lúc"""
        print(f"🚀 Starting Combined Attack for {duration_seconds} seconds")
        
        self.running = True
        self.stats['start_time'] = datetime.now().isoformat()
        
        # Tạo threads cho các loại tấn công
        threads = []
        
        if self.config['attack_types']['dns_flood']['enabled']:
            t1 = threading.Thread(target=self.dns_flood_attack, 
                                args=(duration_seconds, 50))
            threads.append(t1)
        
        if self.config['attack_types']['nxdomain_attack']['enabled']:
            t2 = threading.Thread(target=self.nxdomain_attack, 
                                args=(duration_seconds, 25))
            threads.append(t2)
        
        if self.config['attack_types']['amplification_attack']['enabled']:
            t3 = threading.Thread(target=self.amplification_attack, 
                                args=(duration_seconds, 10))
            threads.append(t3)
        
        if self.config['attack_types']['dga_simulation']['enabled']:
            t4 = threading.Thread(target=self.dga_simulation, 
                                args=(duration_seconds, 15))
            threads.append(t4)
        
        # Start all threads
        for thread in threads:
            thread.start()
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join()
        
        self.running = False
        self.stats['end_time'] = datetime.now().isoformat()
        
        print(f"✅ Combined Attack completed")
        print(f"Total queries sent: {self.stats['total_queries']}")
        
        return self.stats
    
    def save_attack_log(self, filename: str = None):
        """Lưu log attack"""
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"data/attack_log_{timestamp}.json"
        
        os.makedirs(os.path.dirname(filename), exist_ok=True)
        
        with open(filename, 'w') as f:
            json.dump(self.stats, f, indent=2)
        
        print(f"Attack log saved to {filename}")
    
    def stop_attack(self):
        """Dừng attack"""
        self.running = False
        print("🛑 Attack stopped")

def main():
    """Main function để chạy attack simulator"""
    
    if len(sys.argv) < 2:
        print("Usage: python simulate_attack.py <config_file> [attack_type] [duration]")
        print("Attack types: flood, nxdomain, amplification, dga, combined")
        sys.exit(1)
    
    config_file = sys.argv[1]
    attack_type = sys.argv[2] if len(sys.argv) > 2 else "combined"
    duration = int(sys.argv[3]) if len(sys.argv) > 3 else 60
    
    # Tạo simulator
    simulator = AttackSimulator(config_file)
    
    print(f"🎯 Target: {simulator.target_ip}:{simulator.target_port}")
    print(f"📊 Attack type: {attack_type}")
    print(f"⏱️  Duration: {duration} seconds")
    print("=" * 50)
    
    try:
        if attack_type == "flood":
            simulator.dns_flood_attack(duration, 100)
        elif attack_type == "nxdomain":
            simulator.nxdomain_attack(duration, 50)
        elif attack_type == "amplification":
            simulator.amplification_attack(duration, 20)
        elif attack_type == "dga":
            simulator.dga_simulation(duration, 30)
        elif attack_type == "combined":
            simulator.run_combined_attack(duration)
        else:
            print(f"Unknown attack type: {attack_type}")
            sys.exit(1)
        
        # Save results
        simulator.save_attack_log()
        
        # Print summary
        print("\n" + "=" * 50)
        print("ATTACK SUMMARY:")
        print(f"Total queries: {simulator.stats['total_queries']}")
        for attack_name, attack_data in simulator.stats['attack_types'].items():
            print(f"{attack_name}: {attack_data.get('queries_sent', 0)} queries")
        
    except KeyboardInterrupt:
        print("\n🛑 Attack interrupted by user")
        simulator.stop_attack()
        simulator.save_attack_log()

if __name__ == "__main__":
    main()