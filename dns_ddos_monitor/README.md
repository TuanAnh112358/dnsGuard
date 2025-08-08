# DNS DDoS Monitor

🛡️ **Hệ thống giám sát và phát hiện tấn công DDoS vào DNS server sử dụng Python, RPZ và DGA Detection**

## 📋 Mục tiêu

Hệ thống có khả năng:
- ✅ Phân tích log truy vấn DNS từ BIND9
- ✅ Phát hiện tấn công DDoS như DNS Query Flood, NXDOMAIN Attack, Amplification Query
- ✅ Phát hiện domain sinh ngẫu nhiên (DGA) bằng Machine Learning
- ✅ Chặn domain độc hại (IOC) bằng RPZ (DNS Firewall)
- ✅ Tự động chặn IP tấn công bằng iptables
- ✅ Gửi cảnh báo qua email
- ✅ Dashboard theo dõi (tùy chọn)

## 🏗️ Kiến trúc hệ thống

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   BIND9 DNS     │    │   Python         │    │   Kali Linux    │
│   Server        │────│   Monitoring     │    │   Attack        │
│   + RPZ         │    │   System         │    │   Simulator     │
│ 192.168.85.130  │    │                  │    │ 192.168.85.100  │
└─────────────────┘    └──────────────────┘    └─────────────────┘
                              │
                    ┌─────────┼─────────┐
                    │         │         │
            ┌───────▼───┐ ┌───▼───┐ ┌───▼────┐
            │ iptables  │ │  RPZ  │ │ Email  │
            │ Firewall  │ │ Block │ │ Alert  │
            └───────────┘ └───────┘ └────────┘
```

## 📁 Cấu trúc dự án

```
dns_ddos_monitor/
├── config/
│   ├── monitor_config.json     # Cấu hình giám sát
│   └── attack_config.json      # Cấu hình mô phỏng tấn công
├── core/
│   ├── log_reader.py           # Đọc & phân tích DNS log
│   ├── threshold_detector.py   # Phát hiện IP vượt ngưỡng
│   ├── dga_classifier.py       # ML phát hiện DGA domains
│   ├── firewall_controller.py  # Quản lý iptables
│   ├── rpz_manager.py          # Quản lý RPZ zones
│   └── alert_sender.py         # Gửi email cảnh báo
├── attacks/
│   └── simulate_attack.py      # Mô phỏng tấn công
├── data/                       # Thư mục chứa logs và data
├── dashboard/                  # Flask dashboard (tùy chọn)
├── main.py                     # Chương trình chính
├── requirements.txt
└── README.md
```

## 🚀 Cài đặt

### 1. Yêu cầu hệ thống

- **OS**: Ubuntu Server 20.04+ (cho DNS server)
- **Python**: 3.8+
- **BIND9**: 9.16+
- **Quyền**: Root (để sử dụng iptables)

### 2. Cài đặt dependencies

```bash
# Clone repository
git clone <repository-url>
cd dns_ddos_monitor

# Cài đặt Python packages
pip3 install -r requirements.txt

# Cài đặt BIND9 (nếu chưa có)
sudo apt update
sudo apt install bind9 bind9-utils bind9-doc
```

### 3. Cấu hình BIND9

#### 3.1 Cấu hình RPZ trong `/etc/bind/named.conf.local`:

```bash
// RPZ Configuration
zone "rpz.local" {
    type master;
    file "/etc/bind/db.rpz";
    allow-query { none; };
};

// Enable RPZ
options {
    response-policy { zone "rpz.local"; };
};
```

#### 3.2 Cấu hình query logging trong `/etc/bind/named.conf.local`:

```bash
logging {
    channel query_log {
        file "/var/log/bind/query.log" versions 3 size 10m;
        severity info;
        print-time yes;
        print-category yes;
    };
    category queries { query_log; };
};
```

#### 3.3 Tạo thư mục log:

```bash
sudo mkdir -p /var/log/bind
sudo chown bind:bind /var/log/bind
sudo chmod 755 /var/log/bind
```

#### 3.4 Tạo file RPZ ban đầu:

```bash
sudo nano /etc/bind/db.rpz
```

Nội dung:
```
$TTL 300
@  IN  SOA  rpz.local. admin.rpz.local. (
    2023120801  ; Serial
    3600        ; Refresh
    1800        ; Retry
    604800      ; Expire
    300 )       ; Minimum TTL

@  IN  NS   rpz.local.

; Blocked domains will be added here automatically
```

#### 3.5 Restart BIND9:

```bash
sudo systemctl restart bind9
sudo systemctl enable bind9
```

### 4. Cấu hình hệ thống

#### 4.1 Tạo symlink cho DNS log:

```bash
sudo ln -sf /var/log/bind/query.log data/query.log
```

#### 4.2 Cấu hình email (sendmail):

```bash
sudo apt install sendmail
sudo systemctl enable sendmail
```

#### 4.3 Cấu hình quyền sudo cho iptables:

Thêm vào `/etc/sudoers`:
```
your_user ALL=(ALL) NOPASSWD: /sbin/iptables, /sbin/ip6tables
```

## ⚙️ Cấu hình

### 1. Cấu hình giám sát (`config/monitor_config.json`)

```json
{
  "log_file": "data/query.log",
  "thresholds": {
    "query_count": 200,
    "time_window_minutes": 5
  },
  "whitelist_ips": ["127.0.0.1", "::1"],
  "alert_email": "admin@example.com",
  "use_dga_detection": true,
  "use_rpz_filtering": true,
  "rpz_file": "/etc/bind/db.rpz"
}
```

### 2. Cấu hình tấn công (`config/attack_config.json`)

```json
{
  "target_ip": "192.168.85.130",
  "target_port": 53,
  "query_per_minute": 2000,
  "attack_types": {
    "dns_flood": {"enabled": true},
    "nxdomain_attack": {"enabled": true},
    "amplification_attack": {"enabled": true},
    "dga_simulation": {"enabled": true}
  }
}
```

## 🎮 Sử dụng

### 1. Chạy hệ thống giám sát

#### Interactive mode:
```bash
python3 main.py config/monitor_config.json
```

#### Daemon mode:
```bash
python3 main.py config/monitor_config.json --daemon
```

#### Test cấu hình:
```bash
python3 main.py config/monitor_config.json --test
```

### 2. Mô phỏng tấn công (từ máy Kali)

#### Tấn công tổng hợp:
```bash
python3 attacks/simulate_attack.py config/attack_config.json combined 300
```

#### Các loại tấn công riêng lẻ:
```bash
# DNS Flood
python3 attacks/simulate_attack.py config/attack_config.json flood 60

# NXDOMAIN Attack  
python3 attacks/simulate_attack.py config/attack_config.json nxdomain 60

# Amplification Attack
python3 attacks/simulate_attack.py config/attack_config.json amplification 60

# DGA Simulation
python3 attacks/simulate_attack.py config/attack_config.json dga 60
```

### 3. Lệnh interactive mode

Khi chạy interactive mode, bạn có thể sử dụng các lệnh:

```
monitor> status    # Hiển thị trạng thái hệ thống
monitor> stats     # Hiển thị thống kê
monitor> threats   # Hiển thị threats gần đây
monitor> test      # Gửi test email
monitor> stop      # Dừng giám sát
monitor> quit      # Thoát chương trình
```

## 🔍 Các tính năng chính

### 1. Phát hiện tấn công

- **DNS Query Flood**: Phát hiện dựa trên số lượng queries/IP trong time window
- **NXDOMAIN Attack**: Phát hiện queries đến domains không tồn tại
- **DNS Amplification**: Phát hiện queries loại ANY, TXT, DNSKEY
- **Rate Limiting**: Giới hạn queries per second per IP

### 2. Machine Learning DGA Detection

- Sử dụng RandomForest classifier
- Phân tích entropy, n-grams, linguistic features
- Tự động học từ legitimate và DGA domains
- Confidence scoring cho độ tin cậy

### 3. Tự động chặn

- **Firewall**: Chặn IP bằng iptables với timeout tự động
- **RPZ**: Chặn domains độc hại qua DNS response
- **Whitelist**: Bảo vệ IPs quan trọng
- **Rollback**: Tự động rollback khi có lỗi

### 4. Cảnh báo thông minh

- Email alerts với HTML formatting
- Rate limiting để tránh spam
- Cooldown period cho cùng một threat
- Summary reports định kỳ

## 📊 Monitoring và Logs

### 1. Log files

- `data/dns_monitor.log`: System logs
- `data/alerts_log.json`: Alert history
- `data/blocked_ips.txt`: Blocked IPs log
- `data/monitor_stats.json`: System statistics

### 2. Thống kê

Hệ thống theo dõi:
- Tổng queries processed
- Threats detected theo loại và severity
- IPs và domains blocked
- Alerts sent
- System uptime và performance

## 🧪 Testing

### 1. Test từng component:

```bash
# Test log reader
python3 core/log_reader.py

# Test DGA classifier
python3 core/dga_classifier.py

# Test threshold detector
python3 core/threshold_detector.py

# Test RPZ manager
python3 core/rpz_manager.py
```

### 2. Test tích hợp:

```bash
# Test cấu hình
python3 main.py config/monitor_config.json --test

# Test với attack simulation
python3 attacks/simulate_attack.py config/attack_config.json flood 30
```

## 🛠️ Troubleshooting

### 1. Lỗi thường gặp

**DNS log không được đọc:**
```bash
# Kiểm tra quyền
ls -la data/query.log
sudo chmod 644 /var/log/bind/query.log
```

**Iptables permission denied:**
```bash
# Thêm sudo rules
echo "your_user ALL=(ALL) NOPASSWD: /sbin/iptables" | sudo tee -a /etc/sudoers
```

**BIND9 RPZ không hoạt động:**
```bash
# Kiểm tra cấu hình
sudo named-checkconf
sudo named-checkzone rpz.local /etc/bind/db.rpz
```

### 2. Debug mode

Bật debug logging trong config:
```json
{
  "log_level": "DEBUG"
}
```

## 📈 Performance

### Khuyến nghị hệ thống:

- **RAM**: 2GB+ (cho ML models)
- **CPU**: 2+ cores
- **Disk**: 10GB+ (cho logs)
- **Network**: 100Mbps+

### Tối ưu hóa:

- Điều chỉnh `monitor_interval_seconds` cho performance
- Sử dụng `maxlen` trong deque cho memory management
- Cleanup định kỳ logs và backups

## 🤝 Contributing

1. Fork repository
2. Tạo feature branch
3. Commit changes
4. Push và tạo Pull Request

## 📄 License

MIT License - xem file LICENSE để biết thêm chi tiết.

## 📞 Support

- Email: support@example.com
- Issues: GitHub Issues
- Documentation: Wiki

---

**⚠️ Chú ý**: Hệ thống này được thiết kế cho mục đích nghiên cứu và testing. Trong môi trường production, cần bổ sung thêm các biện pháp bảo mật và monitoring.