# CryptoShield × Business Helper — Integration Guide
**Author: 23BCE1725 — Yerav Aaron Charan**

---

## What Was Integrated

The **CryptoDa** network security project has been embedded as a **middleware security layer** inside Business Helper's Flask backend.

```
Business Helper (Flask app)
      │
      ▼
  CryptoShield (security.py)   ◄── before every request
      │
      ├── 1. Permanent Blacklist check
      ├── 2. Temporary Block check
      ├── 3. Rate Limit / DoS / SYN Flood detection
      ├── 4. Path Scan detection (404 tracking)
      └── 5. DPI — SQL Injection / XSS / Command Injection
                     (cryptoda_dpi.py — same patterns as CryptoDa)
```

---

## Attack Detection & Mitigation

| Attack Type | Detection Method | Mitigation |
|---|---|---|
| **Brute Force Login** | ≥5 failed logins / 60s per IP | Temp block 5 min |
| **SYN Flood / DoS** | ≥60 requests / 10s per IP | Temp block 2 min |
| **Path Scanning** | ≥10 HTTP 404s / 30s per IP | Temp block 5 min |
| **SQL Injection** | DPI: `UNION SELECT`, `DROP TABLE`, etc. | Permanent blacklist |
| **XSS** | DPI: `<script>`, `onerror=`, etc. | Permanent blacklist |
| **Command Injection** | DPI: `; rm -rf`, `bash -i`, etc. | Permanent blacklist |
| **Reverse Shell** | DPI: `nc -e`, `/bin/sh`, etc. | Permanent blacklist |
| **Malware Download** | DPI: `wget http`, `powershell -enc` | Permanent blacklist |

---

## Files Added

```
backend/
├── security.py          ← Main integration layer (new)
├── cryptoda_dpi.py      ← From CryptoDa — payload inspection
├── cryptoda_log.py      ← From CryptoDa — AES-256 encrypted logger
├── cryptoda_alerts.py   ← From CryptoDa — email/SMS alerts
├── cryptoda_geoip.py    ← From CryptoDa — attacker geolocation
├── cryptoda_tls.py      ← From CryptoDa — TLS inspection
├── models/              ← ML models from CryptoDa (RF + IsolationForest)
│   ├── rf_classifier.joblib
│   ├── iso_forest.joblib
│   ├── scaler.joblib
│   └── model_meta.json
├── geoip/
│   └── GeoLite2-City.mmdb   ← GeoIP database
└── logs/
    ├── suspicious_packets.enc   ← AES-256 encrypted event log
    ├── blacklisted_ips.json     ← Persistent IP blacklist
    └── SECRET.key               ← Fernet encryption key (KEEP SAFE)

frontend/
└── security_dashboard.html  ← Real-time security panel (new)
```

---

## How to Run

```bash
cd backend
pip install -r requirements.txt
python app.py
```

Then open:
- **App**: `http://127.0.0.1:5500` (frontend, via Live Server)
- **Security Dashboard**: `http://127.0.0.1:5000/security/dashboard`
- **Security Stats API**: `http://127.0.0.1:5000/security/stats`

---

## Security API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/security/stats` | GET | Live stats, blocked IPs, config |
| `/security/dashboard` | GET | Web dashboard UI |
| `/security/unblock/<ip>` | POST | Manually unblock a temp-blocked IP |
| `/security/blacklist/<ip>` | POST | Manually blacklist an IP |
| `/security/blacklist/<ip>` | DELETE | Remove IP from blacklist |
| `/security/log/export` | GET | Export decrypted AES log to JSON |
| `/security/log/download` | GET | Download decrypted log file |
| `/security/reset` | POST | Reset all stats and blocks |

---

## Configuring Alerts

Edit `backend/cryptoda_alerts.py` (or `cryptoda_backend.py` settings block):

```python
alert_system.email_enabled = True
alert_system.email_user    = "your@gmail.com"
alert_system.email_password= "app_password"
alert_system.email_to      = "admin@yourcompany.com"

# For SMS (requires Twilio):
alert_system.sms_enabled   = True
alert_system.twilio_sid    = "ACxxx..."
alert_system.twilio_token  = "..."
alert_system.twilio_from   = "+1..."
alert_system.sms_to        = "+91..."
```

Alerts fire when suspicious event count crosses `ALERT_THRESHOLD = 50`.

---

## Tuning Thresholds

Edit `CONFIG` in `backend/security.py`:

```python
CONFIG = {
    "BRUTE_MAX_FAILURES":  5,   # increase if users mistype often
    "BRUTE_WINDOW_SECONDS":60,
    "BRUTE_BLOCK_SECONDS": 300,

    "RATE_MAX_REQUESTS":   60,  # increase for high-traffic deployments
    "RATE_WINDOW_SECONDS": 10,
    "RATE_BLOCK_SECONDS":  120,

    "SCAN_MAX_404s":       10,
    "SCAN_WINDOW_SECONDS": 30,

    "ALERT_THRESHOLD":     50,
}
```
