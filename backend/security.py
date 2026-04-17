"""
╔══════════════════════════════════════════════════════════════════╗
║         CryptoShield — Security Layer for Business Helper        ║
║         Integrated from CryptoDa ML Backend v4.3                 ║
║         Author: 23BCE1725 — Yerav Aaron Charan                   ║
╠══════════════════════════════════════════════════════════════════╣
║  DETECTS:                                                         ║
║    • Brute Force Attacks  (repeated login failures per IP)        ║
║    • SYN Flood / DoS      (abnormal HTTP request rate)            ║
║    • Path Scanning        (probing non-existent endpoints)        ║
║    • SQL Injection / XSS  (DPI payload inspection from CryptoDa)  ║
║    • Command Injection / Reverse Shell / Malware DL patterns      ║
║                                                                   ║
║  MITIGATES:                                                       ║
║    • Temporary IP block   (auto-expires after cooldown)           ║
║    • Permanent blacklist  (persisted to JSON file)                ║
║    • Login rate limiting  (returns 429 with retry hint)           ║
║    • Email + SMS alerts   (via CryptoDa AlertSystem)              ║
║    • AES-256 encrypted event log (via CryptoDa EncryptedLogger)   ║
╚══════════════════════════════════════════════════════════════════╝
"""

import time
import threading
import json
import os
import logging
import collections
from collections import defaultdict, deque
from datetime import datetime
from flask import request, jsonify, g

# ── Import CryptoDa modules ───────────────────────────────────────
from cryptoda_dpi import inspect_payload, SUSPICIOUS_PATTERNS
from cryptoda_log import EncryptedLogger
from cryptoda_alerts import alert_system

try:
    from cryptoda_geoip import lookup_ip
    GEOIP_AVAILABLE = True
except Exception:
    GEOIP_AVAILABLE = False
    def lookup_ip(ip): return None

# ── Logger setup ─────────────────────────────────────────────────
log = logging.getLogger("CryptoShield")
if not log.handlers:
    h = logging.StreamHandler()
    h.setFormatter(logging.Formatter("[%(asctime)s] [CryptoShield] %(levelname)s — %(message)s", "%H:%M:%S"))
    log.addHandler(h)
log.setLevel(logging.INFO)

# ═════════════════════════════════════════════════════════════════
#  CONFIGURATION
# ═════════════════════════════════════════════════════════════════
CONFIG = {
    # Brute Force detection
    "BRUTE_MAX_FAILURES": 5,
    "BRUTE_WINDOW_SECONDS": 60,
    "BRUTE_BLOCK_SECONDS": 300,

    # Rate Limiting / DoS / SYN-Flood (HTTP-level)
    "RATE_MAX_REQUESTS": 60,
    "RATE_WINDOW_SECONDS": 10,
    "RATE_BLOCK_SECONDS": 120,

    # Path Scanning
    "SCAN_MAX_404s": 10,
    "SCAN_WINDOW_SECONDS": 30,

    # Alert threshold (mirrors CryptoDa ALERT_THRESHOLD = 50)
    "ALERT_THRESHOLD": 50,

    # Persistence
    "BLACKLIST_FILE": "logs/blacklisted_ips.json",
}

# ═════════════════════════════════════════════════════════════════
#  SHARED STATE
# ═════════════════════════════════════════════════════════════════
_lock = threading.Lock()

_brute_failures: dict = defaultdict(deque)   # ip -> [timestamps of failures]
_request_log: dict   = defaultdict(deque)    # ip -> [timestamps of all requests]
_scan_log: dict      = defaultdict(deque)    # ip -> [timestamps of 404 hits]
_temp_blocked: dict  = {}                    # ip -> unblock_timestamp
_blacklist: set      = set()                 # permanently blocked IPs

# GeoIP attack log — for threat map
_geo_attacks: collections.deque = collections.deque(maxlen=500)  # last 500 attack geolocations

stats = {
    "total_requests":      0,
    "blocked_requests":    0,
    "brute_force_detected":0,
    "dos_detected":        0,
    "scan_detected":       0,
    "dpi_detected":        0,
    "ips_temp_blocked":    0,
    "ips_blacklisted":     0,
    "last_reset":          datetime.now().isoformat(),
}
_last_alert_count = 0

# ── AES-256 Encrypted Logger (from CryptoDa) ─────────────────────
os.makedirs("logs", exist_ok=True)
encrypted_logger = EncryptedLogger()


# ═════════════════════════════════════════════════════════════════
#  BLACKLIST PERSISTENCE
# ═════════════════════════════════════════════════════════════════
def _load_blacklist():
    global _blacklist
    path = CONFIG["BLACKLIST_FILE"]
    if os.path.exists(path):
        try:
            with open(path) as f:
                _blacklist = set(json.load(f).get("ips", []))
            log.info(f"Loaded {len(_blacklist)} blacklisted IPs from disk")
        except Exception as e:
            log.error(f"Could not load blacklist: {e}")

def _save_blacklist():
    path = CONFIG["BLACKLIST_FILE"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        with open(path, "w") as f:
            json.dump({"ips": list(_blacklist), "updated": datetime.now().isoformat()}, f, indent=2)
    except Exception as e:
        log.error(f"Could not save blacklist: {e}")

_load_blacklist()


# ═════════════════════════════════════════════════════════════════
#  INTERNAL HELPERS
# ═════════════════════════════════════════════════════════════════
def _get_client_ip() -> str:
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _prune_window(dq: deque, window: int) -> deque:
    cutoff = time.time() - window
    while dq and dq[0] < cutoff:
        dq.popleft()
    return dq


def _is_temp_blocked(ip: str) -> bool:
    with _lock:
        unblock_at = _temp_blocked.get(ip)
        if unblock_at is None:
            return False
        if time.time() < unblock_at:
            return True
        del _temp_blocked[ip]
        return False


def _block_ip_temporarily(ip: str, seconds: int, reason: str):
    with _lock:
        _temp_blocked[ip] = time.time() + seconds
        stats["ips_temp_blocked"] += 1
    log.warning(f"[BLOCK] {ip} blocked for {seconds}s — {reason}")
    _log_event(ip, "TEMP_BLOCK", reason)
    _maybe_alert()


def _blacklist_ip(ip: str, reason: str):
    with _lock:
        _blacklist.add(ip)
        stats["ips_blacklisted"] += 1
    _save_blacklist()
    log.warning(f"[BLACKLIST] {ip} permanently blacklisted — {reason}")
    _log_event(ip, "BLACKLIST", reason)
    _maybe_alert()


def _log_event(ip: str, event_type: str, reason: str):
    """Write security event to AES-256 encrypted log (CryptoDa EncryptedLogger)."""
    geo = None
    if GEOIP_AVAILABLE:
        try:
            geo = lookup_ip(ip)
        except Exception:
            pass

    # Push to GeoIP attack feed for threat map
    if geo:
        with _lock:
            _geo_attacks.appendleft({
                "ip":         ip,
                "event_type": event_type,
                "reason":     reason,
                "lat":        geo.get("lat"),
                "lon":        geo.get("lon"),
                "city":       geo.get("city", "Unknown"),
                "country":    geo.get("country", "Unknown"),
                "ts":         datetime.now().strftime("%H:%M:%S"),
            })
    try:
        encrypted_logger.log_packet(
            packet={
                "id":       stats["total_requests"],
                "ts":       datetime.now().strftime("%H:%M:%S"),
                "src":      ip,
                "dst":      "BusinessHelper",
                "proto":    "HTTP",
                "src_port": 0,
                "dst_port": 5000,
                "length":   0,
                "ttl":      0,
                "info":     f"{event_type}: {reason}",
                "dpi":      [],
                "geo":      geo,
                "event_type": event_type,
            },
            ml_label="suspicious",
            ml_confidence=1.0,
            reason=reason,
        )
    except Exception as e:
        log.error(f"[LOG ERROR] {e}")


def _maybe_alert():
    """Fire CryptoDa alert (email + SMS) when suspicious count crosses threshold."""
    global _last_alert_count
    total = (stats["brute_force_detected"] + stats["dos_detected"] +
             stats["scan_detected"] + stats["dpi_detected"])
    if total >= CONFIG["ALERT_THRESHOLD"] and _last_alert_count < total:
        try:
            alert_system.send_alert(total)
            log.warning(f"[ALERT] Sent — total suspicious events: {total}")
            _last_alert_count = total
        except Exception as e:
            log.error(f"[ALERT ERROR] {e}")


# ═════════════════════════════════════════════════════════════════
#  DETECTION CHECKS
# ═════════════════════════════════════════════════════════════════
def _check_blacklist(ip):
    with _lock:
        if ip in _blacklist:
            stats["blocked_requests"] += 1
    if ip in _blacklist:
        return jsonify({"success": False, "message": "Access denied.", "security": "IP blacklisted"}), 403
    return None


def _check_temp_block(ip):
    if _is_temp_blocked(ip):
        with _lock:
            stats["blocked_requests"] += 1
        remaining = max(0, int(_temp_blocked.get(ip, 0) - time.time()))
        return jsonify({
            "success": False,
            "message": f"Too many suspicious requests. Try again in {remaining}s.",
            "security": "Temporarily blocked"
        }), 429
    return None


def _check_rate_limit(ip):
    """HTTP-level DoS / SYN-Flood detection."""
    now = time.time()
    with _lock:
        dq = _prune_window(_request_log[ip], CONFIG["RATE_WINDOW_SECONDS"])
        dq.append(now)
        count = len(dq)

    if count > CONFIG["RATE_MAX_REQUESTS"]:
        with _lock:
            stats["dos_detected"] += 1
        _block_ip_temporarily(
            ip, CONFIG["RATE_BLOCK_SECONDS"],
            f"DoS/SYN Flood — {count} req in {CONFIG['RATE_WINDOW_SECONDS']}s"
        )
        return jsonify({
            "success": False,
            "message": "Rate limit exceeded.",
            "security": "DoS/Flood detected — IP temporarily blocked"
        }), 429
    return None


def _check_path_scan(ip):
    """Detect endpoint scanning via accumulated 404 count."""
    with _lock:
        dq = _prune_window(_scan_log[ip], CONFIG["SCAN_WINDOW_SECONDS"])
        count = len(dq)

    if count > CONFIG["SCAN_MAX_404s"]:
        with _lock:
            stats["scan_detected"] += 1
        _block_ip_temporarily(
            ip, CONFIG["BRUTE_BLOCK_SECONDS"],
            f"Path scanning — {count} unknown endpoints hit"
        )
        return jsonify({
            "success": False,
            "message": "Suspicious activity detected.",
            "security": "Path scan detected"
        }), 403
    return None


def _check_dpi(ip):
    """
    Deep Packet Inspection on request body + query string.
    Uses CryptoDa's cryptoda_dpi.inspect_payload() engine directly.
    Detects: SQL injection, XSS, command injection, reverse shells, malware downloads.
    """
    payload = ""
    try:
        if request.content_type and "json" in request.content_type:
            payload = request.get_data(as_text=True)
        elif request.form:
            payload = " ".join(str(v) for v in request.form.values())
        payload += " " + request.query_string.decode(errors="ignore")
    except Exception:
        return None

    if not payload.strip():
        return None

    findings = inspect_payload(payload)
    if findings:
        with _lock:
            stats["dpi_detected"] += 1
        reason = "DPI: " + ", ".join(findings)
        log.warning(f"[DPI] {ip} — {reason}")
        _blacklist_ip(ip, reason)   # DPI attacks → immediate permanent block
        return jsonify({
            "success": False,
            "message": "Malicious payload detected and blocked.",
            "security": reason
        }), 400
    return None


# ═════════════════════════════════════════════════════════════════
#  PUBLIC FUNCTIONS CALLED BY app.py
# ═════════════════════════════════════════════════════════════════
def record_login_failure(ip: str):
    """
    Call from /api/login when credentials are wrong.
    Tracks per-IP failure count; blocks after threshold.
    """
    now = time.time()
    with _lock:
        dq = _prune_window(_brute_failures[ip], CONFIG["BRUTE_WINDOW_SECONDS"])
        dq.append(now)
        count = len(dq)

    log.info(f"[BRUTE] {ip} failure #{count}/{CONFIG['BRUTE_MAX_FAILURES']}")

    if count >= CONFIG["BRUTE_MAX_FAILURES"]:
        with _lock:
            stats["brute_force_detected"] += 1
        _block_ip_temporarily(
            ip, CONFIG["BRUTE_BLOCK_SECONDS"],
            f"Brute Force — {count} failed logins in {CONFIG['BRUTE_WINDOW_SECONDS']}s"
        )


def record_login_success(ip: str):
    """Call from /api/login on successful auth — clears failure count."""
    with _lock:
        _brute_failures.pop(ip, None)


# ═════════════════════════════════════════════════════════════════
#  FLASK MIDDLEWARE HOOKS
# ═════════════════════════════════════════════════════════════════
def before_request_hook():
    """Runs before every request. Blocks bad IPs before any business logic runs."""
    if request.path.startswith("/static") or request.path.startswith("/security"):
        return None

    ip = _get_client_ip()
    g.client_ip = ip

    with _lock:
        stats["total_requests"] += 1

    # Chain of checks — first match returns the block response
    for check in (_check_blacklist, _check_temp_block, _check_rate_limit,
                  _check_path_scan, _check_dpi):
        resp = check(ip)
        if resp:
            return resp

    return None


def after_request_hook(response):
    """Runs after every request — records 404s for path-scan tracking + packet feed."""
    ip = getattr(g, "client_ip", _get_client_ip())

    if response.status_code == 404:
        with _lock:
            _scan_log[ip].append(time.time())

    # Determine if this request was suspicious (already flagged by before_request)
    is_susp  = response.status_code in (400, 403, 429)
    reason   = ""
    dpi_hits = []
    try:
        body = response.get_json(silent=True) or {}
        reason = body.get("security", "")
        if "DPI" in reason:
            dpi_hits = [reason.replace("DPI: ", "")]
    except Exception:
        pass

    # Detect protocol hint from path / content-type
    path  = request.path
    proto = "HTTP"
    if path.startswith("/api/login") or path.startswith("/api/register"):
        proto = "AUTH"
    elif "tls" in path.lower() or request.is_secure:
        proto = "TLS"
    elif "dns" in path.lower():
        proto = "DNS"

    length = int(response.headers.get("Content-Length", 0) or len(response.get_data()))

    try:
        record_packet(ip, request.method, path, response.status_code,
                      length, proto, is_susp, reason, dpi_hits)
    except Exception:
        pass

    return response


# ═════════════════════════════════════════════════════════════════
#  REGISTER WITH FLASK APP
# ═════════════════════════════════════════════════════════════════
def init_security(app):
    """
    Call once in app.py:
        from security import init_security
        init_security(app)
    """
    app.before_request(before_request_hook)
    app.after_request(after_request_hook)
    _register_security_routes(app)

    log.info("=" * 62)
    log.info("  CryptoShield Security Layer — ACTIVE")
    log.info(f"  Brute force   : {CONFIG['BRUTE_MAX_FAILURES']} failures / {CONFIG['BRUTE_WINDOW_SECONDS']}s → block {CONFIG['BRUTE_BLOCK_SECONDS']}s")
    log.info(f"  Rate limit    : {CONFIG['RATE_MAX_REQUESTS']} req / {CONFIG['RATE_WINDOW_SECONDS']}s → block {CONFIG['RATE_BLOCK_SECONDS']}s")
    log.info(f"  Path scan     : {CONFIG['SCAN_MAX_404s']} 404s / {CONFIG['SCAN_WINDOW_SECONDS']}s → block")
    log.info(f"  DPI patterns  : {list(SUSPICIOUS_PATTERNS.keys())}")
    log.info(f"  Encrypted log : logs/suspicious_packets.enc (AES-256 Fernet)")
    log.info(f"  GeoIP         : {'READY' if GEOIP_AVAILABLE else 'Not available'}")
    log.info(f"  Alert system  : email={'enabled' if alert_system.email_enabled else 'disabled'} | sms={'enabled' if alert_system.sms_enabled else 'disabled'}")
    log.info("=" * 62)


# ═════════════════════════════════════════════════════════════════
#  SECURITY ADMIN API ROUTES
# ═════════════════════════════════════════════════════════════════
def _register_security_routes(app):

    @app.route("/security/stats")
    def security_stats():
        with _lock:
            blocked_now = {
                ip: int(unblock - time.time())
                for ip, unblock in _temp_blocked.items()
                if unblock > time.time()
            }
        return jsonify({
            "stats": stats,
            "currently_blocked_ips": blocked_now,
            "blacklisted_ips": list(_blacklist),
            "encrypted_log_records": encrypted_logger.count,
            "config": CONFIG,
        })

    @app.route("/security/unblock/<ip>", methods=["POST"])
    def security_unblock(ip):
        with _lock:
            _temp_blocked.pop(ip, None)
            _brute_failures.pop(ip, None)
        log.info(f"[ADMIN] {ip} manually unblocked")
        return jsonify({"success": True, "message": f"{ip} unblocked"})

    @app.route("/security/blacklist/<ip>", methods=["POST"])
    def security_blacklist_ip(ip):
        reason = (request.json or {}).get("reason", "Manual admin action")
        _blacklist_ip(ip, reason)
        return jsonify({"success": True, "message": f"{ip} permanently blacklisted"})

    @app.route("/security/blacklist/<ip>", methods=["DELETE"])
    def security_remove_blacklist(ip):
        with _lock:
            _blacklist.discard(ip)
        _save_blacklist()
        log.info(f"[ADMIN] {ip} removed from blacklist")
        return jsonify({"success": True, "message": f"{ip} removed from blacklist"})

    @app.route("/security/log/export")
    def security_log_export():
        try:
            path = encrypted_logger.export_decrypted()
            return jsonify({"status": "success", "path": str(path), "records": encrypted_logger.count})
        except Exception as e:
            return jsonify({"status": "error", "error": str(e)}), 500

    @app.route("/security/log/download")
    def security_log_download():
        try:
            from flask import send_file
            path = encrypted_logger.export_decrypted()
            return send_file(os.path.abspath(path), mimetype="application/json",
                             as_attachment=True, download_name="cryptoshield_log.json")
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/security/geoip")
    def security_geoip():
        """Returns list of geolocated attack events for the threat map."""
        with _lock:
            return jsonify({
                "attacks": list(_geo_attacks),
                "total":   len(_geo_attacks),
            })

    @app.route("/security/geoip/map")
    def security_geoip_map():
        html_path = os.path.join(os.path.dirname(__file__), "..", "frontend", "security_map.html")
        if os.path.exists(html_path):
            with open(html_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>Map not found — place security_map.html in frontend/</h1>", 404

    @app.route("/security/feed")
    def security_feed():
        feed, protos, tl, bw = get_feed_data()
        total = stats["total_requests"]
        suspicious_total = (stats["brute_force_detected"] + stats["dos_detected"] +
                            stats["scan_detected"] + stats["dpi_detected"])
        normal = max(0, total - stats["blocked_requests"])
        return jsonify({
            "packets":         feed[:100],
            "proto_counts":    protos,
            "threat_timeline": list(tl)[-30:],
            "bw_samples":      list(bw)[-30:],
            "ml_stats": {
                "total":      total,
                "suspicious": suspicious_total,
                "normal":     normal,
                "anomalies":  stats["scan_detected"] + stats["dpi_detected"],
            },
            "encrypted_log_records": encrypted_logger.count,
        })

    @app.route("/security/reset", methods=["POST"])
    def security_reset():
        global _last_alert_count
        with _lock:
            stats.update({k: 0 for k in stats if k != "last_reset"})
            stats["last_reset"] = datetime.now().isoformat()
            _brute_failures.clear()
            _request_log.clear()
            _scan_log.clear()
            _temp_blocked.clear()
            _last_alert_count = 0
        return jsonify({"success": True, "message": "All security state reset"})

    @app.route("/security/dashboard")
    def security_dashboard():
        html_path = os.path.join(os.path.dirname(__file__), "..", "frontend", "security_dashboard.html")
        if os.path.exists(html_path):
            with open(html_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>Security Dashboard — place security_dashboard.html in frontend/</h1>", 404


# ═════════════════════════════════════════════════════════════════
#  PACKET FEED  — in-memory ring buffer for live dashboard table
# ═════════════════════════════════════════════════════════════════
import collections

_packet_feed = collections.deque(maxlen=200)   # last 200 HTTP requests as "packets"
_packet_id   = 0
_proto_counts = defaultdict(int)               # for protocol mix chart
_threat_timeline = collections.deque(maxlen=60)  # per-second suspicious count
_bw_samples   = collections.deque(maxlen=60)   # bytes per second samples
_last_bw_ts   = time.time()
_last_bw_bytes = 0


def record_packet(ip, method, path, status, length, proto="HTTP", is_suspicious=False, reason="", dpi_findings=None):
    """Called by after_request to push every HTTP request into the packet feed."""
    global _packet_id, _last_bw_ts, _last_bw_bytes
    _packet_id += 1

    now = time.time()
    ts  = datetime.now().strftime("%H:%M:%S.") + f"{int((now % 1)*1000):03d}"

    # bandwidth tracking
    _last_bw_bytes += length
    elapsed = now - _last_bw_ts
    if elapsed >= 1.0:
        bw = _last_bw_bytes / elapsed
        _bw_samples.append(round(bw, 1))
        _last_bw_bytes = 0
        _last_bw_ts = now

    # threat timeline (per-second bucket)
    bucket = int(now)
    if _threat_timeline and _threat_timeline[-1]["t"] == bucket:
        if is_suspicious:
            _threat_timeline[-1]["v"] += 1
    else:
        _threat_timeline.append({"t": bucket, "v": 1 if is_suspicious else 0})

    _proto_counts[proto] += 1

    pkt = {
        "id":       _packet_id,
        "ts":       ts,
        "src":      ip,
        "dst":      "127.0.0.1",
        "proto":    proto,
        "method":   method,
        "path":     path,
        "status":   status,
        "length":   length,
        "suspicious": is_suspicious,
        "reason":   reason,
        "dpi":      dpi_findings or [],
    }
    with _lock:
        _packet_feed.appendleft(pkt)


def get_feed_data():
    with _lock:
        feed   = list(_packet_feed)
        protos = dict(_proto_counts)
        tl     = list(_threat_timeline)
        bw     = list(_bw_samples)
    return feed, protos, tl, bw
