"""
CRYPTODA — Encrypted Log Manager v2.0
=======================================
Encryption: Fernet (AES-128-CBC + HMAC-SHA256)

HOW IT WORKS:
  - Every suspicious packet is JSON-serialized
  - Each record is encrypted with Fernet (AES)
  - Stored as one encrypted token per line in .enc file
  - KEY stored in logs/SECRET.key — NEVER share this file
  - Without SECRET.key the log CANNOT be decrypted

EXPORT:
  - export_decrypted() → logs/decrypted_export.json
  - export_csv()       → logs/decrypted_export.csv

Usage:
    from cryptoda_log import EncryptedLogger
    logger = EncryptedLogger()
    logger.log_packet(packet_dict, ml_label='suspicious',
                      ml_confidence=0.87, reason='RF Classifier')
    records = logger.read_all()
    logger.export_decrypted()
"""

import os, json, base64, hashlib, csv
from datetime import datetime
from cryptography.fernet import Fernet


LOG_DIR     = 'logs'
KEY_FILE    = os.path.join(LOG_DIR, 'SECRET.key')
LOG_FILE    = os.path.join(LOG_DIR, 'suspicious_packets.enc')
REPORT_FILE = os.path.join(LOG_DIR, 'suspicious_report.json')
EXPORT_JSON = os.path.join(LOG_DIR, 'decrypted_export.json')
EXPORT_CSV  = os.path.join(LOG_DIR, 'decrypted_export.csv')


class EncryptedLogger:
    """
    AES-encrypted append-only log for suspicious packets.
    Each record is individually encrypted so partial corruption
    does not destroy the whole log.
    """

    def __init__(self):
        os.makedirs(LOG_DIR, exist_ok=True)
        self.key    = self._load_or_create_key()
        self.fernet = Fernet(self.key)
        self._count = self._count_existing()
        print(f"[EncryptedLogger] Ready — existing records: {self._count}")
        print(f"[EncryptedLogger] Key file : {os.path.abspath(KEY_FILE)}")
        print(f"[EncryptedLogger] Log file : {os.path.abspath(LOG_FILE)}")

    # ── Key management ─────────────────────────────────────
    def _load_or_create_key(self) -> bytes:
        """Load existing key or generate a new one."""
        if os.path.exists(KEY_FILE):
            with open(KEY_FILE, 'rb') as f:
                key = f.read().strip()
                # Validate key is proper Fernet key
                try:
                    Fernet(key)
                    return key
                except Exception:
                    print("[EncryptedLogger] WARNING: Invalid key found, generating new one")

        key = Fernet.generate_key()
        with open(KEY_FILE, 'wb') as f:
            f.write(key)
        print(f"[EncryptedLogger] New AES key generated → {KEY_FILE}")
        print("[EncryptedLogger] ⚠  Keep SECRET.key safe — logs cannot be decrypted without it!")
        return key

    def _count_existing(self) -> int:
        """Count valid encrypted records in log file."""
        if not os.path.exists(LOG_FILE):
            return 0
        count = 0
        try:
            with open(LOG_FILE, 'rb') as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            self.fernet.decrypt(line)
                            count += 1
                        except Exception:
                            continue   # skip corrupted lines
        except Exception:
            return 0
        return count

    # ── Write ──────────────────────────────────────────────
    def log_packet(self, packet: dict,
                   ml_label: str   = 'suspicious',
                   ml_confidence: float = 0.0,
                   anomaly_score: float = 0.0,
                   reason: str = '') -> bool:
        """
        Encrypt and append one suspicious packet to the log.
        Returns True on success, False on failure.
        """
        # Build record
        record = {
            'log_id':        self._count + 1,
            'timestamp':     datetime.now().isoformat(),
            'packet':        packet,
            'ml_label':      ml_label,
            'ml_confidence': round(float(ml_confidence), 4),
            'anomaly_score': round(float(anomaly_score), 4),
            'reason':        str(reason),
            'checksum':      hashlib.sha256(
                json.dumps(packet, sort_keys=True).encode()
            ).hexdigest()[:16]
        }

        try:
            # Encrypt
            plaintext  = json.dumps(record, default=str).encode('utf-8')
            ciphertext = self.fernet.encrypt(plaintext)

            # Append to file (one token per line)
            with open(LOG_FILE, 'ab') as f:
                f.write(ciphertext + b'\n')

            self._count += 1
            self._update_summary(record)
            return True

        except Exception as e:
            print(f"[EncryptedLogger] ERROR writing log: {e}")
            return False

    # ── Read ───────────────────────────────────────────────
    def read_all(self) -> list:
        """Decrypt and return all log records."""
        if not os.path.exists(LOG_FILE):
            return []
        records = []
        corrupted = 0
        with open(LOG_FILE, 'rb') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    plaintext = self.fernet.decrypt(line)
                    records.append(json.loads(plaintext.decode('utf-8')))
                except Exception:
                    corrupted += 1
                    continue
        if corrupted > 0:
            print(f"[EncryptedLogger] Skipped {corrupted} corrupted lines")
        return records

    def read_latest(self, n: int = 100) -> list:
        """Return the last N records (most recent first)."""
        all_records = self.read_all()
        return list(reversed(all_records[-n:]))

    # ── Export ─────────────────────────────────────────────
    def export_decrypted(self, output_path: str = None) -> str:
        """
        Decrypt ALL records and write to a JSON file.
        This is the main export function used by the dashboard Export button.

        Returns the output file path.
        """
        if output_path is None:
            output_path = EXPORT_JSON

        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else '.', exist_ok=True)

        records = self.read_all()

        # Build export structure
        export_data = {
            'export_info': {
                'generated_at':   datetime.now().isoformat(),
                'total_records':  len(records),
                'log_file':       os.path.abspath(LOG_FILE),
                'key_file':       os.path.abspath(KEY_FILE),
                'note':           'Decrypted from AES-256 Fernet encrypted log'
            },
            'summary': self._load_summary(),
            'records': records
        }

        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(export_data, f, indent=2, default=str)
            print(f"[EncryptedLogger] ✓ Exported {len(records)} records → {output_path}")
            return output_path
        except Exception as e:
            print(f"[EncryptedLogger] Export error: {e}")
            raise

    def export_csv(self, output_path: str = None) -> str:
        """Export records as CSV for Excel/spreadsheet analysis."""
        if output_path is None:
            output_path = EXPORT_CSV

        records = self.read_all()
        if not records:
            print("[EncryptedLogger] No records to export")
            return ''

        try:
            with open(output_path, 'w', newline='', encoding='utf-8') as f:
                fieldnames = [
                    'log_id', 'timestamp', 'src_ip', 'dst_ip',
                    'protocol', 'src_port', 'dst_port',
                    'length', 'ttl', 'ml_label', 'ml_confidence',
                    'anomaly_score', 'reason', 'checksum'
                ]
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()

                for r in records:
                    pkt = r.get('packet', {})
                    writer.writerow({
                        'log_id':         r.get('log_id', ''),
                        'timestamp':      r.get('timestamp', ''),
                        'src_ip':         pkt.get('src', ''),
                        'dst_ip':         pkt.get('dst', ''),
                        'protocol':       pkt.get('proto', ''),
                        'src_port':       pkt.get('src_port', ''),
                        'dst_port':       pkt.get('dst_port', ''),
                        'length':         pkt.get('length', ''),
                        'ttl':            pkt.get('ttl', ''),
                        'ml_label':       r.get('ml_label', ''),
                        'ml_confidence':  round(r.get('ml_confidence', 0) * 100, 2),
                        'anomaly_score':  round(r.get('anomaly_score', 0) * 100, 2),
                        'reason':         r.get('reason', ''),
                        'checksum':       r.get('checksum', ''),
                    })

            print(f"[EncryptedLogger] ✓ CSV exported → {output_path}")
            return output_path
        except Exception as e:
            print(f"[EncryptedLogger] CSV export error: {e}")
            raise

    # ── Summary ────────────────────────────────────────────
    def _update_summary(self, record: dict):
        """Update plaintext summary stats (no sensitive packet data)."""
        summary = self._load_summary()
        summary['total_suspicious'] = self._count
        summary['last_updated']     = datetime.now().isoformat()

        reason = record.get('reason', 'unknown')
        summary['by_reason'][reason] = summary['by_reason'].get(reason, 0) + 1

        proto = record.get('packet', {}).get('proto', 'unknown')
        summary['by_protocol'][proto] = summary['by_protocol'].get(proto, 0) + 1

        src = record.get('packet', {}).get('src', '')
        if src:
            summary['top_sources'][src] = summary['top_sources'].get(src, 0) + 1
            # Keep top 100 sources only
            if len(summary['top_sources']) > 100:
                summary['top_sources'] = dict(
                    sorted(summary['top_sources'].items(),
                           key=lambda x: -x[1])[:100]
                )

        with open(REPORT_FILE, 'w') as f:
            json.dump(summary, f, indent=2)

    def _load_summary(self) -> dict:
        if os.path.exists(REPORT_FILE):
            try:
                with open(REPORT_FILE) as f:
                    return json.load(f)
            except Exception:
                pass
        return {
            'total_suspicious': 0,
            'last_updated':     '',
            'by_reason':        {},
            'by_protocol':      {},
            'top_sources':      {}
        }

    def get_summary(self) -> dict:
        """Return plaintext summary (safe to display)."""
        return self._load_summary()

    def clear_log(self) -> bool:
        """Delete all log records (irreversible!)."""
        try:
            if os.path.exists(LOG_FILE):
                os.remove(LOG_FILE)
            self._count = 0
            print("[EncryptedLogger] Log cleared")
            return True
        except Exception as e:
            print(f"[EncryptedLogger] Clear error: {e}")
            return False

    @property
    def count(self) -> int:
        return self._count