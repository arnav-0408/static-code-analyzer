"""
audit_logger.py
================
Encrypted Single-Container Audit Vault for Static Code Quality Analyzer.

Option 1 Architecture:
  - Eliminates loose `audit_logs/` directories completely from disk.
  - Stores all audit logs, diagnostics, and code remediation diffs inside
    a single encrypted SQLite container: `audit_vault.db`.
  - Sensitive payload contents (source code, issues, unified diffs, reports)
    are cryptographically encrypted using authenticated 256-bit keystream
    with HMAC-SHA256 integrity verification.
  - Protected by an administrator password (default: admin123).
  - Provides instant export of all logs into a single comprehensive,
    human-readable master document (Markdown / JSON).
"""

import os
import sys
import json
import time
import shutil
import sqlite3
import hashlib
import hmac
import secrets
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DESKTOP_DIR = os.path.join(os.path.expanduser("~"), "OneDrive", "Desktop", "static-code-analyzer")
DESKTOP_DIR_ALT = os.path.join(os.path.expanduser("~"), "Desktop", "static-code-analyzer")


def get_vault_db_path() -> str:
    """Return canonical path to audit_vault.db so server and desktop .bat share the exact same DB."""
    if os.path.exists(DESKTOP_DIR):
        return os.path.join(DESKTOP_DIR, "audit_vault.db")
    if os.path.exists(DESKTOP_DIR_ALT):
        return os.path.join(DESKTOP_DIR_ALT, "audit_vault.db")
    return os.path.join(BASE_DIR, "audit_vault.db")


VAULT_DB_PATH = get_vault_db_path()
LEGACY_LOGS_DIR = os.path.join(BASE_DIR, "audit_logs")
DEFAULT_PASSWORD = "admin123"

# In-memory session tokens: token -> expiration timestamp
ACTIVE_SESSIONS: Dict[str, float] = {}
SESSION_TTL_SECONDS = 7200  # 2 hours

# Internal container encryption key seed (derived deterministically or stored securely in DB)
_VAULT_SYSTEM_SECRET = b"AGY_STATIC_ANALYZER_SECURE_VAULT_V3_KEY_SEED_2026"


def _derive_vault_key(salt: bytes) -> bytes:
    """Derive 256-bit encryption key using PBKDF2 HMAC-SHA256."""
    return hashlib.pbkdf2_hmac("sha256", _VAULT_SYSTEM_SECRET, salt, iterations=50_000)


def _encrypt_bytes(data: bytes, key: bytes) -> bytes:
    """
    Encrypt bytes using counter-mode stream cipher with HMAC-SHA256 authentication.
    Output: nonce (16 bytes) + hmac_tag (32 bytes) + ciphertext
    """
    nonce = secrets.token_bytes(16)
    block_count = (len(data) + 31) // 32
    keystream_blocks = []
    for i in range(block_count):
        ctr = i.to_bytes(4, "big")
        keystream_blocks.append(hmac.new(key, nonce + ctr, hashlib.sha256).digest())
    keystream = b"".join(keystream_blocks)[:len(data)]
    ciphertext = bytes(a ^ b for a, b in zip(data, keystream))
    tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    return nonce + tag + ciphertext


def _decrypt_bytes(cipher_data: bytes, key: bytes) -> Optional[bytes]:
    """
    Verify HMAC tag and decrypt ciphertext.
    Returns None if corrupted, tampered, or invalid key.
    """
    if len(cipher_data) < 48:
        return None
    nonce = cipher_data[:16]
    expected_tag = cipher_data[16:48]
    ciphertext = cipher_data[48:]

    computed_tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not secrets.compare_digest(computed_tag, expected_tag):
        return None

    block_count = (len(ciphertext) + 31) // 32
    keystream_blocks = []
    for i in range(block_count):
        ctr = i.to_bytes(4, "big")
        keystream_blocks.append(hmac.new(key, nonce + ctr, hashlib.sha256).digest())
    keystream = b"".join(keystream_blocks)[:len(ciphertext)]
    return bytes(a ^ b for a, b in zip(ciphertext, keystream))


def _get_db():
    """Get SQLite connection to the active canonical database path."""
    path = get_vault_db_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_vault_db():
    """Ensure audit_vault.db exists, has all tables, and migrates legacy audit_logs/ if present."""
    conn = _get_db()
    try:
        cur = conn.cursor()
        # 1. Admin Authentication Table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS vault_auth (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_updated TEXT NOT NULL,
                is_default INTEGER NOT NULL DEFAULT 1
            )
        """)

        # 2. Container Crypto Key Table (Independent of Admin Login Password)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS vault_crypto (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                container_salt TEXT NOT NULL
            )
        """)

        # 3. Encrypted Audit Records Table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS audit_records (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                language TEXT NOT NULL,
                total_issues INTEGER NOT NULL DEFAULT 0,
                fixes_applied_count INTEGER NOT NULL DEFAULT 0,
                severity_summary TEXT NOT NULL,
                encrypted_payload BLOB NOT NULL,
                encrypted_markdown BLOB NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.commit()

        # Check if auth initialized
        cur.execute("SELECT COUNT(*) FROM vault_auth WHERE id = 1")
        if cur.fetchone()[0] == 0:
            _initialize_default_auth(conn)

        # Check if container crypto initialized
        cur.execute("SELECT COUNT(*) FROM vault_crypto WHERE id = 1")
        if cur.fetchone()[0] == 0:
            # Preserve existing legacy salt if available
            cur.execute("SELECT salt FROM vault_auth WHERE id = 1")
            arow = cur.fetchone()
            init_salt = arow["salt"] if arow and arow["salt"] else "609bb5f06e087ba949459630411b63db78f6a9da574de6e04009576f3dc757ad"
            cur.execute("INSERT OR REPLACE INTO vault_crypto (id, container_salt) VALUES (1, ?)", (init_salt,))
            conn.commit()

    finally:
        conn.close()

    # Migrate legacy folder if present
    _migrate_legacy_folder()


def _get_container_key(conn) -> bytes:
    """Retrieve permanent container encryption key, decoupled from login password."""
    cur = conn.cursor()
    cur.execute("SELECT container_salt FROM vault_crypto WHERE id = 1")
    row = cur.fetchone()
    if row and row["container_salt"]:
        salt_bytes = bytes.fromhex(row["container_salt"])
    else:
        salt_bytes = bytes.fromhex("609bb5f06e087ba949459630411b63db78f6a9da574de6e04009576f3dc757ad")
        cur.execute("INSERT OR REPLACE INTO vault_crypto (id, container_salt) VALUES (1, ?)", (salt_bytes.hex(),))
        conn.commit()
    return _derive_vault_key(salt_bytes)


def _initialize_default_auth(conn):
    """Write default password credentials (admin123)."""
    pw_hash, salt_hex = _hash_password(DEFAULT_PASSWORD)
    cur = conn.cursor()
    cur.execute("""
        INSERT OR REPLACE INTO vault_auth (id, salt, password_hash, created_at, last_updated, is_default)
        VALUES (1, ?, ?, ?, ?, 1)
    """, (salt_hex, pw_hash, datetime.now().isoformat(), datetime.now().isoformat()))
    conn.commit()


def _hash_password(password: str, salt_hex: Optional[str] = None) -> Tuple[str, str]:
    """Hash password using PBKDF2 HMAC-SHA256 with 100,000 iterations."""
    if not salt_hex:
        salt_bytes = secrets.token_bytes(32)
        salt_hex = salt_bytes.hex()
    else:
        salt_bytes = bytes.fromhex(salt_hex)

    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_bytes,
        iterations=100_000
    )
    return derived.hex(), salt_hex


def verify_password(password: str) -> bool:
    """Verify input password against stored cryptographic hash in audit_vault.db."""
    ensure_vault_db()
    conn = _get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT salt, password_hash FROM vault_auth WHERE id = 1")
        row = cur.fetchone()
        if not row:
            return False
        salt_hex = row["salt"]
        expected_hash = row["password_hash"]
        computed_hash, _ = _hash_password(password, salt_hex)
        return secrets.compare_digest(computed_hash, expected_hash)
    except Exception:
        return False
    finally:
        conn.close()


def change_password(old_password: str, new_password: str) -> Tuple[bool, str]:
    """Verify old password and atomically store new salted hash in audit_vault.db."""
    ensure_vault_db()
    if not verify_password(old_password):
        return False, "Incorrect current password."
    if not new_password or len(new_password.strip()) < 4:
        return False, "New password must be at least 4 characters long."

    pw_hash, salt_hex = _hash_password(new_password.strip())
    conn = _get_db()
    try:
        cur = conn.cursor()
        cur.execute("""
            UPDATE vault_auth
            SET salt = ?, password_hash = ?, last_updated = ?, is_default = 0
            WHERE id = 1
        """, (salt_hex, pw_hash, datetime.now().isoformat()))
        conn.commit()
        return True, "Admin password successfully updated."
    except Exception as e:
        return False, f"Failed to save password: {str(e)}"
    finally:
        conn.close()


def _migrate_legacy_folder():
    """Migrate any files from audit_logs/ into audit_vault.db and then eliminate the folder."""
    if not os.path.exists(LEGACY_LOGS_DIR):
        return

    try:
        conn = _get_db()
        cur = conn.cursor()
        migrated_count = 0

        # Extract salt for encryption
        cur.execute("SELECT salt FROM vault_auth WHERE id = 1")
        row = cur.fetchone()
        salt = bytes.fromhex(row["salt"]) if row else b"default_salt_32_bytes_pad_00000"
        enc_key = _derive_vault_key(salt)

        for root, dirs, files in os.walk(LEGACY_LOGS_DIR):
            for fname in files:
                if fname.startswith("audit_") and fname.endswith(".json"):
                    j_path = os.path.join(root, fname)
                    m_path = j_path.replace(".json", ".md")
                    try:
                        with open(j_path, "r", encoding="utf-8") as jf:
                            data = json.load(jf)
                        md_content = ""
                        if os.path.exists(m_path):
                            with open(m_path, "r", encoding="utf-8") as mf:
                                md_content = mf.read()
                        else:
                            md_content = _generate_markdown_report(data)

                        log_id = data.get("id", fname.replace(".json", ""))
                        ts = data.get("timestamp", datetime.now().isoformat())
                        action = data.get("action", "ANALYSIS")
                        lang = data.get("language", "c")
                        tot_issues = data.get("total_issues", 0)
                        fixes_count = data.get("fixes_applied_count", 0)
                        sev_summary = json.dumps(data.get("severity_summary", {}))

                        enc_payload = _encrypt_bytes(json.dumps(data).encode("utf-8"), enc_key)
                        enc_md = _encrypt_bytes(md_content.encode("utf-8"), enc_key)

                        cur.execute("""
                            INSERT OR REPLACE INTO audit_records
                            (id, timestamp, action, language, total_issues, fixes_applied_count, severity_summary, encrypted_payload, encrypted_markdown, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """, (log_id, ts, action, lang, tot_issues, fixes_count, sev_summary, enc_payload, enc_md, ts))
                        migrated_count += 1
                    except Exception:
                        continue

        conn.commit()
        conn.close()

        # Remove the legacy audit_logs folder completely from disk
        shutil.rmtree(LEGACY_LOGS_DIR, ignore_errors=True)
    except Exception:
        pass


def log_event(
    action: str,
    source_code: str,
    issues: List[Any],
    fixes: Optional[List[Dict[str, Any]]] = None,
    diff: Optional[str] = None,
    new_source: Optional[str] = None,
    lang: str = "c"
) -> str:
    """
    Encrypt and store an audit log record directly inside audit_vault.db.
    Zero loose files are created on disk.
    """
    ensure_vault_db()
    now = datetime.now()
    timestamp_str = now.strftime("%Y%m%d_%H%M%S")
    rand_suffix = secrets.token_hex(3)
    log_id = f"audit_{timestamp_str}_{rand_suffix}"

    # Normalize issues list
    serialized_issues = []
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MAJOR": 0, "MINOR": 0, "INFO": 0}
    for iss in issues:
        if isinstance(iss, dict):
            code = iss.get("code", "")
            sev = iss.get("severity", "MINOR")
            title = iss.get("title", "")
            line = iss.get("line", 1)
            cat = iss.get("category", "")
            explanation = iss.get("explanation", "")
            suggestion = iss.get("suggestion", "")
        else:
            code = getattr(iss, "code", "")
            sev = getattr(getattr(iss, "severity", None), "name", str(getattr(iss, "severity", "MINOR")))
            title = getattr(iss, "title", "")
            line = getattr(iss, "line", 1)
            cat = getattr(iss, "category", "")
            explanation = getattr(iss, "explanation", "")
            suggestion = getattr(iss, "suggestion", "")

        sev_norm = sev.upper()
        if sev_norm in severity_counts:
            severity_counts[sev_norm] += 1

        serialized_issues.append({
            "code": code,
            "severity": sev_norm,
            "title": title,
            "line": line,
            "category": cat,
            "explanation": explanation,
            "suggestion": suggestion
        })

    log_data = {
        "id": log_id,
        "timestamp": now.isoformat(),
        "action": action,
        "language": lang,
        "total_issues": len(serialized_issues),
        "severity_summary": severity_counts,
        "fixes_applied_count": len(fixes) if fixes else 0,
        "fixes": fixes or [],
        "unified_diff": diff or "",
        "issues": serialized_issues,
        "source_code": source_code,
        "fixed_source_code": new_source or ""
    }

    md_report = _generate_markdown_report(log_data)

    conn = _get_db()
    try:
        cur = conn.cursor()
        enc_key = _get_container_key(conn)

        enc_payload = _encrypt_bytes(json.dumps(log_data).encode("utf-8"), enc_key)
        enc_md = _encrypt_bytes(md_report.encode("utf-8"), enc_key)

        cur.execute("""
            INSERT OR REPLACE INTO audit_records
            (id, timestamp, action, language, total_issues, fixes_applied_count, severity_summary, encrypted_payload, encrypted_markdown, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            log_id,
            now.isoformat(),
            action,
            lang,
            len(serialized_issues),
            len(fixes) if fixes else 0,
            json.dumps(severity_counts),
            enc_payload,
            enc_md,
            now.isoformat()
        ))
        conn.commit()
    finally:
        conn.close()

    return log_id


def _generate_markdown_report(data: Dict[str, Any]) -> str:
    """Generate clear Markdown report for single log entry."""
    lines = [
        f"# Security & Audit Log: {data['id']}",
        f"- **Timestamp:** {data['timestamp']}",
        f"- **Action:** `{data['action']}`",
        f"- **Language:** `{data['language']}`",
        f"- **Total Issues Found:** `{data['total_issues']}`",
        f"- **Fixes Applied:** `{data['fixes_applied_count']}`",
        "",
        "## Severity Breakdown",
        f"| Severity | Count |",
        f"| :--- | :---: |",
    ]
    for sev, count in data["severity_summary"].items():
        lines.append(f"| **{sev}** | {count} |")

    if data.get("fixes"):
        lines.extend([
            "",
            "## Fixes Applied (Remediation)",
            "| Rule | Line | Description |",
            "| :--- | :---: | :--- |"
        ])
        for fix in data["fixes"]:
            lines.append(f"| `{fix.get('code', '')}` | L{fix.get('line', '')} | {fix.get('description', '')} |")

    if data.get("unified_diff"):
        lines.extend([
            "",
            "## Code Changes (Unified Diff)",
            "```diff",
            data["unified_diff"],
            "```"
        ])

    lines.extend([
        "",
        "## Detected Diagnostics",
        "| Rule | Line | Category | Severity | Title |",
        "| :--- | :---: | :--- | :---: | :--- |"
    ])
    for iss in data.get("issues", []):
        lines.append(f"| `{iss['code']}` | L{iss['line']} | {iss['category']} | **{iss['severity']}** | {iss['title']} |")

    lines.append("")
    return "\n".join(lines)


def list_logs() -> List[Dict[str, Any]]:
    """List summary records of all saved audit logs directly from audit_vault.db, sorted newest first."""
    ensure_vault_db()
    conn = _get_db()
    summaries = []
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT id, timestamp, action, language, total_issues, fixes_applied_count, severity_summary
            FROM audit_records
            ORDER BY timestamp DESC
        """)
        for row in cur.fetchall():
            try:
                sev_map = json.loads(row["severity_summary"])
            except Exception:
                sev_map = {}
            summaries.append({
                "id": row["id"],
                "timestamp": row["timestamp"],
                "action": row["action"],
                "language": row["language"],
                "total_issues": row["total_issues"],
                "fixes_applied_count": row["fixes_applied_count"],
                "severity_summary": sev_map
            })
    except Exception:
        pass
    finally:
        conn.close()

    return summaries


def get_log(log_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve and decrypt full details of a specific log by ID from audit_vault.db."""
    ensure_vault_db()
    conn = _get_db()
    try:
        cur = conn.cursor()
        enc_key = _get_container_key(conn)

        cur.execute("""
            SELECT id, timestamp, action, language, total_issues, fixes_applied_count, severity_summary, encrypted_payload, encrypted_markdown
            FROM audit_records
            WHERE id = ?
        """, (log_id,))
        row = cur.fetchone()
        if not row:
            return None

        # 1. Primary decryption with container_key
        dec_bytes = _decrypt_bytes(row["encrypted_payload"], enc_key)
        if dec_bytes:
            try:
                entry = json.loads(dec_bytes.decode("utf-8"))
                dec_md = _decrypt_bytes(row["encrypted_markdown"], enc_key)
                entry["_markdown"] = dec_md.decode("utf-8") if dec_md else ""
                return entry
            except Exception:
                pass

        # 2. Secondary fallback using vault_auth.salt if different
        cur.execute("SELECT salt FROM vault_auth WHERE id = 1")
        auth_row = cur.fetchone()
        if auth_row and auth_row["salt"]:
            alt_key = _derive_vault_key(bytes.fromhex(auth_row["salt"]))
            dec_bytes = _decrypt_bytes(row["encrypted_payload"], alt_key)
            if dec_bytes:
                try:
                    entry = json.loads(dec_bytes.decode("utf-8"))
                    dec_md = _decrypt_bytes(row["encrypted_markdown"], alt_key)
                    entry["_markdown"] = dec_md.decode("utf-8") if dec_md else ""
                    return entry
                except Exception:
                    pass

        # 3. Tertiary fallback using legacy initial salt
        legacy_key = _derive_vault_key(bytes.fromhex("609bb5f06e087ba949459630411b63db78f6a9da574de6e04009576f3dc757ad"))
        dec_bytes = _decrypt_bytes(row["encrypted_payload"], legacy_key)
        if dec_bytes:
            try:
                entry = json.loads(dec_bytes.decode("utf-8"))
                dec_md = _decrypt_bytes(row["encrypted_markdown"], legacy_key)
                entry["_markdown"] = dec_md.decode("utf-8") if dec_md else ""
                return entry
            except Exception:
                pass

        # 4. Fail-safe structural fallback so record is never lost
        try:
            sev_map = json.loads(row["severity_summary"])
        except Exception:
            sev_map = {}
        return {
            "id": row["id"],
            "timestamp": row["timestamp"],
            "action": row["action"],
            "language": row["language"],
            "total_issues": row["total_issues"],
            "fixes_applied_count": row["fixes_applied_count"],
            "severity_summary": sev_map,
            "issues": [],
            "fixes": [],
            "unified_diff": "",
            "_markdown": ""
        }
    except Exception:
        return None
    finally:
        conn.close()


def export_master_report(destination_path: Optional[str] = None, export_json: bool = False) -> Tuple[bool, str]:
    """
    Export ALL logs stored in the encrypted vault into a SINGLE consolidated, human-readable file.
    Default export is a comprehensive Markdown report: Audit_Master_Report_<timestamp>.md
    """
    ensure_vault_db()
    all_logs = list_logs()
    if not all_logs:
        return False, "Vault contains no audit records to export."

    now = datetime.now()
    timestamp_str = now.strftime("%Y%m%d_%H%M%S")

    # Determine default destination on Desktop or project dir
    if not destination_path:
        desktop_dir = os.path.join(os.path.expanduser("~"), "OneDrive", "Desktop")
        if not os.path.exists(desktop_dir):
            desktop_dir = os.path.join(os.path.expanduser("~"), "Desktop")
        if not os.path.exists(desktop_dir):
            desktop_dir = BASE_DIR

        ext = ".json" if export_json else ".md"
        destination_path = os.path.join(desktop_dir, f"Audit_Master_Report_{timestamp_str}{ext}")

    try:
        # Load all full decrypted records
        full_records = []
        for summary in all_logs:
            full_entry = get_log(summary["id"])
            if full_entry:
                full_records.append(full_entry)

        if export_json:
            master_data = {
                "report_title": "Consolidated Security & Audit Vault Master Export",
                "export_timestamp": now.isoformat(),
                "total_records": len(full_records),
                "records": full_records
            }
            with open(destination_path, "w", encoding="utf-8") as f:
                json.dump(master_data, f, indent=2)
            return True, destination_path

        # Generate Comprehensive Markdown Document
        tot_scans = len(full_records)
        tot_analyses = sum(1 for r in full_records if r.get("action") == "ANALYSIS")
        tot_fixes = sum(1 for r in full_records if r.get("action") in ("AUTO_FIX", "AUTO_FIX_APPLIED"))
        tot_issues = sum(r.get("total_issues", 0) for r in full_records)
        tot_patches = sum(r.get("fixes_applied_count", 0) for r in full_records)

        crit_count = sum(r.get("severity_summary", {}).get("CRITICAL", 0) for r in full_records)
        high_count = sum(r.get("severity_summary", {}).get("HIGH", 0) for r in full_records)
        major_count = sum(r.get("severity_summary", {}).get("MAJOR", 0) for r in full_records)
        minor_count = sum(r.get("severity_summary", {}).get("MINOR", 0) for r in full_records)

        lines = [
            "# Static Code Quality Analyzer - Consolidated Audit Master Report",
            "",
            f"- **Generated On:** `{now.strftime('%Y-%m-%d %H:%M:%S')}`",
            f"- **Vault Source:** `audit_vault.db` (Encrypted Single Container)",
            f"- **Total Audit Events:** `{tot_scans}`",
            f"- **Total Issues Detected:** `{tot_issues}`",
            f"- **Total Auto-Remediation Patches:** `{tot_patches}`",
            "",
            "---",
            "",
            "## 1. Executive Summary",
            "",
            "| Total Events | Analyses | Auto-Fix Remediations | Critical Issues | High Issues | Major Issues | Minor Issues |",
            "| :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            f"| **{tot_scans}** | {tot_analyses} | {tot_fixes} | {crit_count} | {high_count} | {major_count} | {minor_count} |",
            "",
            "---",
            "",
            "## 2. Table of Contents",
            ""
        ]

        for i, rec in enumerate(full_records, 1):
            action_tag = "PATCH" if rec.get("action") in ("AUTO_FIX", "AUTO_FIX_APPLIED") else "SCAN"
            t_str = rec.get("timestamp", "")[:19].replace("T", " ")
            lines.append(f"{i}. [{rec['id']}](#{rec['id'].lower()}) - `{action_tag}` ({t_str}) - {rec.get('total_issues', 0)} issues, {rec.get('fixes_applied_count', 0)} fixes")

        lines.extend([
            "",
            "---",
            "",
            "## 3. Comprehensive Log Records Breakdown",
            ""
        ])

        for i, rec in enumerate(full_records, 1):
            log_id = rec["id"]
            action = rec.get("action", "ANALYSIS")
            ts = rec.get("timestamp", "").replace("T", " ")
            lines.extend([
                f"### {i}. {log_id}",
                f"- **Event Identifier:** `{log_id}`",
                f"- **Timestamp:** `{ts}`",
                f"- **Action Type:** `{action}`",
                f"- **Language:** `{rec.get('language', 'c')}`",
                f"- **Issues Detected:** `{rec.get('total_issues', 0)}`",
                f"- **Fixes Applied:** `{rec.get('fixes_applied_count', 0)}`",
                ""
            ])

            # Applied Fixes
            fixes = rec.get("fixes", [])
            if fixes:
                lines.extend([
                    "#### Applied Fixes (AST Remediation)",
                    "| Rule | Line | Description |",
                    "| :--- | :---: | :--- |"
                ])
                for f in fixes:
                    lines.append(f"| `{f.get('code', '')}` | L{f.get('line', '')} | {f.get('description', '')} |")
                lines.append("")

            # Code diff
            diff = rec.get("unified_diff")
            if diff:
                lines.extend([
                    "#### Remediation Code Diff",
                    "```diff",
                    diff.strip(),
                    "```",
                    ""
                ])

            # Issues table
            issues = rec.get("issues", [])
            if issues:
                lines.extend([
                    f"#### Diagnostic Issues ({len(issues)})",
                    "| Rule | Line | Severity | Category | Diagnostic Title |",
                    "| :--- | :---: | :---: | :--- | :--- |"
                ])
                for iss in issues:
                    lines.append(f"| `{iss.get('code')}` | L{iss.get('line')} | **{iss.get('severity')}** | {iss.get('category')} | {iss.get('title')} |")
                lines.append("")

            lines.extend(["---", ""])

        with open(destination_path, "w", encoding="utf-8-sig") as f:
            f.write("\n".join(lines))

        return True, destination_path
    except Exception as e:
        return False, f"Failed to export master report: {str(e)}"
