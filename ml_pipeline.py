"""
ml_pipeline.py — SIRIUS IDS
============================
Pure ML pipeline untuk deteksi anomali log Nginx.

Alur:
    1. Parse raw Nginx log → DataFrame
    2. Filter IP Cloudflare & private
    3. Feature engineering (20 fitur, tidak disimpan ke DB)
    4. Isolation Forest → Normal / Anomali
    5. Random Forest (trained Unila WAF) → Low / Medium / High
    6. Simpan ke PostgreSQL:
       - raw_logs          : semua baris hasil parse
       - detection_results : semua baris + hasil IF
       - anomaly_logs      : hanya anomali + hasil RF
       - analysis_reports  : ringkasan per file
    7. Query helpers untuk dashboard & statistik
"""

from __future__ import annotations

import re
import os
import ipaddress
import logging
from collections import Counter
from pathlib     import Path
from typing      import Any

import joblib
import numpy  as np
import pandas as pd
import time
from sqlalchemy import text

# ─── LOGGING ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level  = logging.INFO,
    format = "%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger(__name__)

# ─── PATHS ────────────────────────────────────────────────────────────────────
BASE_DIR  = Path(__file__).parent
MODEL_DIR = BASE_DIR / "model"

# ─── CONSTANTS ────────────────────────────────────────────────────────────────

# Cloudflare IPv4 ranges
CLOUDFLARE_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22",   "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15",  "104.16.0.0/13",
    "104.24.0.0/14",   "172.64.0.0/13",   "131.0.72.0/22",
]
_CF_NETS = [ipaddress.ip_network(r) for r in CLOUDFLARE_RANGES]

# Indonesia IPv4 ranges (approximate)
ID_RANGES = [
    "103.0.0.0/8", "114.0.0.0/8",  "125.160.0.0/11",
    "180.240.0.0/12", "182.0.0.0/8", "202.0.0.0/8",
    "203.0.0.0/8",  "36.0.0.0/8",  "43.0.0.0/8",
    "110.0.0.0/8",  "118.0.0.0/8", "120.0.0.0/8",
    "123.0.0.0/8",  "139.0.0.0/8", "140.0.0.0/8",
    "150.0.0.0/8",  "152.0.0.0/8", "175.0.0.0/8",
]
_ID_NETS = [ipaddress.ip_network(r, strict=False) for r in ID_RANGES]

# Fitur Isolation Forest (20 fitur)
FEATURES_IF = [
    "url_length", "url_depth", "has_php_ext", "has_query_param",
    "is_suspicious_url", "is_scanner_ua", "is_empty_ua",
    "is_mobile_ua", "is_old_browser", "is_post", "is_error",
    "is_connect", "hour", "ip_request_count", "error_rate_per_ip",
    "unique_url_count", "request_interval", "is_scan_pattern",
    "status_code", "response_size",
]

# Fitur Random Forest Unila (10 fitur)
FEATURES_RF = [
    "url_length", "url_depth", "has_php_ext", "is_suspicious_url",
    "is_scanner_ua", "is_empty_ua", "is_mobile_ua",
    "is_post", "is_foreign", "is_http1",
]

# Threshold confidence RF
CONFIDENCE_THRESHOLD = 0.55

# Nginx combined log pattern
_NGINX_RE = re.compile(
    r'(\S+) - - \[(.+?)\] "(\S+) (\S+) (\S+)" (\d+) (\d+) "([^"]*)" "([^"]*)"'
)

# Suspicious URL pattern
_SUSP_RE = re.compile(
    r"(\.\.\/|%2e%2e|select\s|union\s|<script|onerror|alert\(|"
    r"etc/passwd|cmd\.exe|\.php\?|webshell|wp-admin|wp-config|"
    r"\.env|\.git|phpmyadmin|\$\{jndi|\/etc\/|\/proc\/|base64|"
    r"eval\(|system\()",
    re.IGNORECASE,
)

# Scanner / bot user agent pattern
_SCAN_UA_RE = re.compile(
    r"(python-requests|go-http-client|masscan|nikto|sqlmap|nmap|"
    r"dirbuster|gobuster|wfuzz|zgrab|nuclei|curl\/[0-9]|paloalto|"
    r"xpanse|tiktokspider|semrush|ahrefsbot|mj12bot|bytespider)",
    re.IGNORECASE,
)

# Outdated browser pattern
_OLD_BR_RE = re.compile(
    r"(firefox\/[1-5][0-9]\.|chrome\/[1-7][0-9]\.|msie)",
    re.IGNORECASE,
)


# ─── IP HELPERS ───────────────────────────────────────────────────────────────

def _is_cloudflare(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip)
        return any(obj in net for net in _CF_NETS)
    except ValueError:
        return False


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _is_indonesia(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip)
        return any(obj in net for net in _ID_NETS)
    except ValueError:
        return False


# ─── 1. LOG PARSER ────────────────────────────────────────────────────────────

def parse_nginx_log(content: str) -> pd.DataFrame:
    """Parse raw Nginx combined log string → DataFrame."""
    rows, errors = [], 0

    for i, line in enumerate(content.splitlines(), 1):
        m = _NGINX_RE.match(line.strip())
        if m:
            rows.append({
                "id"             : i,
                "ip_address"     : m.group(1),
                "timestamp"      : m.group(2),
                "request_method" : m.group(3),
                "request_url"    : m.group(4),
                "protocol"       : m.group(5),
                "status_code"    : int(m.group(6)),
                "response_size"  : int(m.group(7)),
                "referer"        : None if m.group(8) == "-" else m.group(8),
                "user_agent"     : None if m.group(9) == "-" else m.group(9),
            })
        else:
            errors += 1

    if not rows:
        raise ValueError(
            "Tidak ada baris log yang berhasil di-parse. "
            "Pastikan format Nginx Combined Log."
        )

    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(
        df["timestamp"], format="%d/%b/%Y:%H:%M:%S %z", utc=True
    ).dt.tz_localize(None)
    df["request_url"] = df["request_url"].str.strip()

    log.info("Parse: %d baris OK, %d gagal", len(df), errors)
    return df


# ─── 2. FILTER IP ─────────────────────────────────────────────────────────────

def filter_non_real_ip(df: pd.DataFrame) -> pd.DataFrame:
    """Buang IP Cloudflare & private, pertahankan IP publik asli."""
    mask     = df["ip_address"].apply(
        lambda ip: not _is_cloudflare(ip) and not _is_private(ip)
    )
    df_clean = df[mask].copy().reset_index(drop=True)
    log.info(
        "Filter IP: %d total → %d publik asli (%d dibuang)",
        len(df), len(df_clean), len(df) - len(df_clean),
    )
    return df_clean


# ─── 3. FEATURE ENGINEERING ───────────────────────────────────────────────────

def feature_engineering(df: pd.DataFrame) -> pd.DataFrame:
    """
    Ekstrak 20 fitur dari DataFrame log.
    Hasilnya dipakai di memory untuk IF & RF — tidak disimpan ke DB.
    """
    d = df.copy()

    # ── Time
    d["hour"]         = d["timestamp"].dt.hour
    d["is_off_hours"] = d["hour"].apply(lambda x: 1 if x < 6 or x > 22 else 0)

    # ── URL
    d["url_length"] = d["request_url"].apply(len)
    d["url_depth"]  = d["request_url"].apply(
        lambda x: len([p for p in str(x).split("/") if p and "?" not in p])
    )
    d["has_php_ext"]       = d["request_url"].apply(
        lambda x: 1 if re.search(r"\.php", str(x), re.IGNORECASE) else 0
    )
    d["has_query_param"]   = d["request_url"].apply(lambda x: 1 if "?" in str(x) else 0)
    d["is_suspicious_url"] = d["request_url"].apply(
        lambda x: 1 if _SUSP_RE.search(str(x)) else 0
    )

    # ── User Agent
    ua = d["user_agent"].fillna("")
    d["is_scanner_ua"]  = ua.apply(lambda x: 1 if _SCAN_UA_RE.search(str(x)) else 0)
    d["is_empty_ua"]    = d["user_agent"].apply(
        lambda x: 1 if pd.isna(x) or str(x).strip().lower() in
        ["", "-", "null", "none"] else 0
    )
    d["is_mobile_ua"]   = ua.apply(
        lambda x: 1 if re.search(r"(android|iphone|mobile)", str(x), re.IGNORECASE) else 0
    )
    d["is_old_browser"] = ua.apply(
        lambda x: 1 if _OLD_BR_RE.search(str(x)) else 0
    )

    # ── Request
    d["is_post"]    = d["request_method"].apply(
        lambda x: 1 if str(x).upper() == "POST" else 0
    )
    d["is_error"]   = d["status_code"].apply(lambda x: 1 if x >= 400 else 0)
    d["is_connect"] = d["request_method"].apply(
        lambda x: 1 if str(x).upper() == "CONNECT" else 0
    )
    d["is_http1"]   = d["protocol"].apply(lambda x: 1 if "HTTP/1" in str(x) else 0)

    # ── RF-specific
    d["is_foreign"] = d["ip_address"].apply(
        lambda x: 0 if _is_indonesia(x) else 1
    )

    # ── IP-based (aggregate per IP)
    d = d.sort_values(["ip_address", "timestamp"]).reset_index(drop=True)

    d = d.join(
        d.groupby("ip_address")["id"].count().rename("ip_request_count"),
        on="ip_address",
    )
    d = d.join(
        d.groupby("ip_address")["is_error"].mean().rename("error_rate_per_ip"),
        on="ip_address",
    )
    d = d.join(
        d.groupby("ip_address")["request_url"].nunique().rename("unique_url_count"),
        on="ip_address",
    )
    d["request_interval"] = (
        d.groupby("ip_address")["timestamp"]
         .diff()
         .dt.total_seconds()
         .fillna(0)
    )
    d["is_scan_pattern"] = (
        (d["ip_request_count"]  > 20) &
        (d["unique_url_count"]  > 10) &
        (d["error_rate_per_ip"] > 0.3)
    ).astype(int)

    log.info("Feature engineering selesai: %d fitur, %d baris", len(FEATURES_IF), len(d))
    return d


# ─── 4. MODEL LOADER ──────────────────────────────────────────────────────────

_model_cache: dict[str, Any] = {}


def load_models() -> dict[str, Any]:
    """Load & cache semua model dari disk."""
    global _model_cache
    if _model_cache:
        return _model_cache

    required = {
        "iso"        : MODEL_DIR / "isolation_forest.pkl",
        "scaler"     : MODEL_DIR / "scaler.pkl",
        "features_if": MODEL_DIR / "features_if.pkl",
        "rf"         : MODEL_DIR / "random_forest_unila.pkl",
        "features_rf": MODEL_DIR / "features_unila.pkl",
    }

    missing = [k for k, p in required.items() if not p.exists()]
    if missing:
        raise FileNotFoundError(
            f"File model tidak ditemukan: {missing}. "
            f"Pastikan folder '{MODEL_DIR}' berisi semua file .pkl hasil training."
        )

    _model_cache = {k: joblib.load(p) for k, p in required.items()}
    log.info("Semua model dimuat dari %s", MODEL_DIR)
    return _model_cache


# ─── 5. ML CORE ───────────────────────────────────────────────────────────────

def run_isolation_forest(df: pd.DataFrame, models: dict) -> pd.DataFrame:
    """
    Jalankan Isolation Forest.
    Tambah kolom: iso_label (-1/1), iso_score, iso_status.
    """
    iso    = models["iso"]
    scaler = models["scaler"]
    feat   = models.get("features_if", FEATURES_IF)

    X = df[feat].fillna(0)

    try:
        X_scaled = scaler.transform(X)
    except Exception:
        from sklearn.preprocessing import StandardScaler
        log.warning("Scaler tidak cocok, fit ulang dengan StandardScaler.")
        X_scaled = StandardScaler().fit_transform(X)

    df = df.copy()
    df["iso_label"]  = iso.predict(X_scaled)
    df["iso_score"]  = iso.decision_function(X_scaled)
    df["iso_status"] = df["iso_label"].map({1: "Normal", -1: "Anomali"})

    n = (df["iso_label"] == -1).sum()
    log.info("IF: %d anomali / %d (%.1f%%)", n, len(df), n / len(df) * 100)
    return df


def _assign_severity(pred: int, prob: float) -> str:
    """Tentukan severity berdasarkan prediksi RF dan confidence."""
    if prob < CONFIDENCE_THRESHOLD:
        return "Low"
    return "High" if pred == 0 else "Medium"


def _calc_risk_score(row: pd.Series) -> float:
    """
    Risk score 0–10:
    - Base    : High=8, Medium=5, Low=2
    - Bonus 1 : confidence × 1.5 (maks +1.5)
    - Bonus 2 : iso_score negatif × 5 (maks +0.5)
    """
    base      = {"High": 8.0, "Medium": 5.0, "Low": 2.0}.get(
        row.get("severity", "Low"), 2.0
    )
    conf_bon  = float(row.get("confidence", 0.5)) * 1.5
    iso_bon   = max(0.0, -float(row.get("iso_score", 0.0)) * 5.0)
    return min(10.0, round(base + conf_bon + iso_bon, 2))


def run_random_forest(df_anomali: pd.DataFrame, models: dict) -> pd.DataFrame:
    """
    Jalankan RF Unila pada data anomali.
    Tambah kolom: severity, confidence, risk_score.
    """
    rf   = models["rf"]
    feat = models.get("features_rf", FEATURES_RF)

    X           = df_anomali[feat].fillna(0)
    proba       = rf.predict_proba(X)
    pred_labels = rf.predict(X)
    max_proba   = proba.max(axis=1)

    df = df_anomali.copy()
    df["severity"]   = [
        _assign_severity(p, pr) for p, pr in zip(pred_labels, max_proba)
    ]
    df["confidence"] = max_proba
    df["risk_score"] = df.apply(_calc_risk_score, axis=1)

    log.info(
        "RF: High=%d, Medium=%d, Low=%d",
        (df["severity"] == "High").sum(),
        (df["severity"] == "Medium").sum(),
        (df["severity"] == "Low").sum(),
    )
    return df


# ─── 6. THREAT INDICATORS ────────────────────────────────────────────────────

def build_threat_indicators(df_anomali: pd.DataFrame) -> pd.DataFrame:
    """Tambah kolom threat_indicators (string) ke df anomali."""
    def _ind(row: pd.Series) -> str:
        parts = []
        sev   = row.get("severity", "Low")

        if row.get("is_suspicious_url"):
            parts.append("Suspicious URL pattern")
        if row.get("is_scanner_ua"):
            parts.append("Scanner/bot user agent")
        if row.get("is_empty_ua"):
            parts.append("Empty user agent")
        if row.get("is_old_browser"):
            parts.append("Outdated browser UA")
        if row.get("is_connect"):
            parts.append("CONNECT proxy tunneling")
        if row.get("is_scan_pattern"):
            parts.append("IP scan pattern")
        if float(row.get("error_rate_per_ip", 0)) > 0.5:
            parts.append(f"High error rate ({row['error_rate_per_ip']:.0%})")
        if int(row.get("ip_request_count", 0)) > 100:
            parts.append(f"High request count ({int(row['ip_request_count'])})")
        if row.get("has_php_ext") and sev in ("High", "Medium"):
            parts.append("PHP file probe")
        if row.get("is_foreign"):
            parts.append("Foreign IP")
        if not parts:
            parts.append("Statistical anomaly (IF)")

        return "; ".join(parts)

    df = df_anomali.copy()
    df["threat_indicators"] = df.apply(_ind, axis=1)
    return df


def get_top_threats_from_df(df_anomali: pd.DataFrame, n: int = 8) -> list[str]:
    """Top-N threat indicator paling sering dari df anomali."""
    counts: Counter = Counter()
    for ti in df_anomali.get("threat_indicators", pd.Series(dtype=str)):
        for part in str(ti).split(";"):
            p = part.strip()
            if p:
                counts[p] += 1
    return [f"{k} ({v}x)" for k, v in counts.most_common(n)]


# ─── 7. DB OPERATIONS ─────────────────────────────────────────────────────────

def save_to_db(
    engine,
    df_raw    : pd.DataFrame,
    df_result : pd.DataFrame,
    df_anomaly: pd.DataFrame,
    filename  : str,
) -> None:
    """
    Simpan ke PostgreSQL:
        raw_logs         ← semua baris log hasil parse
        detection_results← semua baris + hasil IF (Normal/Anomali)
        anomaly_logs     ← hanya anomali + hasil RF (severity, confidence, dst)
    """
    try:
        with engine.begin() as conn:

            # ── raw_logs ──────────────────────────────────────────────────────
            raw_cols = [
                "ip_address", "timestamp", "request_method",
                "request_url", "status_code", "response_size",
                "referer", "user_agent",
            ]
            df_raw_save = df_raw[raw_cols].copy()
            df_raw_save["source_filename"] = filename
            df_raw_save.to_sql(
                "raw_logs", conn,
                if_exists="append", index=False, schema="public",
            )

            # ── detection_results ─────────────────────────────────────────────
            det_cols = [
                "ip_address", "timestamp", "request_url", "user_agent",
                "iso_label", "iso_score", "iso_status",
            ]
            df_det = df_result[[c for c in det_cols if c in df_result.columns]].copy()
            df_det.rename(columns={
                "iso_label" : "prediction",
                "iso_score" : "anomaly_score",
                "iso_status": "label",
            }, inplace=True)
            df_det["source_filename"] = filename
            df_det.to_sql(
                "detection_results", conn,
                if_exists="append", index=False, schema="public",
            )

            # ── anomaly_logs ──────────────────────────────────────────────────
            if not df_anomaly.empty:
                anom_cols = [
                    "ip_address", "timestamp", "request_url", "user_agent",
                    "iso_score", "severity", "confidence",
                    "risk_score", "threat_indicators",
                ]
                df_anom_save = df_anomaly[
                    [c for c in anom_cols if c in df_anomaly.columns]
                ].copy()
                df_anom_save["source_filename"] = filename
                df_anom_save.to_sql(
                    "anomaly_logs", conn,
                    if_exists="append", index=False, schema="public",
                )

        log.info("DB saved: %s (%d rows)", filename, len(df_raw))

    except Exception as e:
        log.error("save_to_db error: %s", e)
        raise


def save_analysis_report(
    engine,
    filename  : str,
    ml_result : dict,
    mitigation: str,
) -> None:
    """Simpan atau update analysis_reports (1 baris per filename)."""
    try:
        with engine.begin() as conn:
            conn.execute(text("""
                INSERT INTO public.analysis_reports
                    (source_filename, total_request, total_anomaly, total_normal,
                     avg_anomaly_score, max_anomaly_score, ai_mitigation, analyzed_at)
                VALUES
                    (:fn, :total, :anom, :norm, :avg, :mx, :mit, NOW())
                ON CONFLICT (source_filename) DO UPDATE SET
                    total_request     = EXCLUDED.total_request,
                    total_anomaly     = EXCLUDED.total_anomaly,
                    total_normal      = EXCLUDED.total_normal,
                    avg_anomaly_score = EXCLUDED.avg_anomaly_score,
                    max_anomaly_score = EXCLUDED.max_anomaly_score,
                    ai_mitigation     = EXCLUDED.ai_mitigation,
                    analyzed_at       = NOW()
            """), {
                "fn"   : filename,
                "total": ml_result.get("total",             0),
                "anom" : ml_result.get("anomaly",           0),
                "norm" : ml_result.get("normal",            0),
                "avg"  : ml_result.get("avg_anomaly_score", 0.0),
                "mx"   : ml_result.get("max_anomaly_score", 0.0),
                "mit"  : mitigation,
            })
    except Exception as e:
        log.error("save_analysis_report: %s", e)
        raise


def get_analysis_report(engine, filename: str):
    """Ambil satu analysis_report berdasarkan filename."""
    try:
        with engine.connect() as conn:
            return conn.execute(
                text("SELECT * FROM public.analysis_reports "
                     "WHERE source_filename = :fn"),
                {"fn": filename},
            ).fetchone()
    except Exception as e:
        log.error("get_analysis_report: %s", e)
        return None


# ── Chat history ──────────────────────────────────────────────────────────────

def save_chat_message(engine, filename: str, role: str, content: str) -> None:
    try:
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO public.chat_history "
                     "(source_filename, role, content) VALUES (:fn, :role, :content)"),
                {"fn": filename, "role": role, "content": content},
            )
    except Exception as e:
        log.error("save_chat_message: %s", e)


def load_chat_history(engine, filename: str) -> list[dict]:
    try:
        with engine.connect() as conn:
            rows = conn.execute(
                text("SELECT role, content FROM public.chat_history "
                     "WHERE source_filename = :fn ORDER BY id ASC"),
                {"fn": filename},
            ).fetchall()
        return [{"role": r.role, "content": r.content} for r in rows]
    except Exception as e:
        log.error("load_chat_history: %s", e)
        return []


def clear_chat_history(engine, filename: str) -> None:
    try:
        with engine.begin() as conn:
            conn.execute(
                text("DELETE FROM public.chat_history WHERE source_filename = :fn"),
                {"fn": filename},
            )
    except Exception as e:
        log.error("clear_chat_history: %s", e)


# ─── 8. QUERY HELPERS ─────────────────────────────────────────────────────────

def get_detection_stats(engine) -> pd.DataFrame:
    try:
        with engine.connect() as conn:
            return pd.read_sql(
                text("SELECT label, COUNT(*) AS jumlah "
                     "FROM public.detection_results GROUP BY label"),
                conn,
            )
    except Exception:
        return pd.DataFrame(columns=["label", "jumlah"])


def get_avg_anomaly_score(engine) -> float:
    try:
        with engine.connect() as conn:
            val = conn.execute(
                text("SELECT AVG(anomaly_score) FROM public.detection_results "
                     "WHERE prediction = -1")
            ).scalar()
        return float(val) if val is not None else 0.0
    except Exception:
        return 0.0


def get_recent_detection_logs(engine, n: int = 50) -> pd.DataFrame:
    try:
        with engine.connect() as conn:
            return pd.read_sql(
                text(f"SELECT ip_address, timestamp, request_url, "
                     f"label, anomaly_score, source_filename "
                     f"FROM public.detection_results ORDER BY id DESC LIMIT {n}"),
                conn,
            )
    except Exception:
        return pd.DataFrame()


def get_log_history_summary(engine, n: int = 50) -> pd.DataFrame:
    """Ringkasan per file: jumlah anomali dan waktu terakhir."""
    try:
        with engine.connect() as conn:
            return pd.read_sql(text(f"""
                SELECT
                    source_filename                                  AS nama_file,
                    COUNT(*) FILTER (WHERE prediction = -1)         AS total_anomali,
                    MAX(detected_at)                                 AS waktu
                FROM public.detection_results
                GROUP BY source_filename
                ORDER BY waktu DESC
                LIMIT {n}
            """), conn)
    except Exception:
        return pd.DataFrame()


def get_top_ip_all(engine, n: int = 10) -> pd.DataFrame:
    try:
        with engine.connect() as conn:
            return pd.read_sql(text(f"""
                SELECT ip_address, COUNT(*) AS jumlah_request
                FROM public.anomaly_logs
                GROUP BY ip_address
                ORDER BY jumlah_request DESC
                LIMIT {n}
            """), conn)
    except Exception:
        return pd.DataFrame()


def get_top_ip_per_file(engine, n: int = 10) -> pd.DataFrame:
    try:
        with engine.connect() as conn:
            return pd.read_sql(text(f"""
                SELECT source_filename, ip_address, COUNT(*) AS jumlah_request
                FROM public.anomaly_logs
                GROUP BY source_filename, ip_address
                ORDER BY jumlah_request DESC
                LIMIT {n}
            """), conn)
    except Exception:
        return pd.DataFrame()


def get_attack_classification_table(engine, n: int = 200) -> pd.DataFrame:
    try:
        with engine.connect() as conn:
            return pd.read_sql(text(f"""
                SELECT
                    ip_address, timestamp AS waktu, request_url,
                    user_agent, iso_score AS anomaly_score,
                    severity, confidence, risk_score,
                    threat_indicators, source_filename
                FROM public.anomaly_logs
                ORDER BY risk_score DESC, id DESC
                LIMIT {n}
            """), conn)
    except Exception:
        return pd.DataFrame()


def get_top_threats(engine) -> pd.DataFrame:
    """Top-10 threat indicators terbanyak dari seluruh anomaly_logs."""
    try:
        with engine.connect() as conn:
            df = pd.read_sql(
                text("SELECT threat_indicators FROM public.anomaly_logs"),
                conn,
            )
        if df.empty:
            return pd.DataFrame(columns=["threat_indicators", "jumlah"])

        counts: Counter = Counter()
        for ti in df["threat_indicators"].dropna():
            for part in str(ti).split(";"):
                p = part.strip()
                if p:
                    counts[p] += 1

        return pd.DataFrame(
            counts.most_common(10),
            columns=["threat_indicators", "jumlah"],
        )
    except Exception:
        return pd.DataFrame(columns=["threat_indicators", "jumlah"])


def get_score_distribution(engine) -> pd.DataFrame:
    try:
        with engine.connect() as conn:
            return pd.read_sql(
                text("SELECT anomaly_score, label "
                     "FROM public.detection_results "
                     "ORDER BY RANDOM() LIMIT 5000"),
                conn,
            )
    except Exception:
        return pd.DataFrame()


def get_severity_stats(engine) -> pd.DataFrame:
    try:
        with engine.connect() as conn:
            return pd.read_sql(
                text("SELECT severity, COUNT(*) AS jumlah "
                     "FROM public.anomaly_logs "
                     "GROUP BY severity ORDER BY jumlah DESC"),
                conn,
            )
    except Exception:
        return pd.DataFrame()


def get_recent_anomaly_with_severity(engine, n: int = 50) -> pd.DataFrame:
    try:
        with engine.connect() as conn:
            return pd.read_sql(text(f"""
                SELECT
                    ip_address, timestamp AS waktu, request_url,
                    severity, confidence, risk_score, threat_indicators
                FROM public.anomaly_logs
                ORDER BY id DESC LIMIT {n}
            """), conn)
    except Exception:
        return pd.DataFrame()


def get_analysis_detail_by_file(engine, filename: str) -> dict:
    """Ambil detail lengkap satu file: total, anomali, score, df anomali."""
    try:
        with engine.connect() as conn:
            total = conn.execute(
                text("SELECT COUNT(*) FROM public.detection_results "
                     "WHERE source_filename = :fn"),
                {"fn": filename},
            ).scalar() or 0

            anomaly = conn.execute(
                text("SELECT COUNT(*) FROM public.detection_results "
                     "WHERE source_filename = :fn AND prediction = -1"),
                {"fn": filename},
            ).scalar() or 0

            scores = conn.execute(
                text("SELECT AVG(anomaly_score), MIN(anomaly_score) "
                     "FROM public.detection_results "
                     "WHERE source_filename = :fn AND prediction = -1"),
                {"fn": filename},
            ).fetchone()

            df_anom = pd.read_sql(
                text("""
                    SELECT
                        ip_address, timestamp AS waktu, request_url,
                        user_agent, iso_score AS anomaly_score,
                        severity, confidence, risk_score, threat_indicators
                    FROM public.anomaly_logs
                    WHERE source_filename = :fn
                    ORDER BY risk_score DESC
                """),
                conn,
                params={"fn": filename},
            )

        return {
            "total"    : int(total),
            "anomaly"  : int(anomaly),
            "normal"   : int(total) - int(anomaly),
            "avg_score": float(scores[0] or 0),
            "max_score": float(scores[1] or 0),  # min iso_score = paling anomali
            "df_anom"  : df_anom,
        }
    except Exception as e:
        log.error("get_analysis_detail_by_file: %s", e)
        return {"error": str(e)}


# ─── 9. UI HELPERS ────────────────────────────────────────────────────────────

def classify_severity(threat_indicators: str) -> str:
    """
    Klasifikasi severity dari string threat_indicators.
    Dipakai di UI untuk badge — severity asli sudah tersimpan di DB dari RF.
    """
    ti = str(threat_indicators).lower()
    if any(k in ti for k in ["suspicious url", "php file probe", "proxy tunneling"]):
        return "High"
    if any(k in ti for k in [
        "scanner", "bot user", "empty ua", "outdated",
        "scan pattern", "high error", "high request",
    ]):
        return "Medium"
    return "Low"


def severity_badge_html(severity: str) -> str:
    cfg = {
        "High"  : ("#fef2f2", "#dc2626", "#fca5a5", "🔴"),
        "Medium": ("#fffbeb", "#d97706", "#fde68a", "🟡"),
        "Low"   : ("#f0fdf4", "#16a34a", "#86efac", "🟢"),
    }
    bg, color, border, icon = cfg.get(
        severity, ("#f1f5f9", "#64748b", "#e2e8f0", "⚪")
    )
    return (
        f'<span style="background:{bg};color:{color};'
        f'border:1px solid {border};border-radius:99px;'
        f'padding:2px 10px;font-size:11px;font-weight:700;">'
        f"{icon} {severity}</span>"
    )


# ─── 10. CHATBOT ──────────────────────────────────────────────────────────────


def get_chatbot_response(keys_or_client, prompt: str, retries: int = 3) -> str:
    """
    Kirim prompt ke Gemini dengan API key rotation otomatis.
    - keys_or_client: list of API key strings, atau genai.Client (backward compat)
    - Saat 429 (quota habis), otomatis coba key berikutnya
    - Saat 503, retry dengan exponential backoff
    """
    from google import genai as _genai

    # Backward compat: kalau dikirim client langsung, bungkus jadi list
    if not isinstance(keys_or_client, list):
        keys = [keys_or_client.api_key if hasattr(keys_or_client, "api_key") else None]
        clients = [keys_or_client]
    else:
        keys    = keys_or_client
        clients = [_genai.Client(api_key=k) for k in keys]

    last_error = None
    for i, client in enumerate(clients):
        for attempt in range(retries):
            try:
                response = client.models.generate_content(
                    model    = "gemini-flash-latest",
                    contents = prompt,
                )
                return response.text
            except Exception as e:
                err_str = str(e)
                last_error = e
                if "429" in err_str or "RESOURCE_EXHAUSTED" in err_str:
                    # Quota habis di key ini — coba key berikutnya
                    log.warning("Gemini key %d/%d quota habis, coba key berikutnya...", i+1, len(clients))
                    break  # keluar dari retry loop, lanjut ke key berikutnya
                elif "503" in err_str and attempt < retries - 1:
                    wait = 2 ** attempt
                    log.warning("Gemini 503, retry dalam %ds (attempt %d)...", wait, attempt+1)
                    time.sleep(wait)
                    continue
                else:
                    log.error("Gemini error key %d: %s", i+1, e)
                    break  # error lain, coba key berikutnya

    log.error("Semua Gemini API key gagal. Error terakhir: %s", last_error)
    return f"⚠️ Gagal mendapatkan respons AI: {last_error}"


# ─── 11. MAIN ENTRY POINT ─────────────────────────────────────────────────────

def run_ml_pipeline(log_content: str, filename: str, engine) -> dict:
    """
    Entry point utama pipeline SIRIUS.

    Langkah:
        1. Parse Nginx log
        2. Filter IP non-publik
        3. Feature engineering (di memory)
        4. Isolation Forest → detection_results
        5. Random Forest → anomaly_logs
        6. Simpan ke DB
        7. Kembalikan dict ringkasan

    Returns:
        {
            total, normal, anomaly, pct_anomaly,
            avg_anomaly_score, max_anomaly_score,
            top_threats, severity_counts,
            high, medium, low
        }
        atau {"error": "pesan"} bila gagal.
    """
    try:
        # ── 1. Parse
        df_raw = parse_nginx_log(log_content)

        # ── 2. Filter IP
        df_clean = filter_non_real_ip(df_raw)
        if df_clean.empty:
            return {
                "error": (
                    "Tidak ada IP publik asli setelah filter Cloudflare/private. "
                    "Kemungkinan seluruh traffic melalui CDN."
                )
            }

        # ── 3. Feature engineering (di memory)
        df_feat = feature_engineering(df_clean)

        # ── 4. Load model
        models = load_models()

        # ── 5. Isolation Forest
        df_result = run_isolation_forest(df_feat, models)

        # ── 6. Random Forest (hanya anomali)
        df_anomali = df_result[df_result["iso_label"] == -1].copy()

        if not df_anomali.empty:
            df_anomali = run_random_forest(df_anomali, models)
            df_anomali = build_threat_indicators(df_anomali)
        else:
            df_anomali = pd.DataFrame()

        # ── 7. Simpan ke DB
        save_to_db(engine, df_clean, df_result, df_anomali, filename)

        # ── 8. Hitung ringkasan
        total   = len(df_result)
        anomaly = int((df_result["iso_label"] == -1).sum())
        normal  = total - anomaly

        anom_scores = df_result.loc[df_result["iso_label"] == -1, "iso_score"]
        avg_score   = float(anom_scores.mean()) if not anom_scores.empty else 0.0
        # iso_score paling negatif = paling anomali
        max_score   = float(anom_scores.min())  if not anom_scores.empty else 0.0

        top_threats = []
        sev_counts  = {"High": 0, "Medium": 0, "Low": 0}

        if not df_anomali.empty:
            top_threats = get_top_threats_from_df(df_anomali)
            vc          = df_anomali["severity"].value_counts()
            sev_counts  = {
                "High"  : int(vc.get("High",   0)),
                "Medium": int(vc.get("Medium", 0)),
                "Low"   : int(vc.get("Low",    0)),
            }

        return {
            "total"            : total,
            "normal"           : normal,
            "anomaly"          : anomaly,
            "pct_anomaly"      : anomaly / total * 100 if total > 0 else 0.0,
            "avg_anomaly_score": avg_score,
            "max_anomaly_score": max_score,
            "top_threats"      : top_threats,
            "severity_counts"  : sev_counts,
            "high"             : sev_counts["High"],
            "medium"           : sev_counts["Medium"],
            "low"              : sev_counts["Low"],
        }

    except FileNotFoundError as e:
        log.error("Model tidak ditemukan: %s", e)
        return {"error": str(e)}
    except ValueError as e:
        log.error("Parse error: %s", e)
        return {"error": str(e)}
    except Exception as e:
        log.exception("Pipeline error tidak terduga")
        return {"error": f"Pipeline error: {e}"}
