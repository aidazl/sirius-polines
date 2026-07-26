"""
app.py — SIRIUS IDS
====================
Entry point Streamlit — Intrusion Detection System
Politeknik Negeri Semarang
"""

import os
import time
import base64
import logging
import random

import streamlit            as st
import pandas               as pd
import plotly.express       as px
import plotly.graph_objects as go

from dotenv     import load_dotenv
from sqlalchemy import create_engine, text
from google     import genai

from ml_pipeline import (
    run_ml_pipeline,
    get_chatbot_response,
    severity_badge_html,
    save_analysis_report,
    get_analysis_report,
    save_chat_message,
    load_chat_history,
    clear_chat_history,
    get_detection_stats,
    get_log_history_summary,
    get_top_ip_all,
    get_top_threats,
    get_score_distribution,
    get_severity_stats,
    get_analysis_detail_by_file,
)

# ─── LOGGING ──────────────────────────────────────────────────────────────────
logging.basicConfig(level=logging.INFO)
log = logging.getLogger(__name__)

# ─── CONFIG ───────────────────────────────────────────────────────────────────
load_dotenv()

from urllib.parse import quote_plus

DB_PASSWORD = os.getenv('DB_PASSWORD', '')
DB_URL = (
    f"postgresql://{os.getenv('DB_USER','user')}:"
    f"{quote_plus(DB_PASSWORD)}@"
    f"{os.getenv('DB_HOST','host')}:"
    f"{os.getenv('DB_PORT','port')}/"
    f"{os.getenv('DB_NAME','nama-database')}"
)
# Support multiple API keys untuk rotation (GEMINI_API_KEY_1, _2, _3, dst)
# Kalau hanya pakai satu key, cukup set GEMINI_API_KEY saja
_raw_keys = [
    os.getenv("GEMINI_API_KEY",   ""),
    os.getenv("GEMINI_API_KEY_1", ""),
    os.getenv("GEMINI_API_KEY_2", ""),
    os.getenv("GEMINI_API_KEY_3", ""),
    os.getenv("GEMINI_API_KEY_4", ""),
]
GEMINI_API_KEYS = [k for k in _raw_keys if k.strip()]
GEMINI_API_KEY  = GEMINI_API_KEYS[0] if GEMINI_API_KEYS else ""
LOGO_PATH      = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "assets", "logopolines.png"
)


# ─── CACHED RESOURCES ─────────────────────────────────────────────────────────

@st.cache_resource
def get_engine():
    return create_engine(
        DB_URL,
        pool_pre_ping = True,
        connect_args  = {"client_encoding": "utf8"},
    )


@st.cache_resource
def get_gemini_client():
    """Kembalikan client Gemini pertama yang valid."""
    if not GEMINI_API_KEY:
        return None
    return genai.Client(api_key=GEMINI_API_KEY)

def get_gemini_keys() -> list:
    """Kembalikan list semua API key yang terkonfigurasi."""
    return GEMINI_API_KEYS


# ─── DB INIT ──────────────────────────────────────────────────────────────────

def init_db() -> None:
    ddl = [
        # users
        """CREATE TABLE IF NOT EXISTS public.users (
            id         SERIAL PRIMARY KEY,
            username   VARCHAR(50) UNIQUE NOT NULL,
            password   TEXT               NOT NULL,
            full_name  TEXT,
            role       VARCHAR(10) DEFAULT 'user',
            created_at TIMESTAMP DEFAULT NOW()
        );""",
        # migrate: add role column if not exists (for existing deployments)
        """DO $$ BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema='public' AND table_name='users' AND column_name='role'
            ) THEN
                ALTER TABLE public.users ADD COLUMN role VARCHAR(10) DEFAULT 'user';
            END IF;
        END $$;""",
        # raw_logs
        """CREATE TABLE IF NOT EXISTS public.raw_logs (
            id             SERIAL PRIMARY KEY,
            source_filename TEXT,
            ip_address      VARCHAR(50),
            timestamp       TIMESTAMP,
            request_method  VARCHAR(10),
            request_url     TEXT,
            status_code     INTEGER,
            response_size   INTEGER,
            referer         TEXT,
            user_agent      TEXT,
            created_at      TIMESTAMP DEFAULT NOW()
        );""",
        # detection_results
        """CREATE TABLE IF NOT EXISTS public.detection_results (
            id              SERIAL PRIMARY KEY,
            source_filename TEXT,
            ip_address      VARCHAR(50),
            timestamp       TIMESTAMP,
            request_url     TEXT,
            user_agent      TEXT,
            prediction      SMALLINT,
            anomaly_score   FLOAT,
            label           VARCHAR(20),
            detected_at     TIMESTAMP DEFAULT NOW()
        );""",
        # anomaly_logs
        """CREATE TABLE IF NOT EXISTS public.anomaly_logs (
            id                SERIAL PRIMARY KEY,
            source_filename   TEXT,
            ip_address        VARCHAR(50),
            timestamp         TIMESTAMP,
            request_url       TEXT,
            user_agent        TEXT,
            iso_score         FLOAT,
            severity          VARCHAR(10),
            confidence        FLOAT,
            risk_score        FLOAT,
            threat_indicators TEXT,
            detected_at       TIMESTAMP DEFAULT NOW()
        );""",
        # analysis_reports
        """CREATE TABLE IF NOT EXISTS public.analysis_reports (
            id                SERIAL PRIMARY KEY,
            source_filename   TEXT  UNIQUE,
            total_request     INTEGER DEFAULT 0,
            total_anomaly     INTEGER DEFAULT 0,
            total_normal      INTEGER DEFAULT 0,
            avg_anomaly_score FLOAT   DEFAULT 0,
            max_anomaly_score FLOAT   DEFAULT 0,
            ai_mitigation     TEXT,
            analyzed_at       TIMESTAMP DEFAULT NOW()
        );""",
        # chat_history
        """CREATE TABLE IF NOT EXISTS public.chat_history (
            id              SERIAL PRIMARY KEY,
            source_filename TEXT        NOT NULL,
            role            VARCHAR(20) NOT NULL,
            content         TEXT        NOT NULL,
            created_at      TIMESTAMP DEFAULT NOW()
        );""",
        # indexes
        "CREATE INDEX IF NOT EXISTS idx_raw_fn       ON public.raw_logs(source_filename);",
        "CREATE INDEX IF NOT EXISTS idx_det_fn        ON public.detection_results(source_filename);",
        "CREATE INDEX IF NOT EXISTS idx_det_pred      ON public.detection_results(prediction);",
        "CREATE INDEX IF NOT EXISTS idx_anom_fn       ON public.anomaly_logs(source_filename);",
        "CREATE INDEX IF NOT EXISTS idx_anom_sev      ON public.anomaly_logs(severity);",
        "CREATE INDEX IF NOT EXISTS idx_anom_risk     ON public.anomaly_logs(risk_score DESC);",
        "CREATE INDEX IF NOT EXISTS idx_chat_fn       ON public.chat_history(source_filename);",
    ]
    try:
        with get_engine().begin() as conn:
            for q in ddl:
                conn.execute(text(q))
    except Exception as e:
        st.error(f"❌ Gagal inisialisasi database: {e}")


# ─── AUTH ─────────────────────────────────────────────────────────────────────

def check_login(username: str, password: str):
    try:
        with get_engine().connect() as conn:
            return conn.execute(
                text("SELECT id, username, full_name, role FROM public.users "
                     "WHERE username=:u AND password=:p"),
                {"u": username.strip(), "p": password.strip()},
            ).fetchone()
    except Exception as e:
        st.error(f"Koneksi database gagal: {e}")
        return None


def get_all_users():
    try:
        with get_engine().connect() as conn:
            return conn.execute(
                text("SELECT id, username, full_name, role, created_at "
                     "FROM public.users ORDER BY created_at DESC")
            ).fetchall()
    except Exception:
        return []


def validate_password(password: str) -> tuple[bool, str]:
    """Validasi kekuatan password."""
    if len(password) < 8:
        return False, "Password minimal 8 karakter."
    if not any(c.isupper() for c in password):
        return False, "Password harus mengandung huruf kapital (A-Z)."
    if not any(c.islower() for c in password):
        return False, "Password harus mengandung huruf kecil (a-z)."
    if not any(c.isdigit() for c in password):
        return False, "Password harus mengandung angka (0-9)."
    if not any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in password):
        return False, "Password harus mengandung karakter spesial (!@#$%^&* dll)."
    return True, "OK"


def create_user(username: str, password: str, full_name: str, role: str = "user") -> tuple[bool, str]:
    try:
        with get_engine().begin() as conn:
            conn.execute(
                text("INSERT INTO public.users (username,password,full_name,role) "
                     "VALUES (:u,:p,:f,:r)"),
                {"u": username.strip(), "p": password, "f": full_name, "r": role},
            )
        return True, "Berhasil"
    except Exception:
        return False, "Username sudah digunakan."


def delete_user(user_id: int) -> bool:
    try:
        with get_engine().begin() as conn:
            conn.execute(
                text("DELETE FROM public.users WHERE id=:id"),
                {"id": user_id},
            )
        return True
    except Exception:
        return False


def update_user_password(user_id: int, new_password: str) -> bool:
    try:
        with get_engine().begin() as conn:
            conn.execute(
                text("UPDATE public.users SET password=:p WHERE id=:id"),
                {"p": new_password, "id": user_id},
            )
        return True
    except Exception:
        return False


def update_user_role(user_id: int, new_role: str) -> bool:
    try:
        with get_engine().begin() as conn:
            conn.execute(
                text("UPDATE public.users SET role=:r WHERE id=:id"),
                {"r": new_role, "id": user_id},
            )
        return True
    except Exception:
        return False


def delete_log_file(filename: str) -> bool:
    """Hapus semua data terkait satu file log dari seluruh tabel."""
    tables = [
        "public.raw_logs",
        "public.detection_results",
        "public.anomaly_logs",
        "public.analysis_reports",
        "public.chat_history",
    ]
    try:
        with get_engine().begin() as conn:
            for tbl in tables:
                conn.execute(
                    text(f"DELETE FROM {tbl} WHERE source_filename = :fn"),
                    {"fn": filename},
                )
        return True
    except Exception:
        return False

def _logo_tag(height: int = 44) -> str:
    if os.path.exists(LOGO_PATH):
        with open(LOGO_PATH, "rb") as f:
            b64 = base64.b64encode(f.read()).decode()
        return (
            f'<img src="data:image/png;base64,{b64}" '
            f'style="height:{height}px;width:auto;">'
        )
    # Fallback SVG shield
    return (
        f'<div style="width:{height}px;height:{height}px;'
        f'background:linear-gradient(135deg,#185FA5,#378ADD);'
        f'border-radius:12px;display:flex;align-items:center;'
        f'justify-content:center;">'
        f'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" '
        f'stroke="#fff" stroke-width="2" stroke-linecap="round">'
        f'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        f"</svg></div>"
    )


# ─── WRAPPERS ─────────────────────────────────────────────────────────────────

def _e():  return get_engine()
def _c():  return get_gemini_client()

def _ai(prompt: str) -> str:
    keys = get_gemini_keys()
    if not keys:
        return "⚠️ Gemini API key belum dikonfigurasi di file .env"
    return get_chatbot_response(keys, prompt)


# ─── GLOBAL CSS ───────────────────────────────────────────────────────────────

def apply_styles() -> None:
    st.markdown("""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght=300;400;500;600;700;800&family=JetBrains+Mono:wght=400;500&display=swap');

    html,body,.stApp{font-family:'Plus Jakarta Sans',sans-serif!important;background:#f4f6fb!important;color:#1a202c!important;}

    /* ── PERBAIKAN TOMBOL SIDEBAR (CHROME & EDGE SAFE) ── */
    /* Kita sembunyikan background & dekorasi header, BUKAN menyembunyikan seluruh headernya */
    [data-testid="stHeader"] {
        background-color: transparent !important;
        background: transparent !important;
        box-shadow: none !important;
    }
    /* Sembunyikan tombol bawaan lain di header jika ada, tapi biarkan pengontrol sidebar tetap hidup */
    [data-testid="stHeader"] > div:first-child {
        background: transparent !important;
    }

    /* Pastikan tombol buka/tutup sidebar selalu terlihat jelas di pojok kiri atas saat di-collapse */
    [data-testid="collapsedControl"] {
        background: #ffffff !important;
        border-right: 1px solid #e8ecf4 !important;
        border-bottom: 1px solid #e8ecf4 !important;
        border-radius: 0 0 8px 0 !important;
        display: flex !important;
        visibility: visible !important;
        opacity: 1 !important;
        top: 0 !important;
        left: 0 !important;
    }

    /* ── RIWAYAT LOG card button alignment ── */
    .log-card-wrapper [data-testid="stHorizontalBlock"]{align-items:center!important;}

    /* ── SIDEBAR ── */
    [data-testid="stSidebar"],[data-testid="stSidebar"]>div,
    section[data-testid="stSidebar"],section[data-testid="stSidebar"]>div{background:#ffffff!important;}
    [data-testid="stSidebar"]{border-right:1px solid #e8ecf4!important;box-shadow:2px 0 12px rgba(0,0,0,.04)!important;}
    [data-testid="stSidebar"]>div:first-child{padding:0!important;overflow:hidden!important;}
    [data-testid="stSidebar"] [data-testid="stVerticalBlock"]{gap:0!important;padding:0!important;}
    [data-testid="stSidebar"] [data-testid="element-container"]{margin:0!important;padding:0!important;}
    [data-testid="stSidebar"] .stButton{margin:0!important;padding:0!important;}
    [data-testid="stSidebar"] .stButton>button{
        width:100%!important;margin:0!important;padding:10px 20px!important;
        border-radius:8px!important;border:none!important;background:transparent!important;
        color:#374151!important;font-size:14px!important;font-weight:500!important;
        text-align:left!important;box-shadow:none!important;
        transition:background .15s,color .15s!important;}
    [data-testid="stSidebar"] .stButton>button:hover{
        background:#f0f4ff!important;color:#2563eb!important;
        border:none!important;box-shadow:none!important;}
    [data-testid="stSidebar"] .nav-logout .stButton>button{
        color:#ef4444!important;font-weight:600!important;}
    [data-testid="stSidebar"] .nav-logout .stButton>button:hover{
        background:#fef2f2!important;color:#dc2626!important;}
    [data-testid="stSidebar"] [data-testid="stRadio"] > div {
        gap:2px!important;padding:8px 0 4px!important;}
    [data-testid="stSidebar"] [data-testid="stRadio"] > div > label {
        padding:10px 16px!important;border-radius:8px!important;
        cursor:pointer!important;margin:1px 8px!important;
        font-size:14px!important;font-weight:600!important;
        color:#374151!important;transition:background .15s,color .15s!important;
        display:flex!important;align-items:center!important;
        pointer-events:auto!important;}
    [data-testid="stSidebar"] [data-testid="stRadio"] > div > label:hover{
        background:#f0f4ff!important;color:#2563eb!important;}
    [data-testid="stSidebar"] [data-testid="stRadio"] > div > label[data-checked="true"]{
        background:#eff6ff!important;color:#2563eb!important;font-weight:700!important;}
    [data-testid="stSidebar"] [data-testid="stRadio"] > div > label p {
        margin:0!important;font-size:14px!important;}
    /* Sembunyikan radio circle asli tapi pastikan tetap bisa diklik */
    [data-testid="stSidebar"] [data-testid="stRadio"] input[type="radio"] {
        position:absolute!important;opacity:0!important;width:100%!important;
        height:100%!important;margin:0!important;cursor:pointer!important;
        pointer-events:auto!important;}
    [data-testid="stSidebar"] [data-testid="stRadio"] > label {
        font-size:10px!important;font-weight:700!important;color:#94a3b8!important;
        letter-spacing:.12em!important;text-transform:uppercase!important;
        padding:12px 16px 6px!important;background:none!important;
        cursor:default!important;pointer-events:none!important;}

    /* ── BUTTONS ── */
    .stButton>button{font-family:'Plus Jakarta Sans',sans-serif!important;font-weight:500!important;font-size:13px!important;border-radius:10px!important;transition:all .18s ease!important;width:100%!important;}

    /* ── METRICS ── */
    [data-testid="stMetric"]{background:#ffffff!important;border:1px solid #e8ecf4!important;border-radius:16px!important;padding:22px 24px!important;box-shadow:0 2px 8px rgba(0,0,0,.04)!important;}
    [data-testid="stMetricLabel"]{font-size:11px!important;font-weight:700!important;letter-spacing:.09em!important;text-transform:uppercase!important;color:#94a3b8!important;}
    [data-testid="stMetricValue"]{font-size:32px!important;font-weight:800!important;color:#1e293b!important;font-family:'JetBrains Mono',monospace!important;}

    /* ── INPUTS ── */
    .stTextInput>div>div>input{background:#f8faff!important;border:1.5px solid #e2e8f4!important;border-radius:12px!important;color:#1a202c!important;font-family:'Plus Jakarta Sans',sans-serif!important;font-size:14px!important;padding:12px 16px!important;}
    .stTextInput>div>div>input:focus{border-color:#3b82f6!important;box-shadow:0 0 0 3px rgba(59,130,246,.12)!important;background:#ffffff!important;}
    .stTextInput label{color:#475569!important;font-size:13px!important;font-weight:600!important;}

    /* ── TABS ── */
    .stTabs [data-baseweb="tab-list"]{background:#f1f5f9!important;border-radius:12px!important;padding:4px!important;gap:2px!important;border:none!important;}
    .stTabs [data-baseweb="tab"]{border-radius:9px!important;color:#64748b!important;font-weight:600!important;font-size:13px!important;font-family:'Plus Jakarta Sans',sans-serif!important;padding:8px 20px!important;}
    .stTabs [aria-selected="true"]{background:#ffffff!important;color:#2563eb!important;box-shadow:0 1px 4px rgba(0,0,0,.08)!important;}

    /* ── CHAT ── */
    [data-testid="stChatMessage"]{background:#ffffff!important;border-radius:12px!important;border:1px solid #e8ecf4!important;margin-bottom:8px!important;}
    [data-testid="stChatMessage"] p,[data-testid="stChatMessage"] li,[data-testid="stChatMessage"] h1,[data-testid="stChatMessage"] h2,[data-testid="stChatMessage"] h3{color:#1a202c!important;}
    [data-testid="stChatInput"]{background:#ffffff!important;border:1.5px solid #e2e8f4!important;border-radius:14px!important;}
    [data-testid="stChatInput"] textarea{background:#ffffff!important;color:#1a202c!important;font-family:'Plus Jakarta Sans',sans-serif!important;}

    /* ── MISC ── */
    [data-testid="stDataFrame"]{border-radius:12px!important;overflow:hidden!important;}
    .stSuccess{background:#f0fdf4!important;border:1px solid #bbf7d0!important;border-radius:12px!important;}
    .stError{background:#fef2f2!important;border:1px solid #fecaca!important;border-radius:12px!important;}
    .stInfo{background:#eff6ff!important;border:1px solid #bfdbfe!important;border-radius:12px!important;}
    [data-testid="stFileUploader"],[data-testid="stFileUploader"]>div,[data-testid="stFileUploader"] section{background:#f0f6ff!important;border:2px dashed #93c5fd!important;border-radius:16px!important;}
    [data-testid="stExpander"],[data-testid="stStatusContainer"]{background:#ffffff!important;border:1px solid #e2e8f0!important;border-radius:12px!important;}
    ::-webkit-scrollbar{width:5px;height:5px;}
    ::-webkit-scrollbar-track{background:transparent;}
    ::-webkit-scrollbar-thumb{background:#cbd5e1;border-radius:99px;}
    
    /* MODIFIKASI: Sembunyikan menu opsi & footer, jangan sembunyikan tag 'header'-nya secara total */
    #MainMenu, footer {visibility:hidden;}
    .stAppDeployButton {display:none !important;}
    .anchor-link,h1 a,h2 a,h3 a,h4 a{display:none!important;}
    </style>
    """, unsafe_allow_html=True)




# ─── CAPTCHA ──────────────────────────────────────────────────────────────────

def _gen_captcha() -> None:
    """Buat soal CAPTCHA matematika baru dan simpan ke session_state."""
    ops = ['+', '-', '×']
    op  = random.choice(ops)
    if op == '+':
        a, b = random.randint(1, 9), random.randint(1, 9)
        ans  = a + b
    elif op == '-':
        a    = random.randint(5, 15)
        b    = random.randint(1, a)
        ans  = a - b
    else:  # ×
        a, b = random.randint(2, 9), random.randint(2, 5)
        ans  = a * b
    st.session_state._captcha_question = f"{a} {op} {b} = ?"
    st.session_state._captcha_answer   = ans


# ─── LOGIN PAGE ───────────────────────────────────────────────────────────────

def page_login() -> None:
    st.markdown("""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;600;700;800&display=swap');
    #MainMenu,footer,header{display:none!important;}
    /* Hide "Press Enter to submit form" tooltip */
    small.st-emotion-cache-wy7pme,
    [data-testid="InputInstructions"],
    .st-emotion-cache-wy7pme,
    small[data-testid="stTextInputRootElement"] ~ small,
    .stTextInput small{display:none!important;visibility:hidden!important;}
    html,body,[data-testid="stAppViewContainer"],[data-testid="stAppViewContainer"]>section.main,.block-container{background:#f1f5f9!important;font-family:'Plus Jakarta Sans',sans-serif!important;}
    .stTextInput>div>div>input{border-radius:8px!important;border:.5px solid #cbd5e1!important;padding:10px 14px!important;font-size:13px!important;background:#f8faff!important;color:#1e293b!important;}
    .stTextInput>div>div>input:focus{border-color:#378ADD!important;box-shadow:0 0 0 3px rgba(55,138,221,.1)!important;background:#ffffff!important;}
    .stTextInput label{color:#475569!important;font-size:12px!important;font-weight:600!important;}
    [data-testid="stFormSubmitButton"]>button{background:#185FA5!important;color:#ffffff!important;border:none!important;border-radius:8px!important;padding:11px!important;font-size:13px!important;font-weight:600!important;font-family:'Plus Jakarta Sans',sans-serif!important;box-shadow:none!important;}
    [data-testid="stFormSubmitButton"]>button:hover{background:#0C447C!important;}
    </style>
    """, unsafe_allow_html=True)

    _, mid, _ = st.columns([1, 1.05, 1])
    with mid:
        st.markdown("<div style='height:80px'></div>", unsafe_allow_html=True)
        st.markdown(
            f"""
            <div style="display:flex;flex-direction:column;align-items:center;margin-bottom:24px;">
                {_logo_tag(52)}
                <p style="font-size:20px;font-weight:800;color:#0f172a;margin:14px 0 2px;
                           letter-spacing:-.02em;">SIRIUS</p>
                <p style="font-size:11px;color:#94a3b8;margin:0;letter-spacing:.06em;
                           text-transform:uppercase;">
                    Sistem Deteksi Intrusi · Politeknik Negeri Semarang</p>
            </div>
            <div style="height:.5px;background:#e8ecf4;margin-bottom:20px;"></div>
            """,
            unsafe_allow_html=True,
        )

        # ── Inisialisasi CAPTCHA jika belum ada ────────────────────────────────
        if "_captcha_answer" not in st.session_state:
            _gen_captcha()

        # ── Tampilkan pesan error login (persistent via session_state) ─────────
        if st.session_state.get("_login_error"):
            err_msg = st.session_state.pop("_login_error")
            st.error(err_msg)

        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        with st.form("form_login"):
            u = st.text_input("Username", placeholder="Masukkan username")
            p = st.text_input("Password", type="password",
                              placeholder="Masukkan password")

            # ── CAPTCHA block ───────────────────────────────────────────────
            captcha_q = st.session_state.get("_captcha_question", "")
            st.markdown(
                f"""
                <div style="background:#f0f6ff;border:1px solid #bfdbfe;border-radius:8px;
                            padding:10px 14px;margin:4px 0 2px;display:flex;
                            align-items:center;gap:12px;">
                    <span style="font-size:11px;font-weight:700;color:#1d4ed8;
                                 letter-spacing:.05em;text-transform:uppercase;">
                        🔒 Verifikasi</span>
                    <span style="font-size:20px;font-weight:800;color:#0f172a;
                                 font-family:'JetBrains Mono',monospace;letter-spacing:.04em;">
                        {captcha_q}</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            captcha_input = st.text_input(
                "Jawaban CAPTCHA",
                placeholder="Ketik jawaban angka di atas",
                key="captcha_input_field",
            )
            # ── End CAPTCHA block ───────────────────────────────────────────

            st.markdown("<div style='height:4px'></div>", unsafe_allow_html=True)
            if st.form_submit_button("Masuk ke Sistem →", use_container_width=True):
                # Validasi CAPTCHA terlebih dahulu
                correct_ans = st.session_state.get("_captcha_answer")
                try:
                    captcha_ok = int(captcha_input.strip()) == correct_ans
                except (ValueError, AttributeError):
                    captcha_ok = False

                if not captcha_ok:
                    st.session_state["_login_error"] = "❌ Jawaban CAPTCHA salah. Silakan coba lagi."
                    _gen_captcha()
                    st.rerun()
                else:
                    user = check_login(u, p)
                    if user:
                        # Bersihkan state CAPTCHA setelah berhasil login
                        for k in ("_captcha_question", "_captcha_answer", "_login_error"):
                            st.session_state.pop(k, None)
                        st.session_state.logged_in      = True
                        st.session_state.username       = user.username
                        st.session_state.user_full_name = user.full_name or user.username
                        st.session_state.user_role      = user.role or "user"
                        st.session_state.view           = "dashboard"
                        st.rerun()
                    else:
                        st.session_state["_login_error"] = "❌ Username atau password salah. Silakan coba lagi."
                        _gen_captcha()
                        st.rerun()

        st.markdown(
            '<p style="text-align:center;font-size:11px;color:#cbd5e1;margin-top:24px;">'
            "© 2026 SIRIUS · Politeknik Negeri Semarang</p>",
            unsafe_allow_html=True,
        )


# ─── SIDEBAR ──────────────────────────────────────────────────────────────────

def render_sidebar() -> None:
    with st.sidebar:
        current  = st.session_state.view
        username = st.session_state.get("user_full_name", "")
        is_admin = st.session_state.get("user_role", "user") == "admin"

        nav_items = [
            ("dashboard",  "🏠", "Dashboard"),
            ("statistics", "📊", "Statistik & Grafik"),
            ("history",    "📋", "Riwayat Log"),
            ("analysis",   "🔍", "Analisis Log"),
        ]
        if is_admin:
            nav_items.append(("user_management", "👥", "Kelola User"))

        logo_html = _logo_tag(44)
        admin_badge = "<span style='font-size:10px;background:#eff6ff;color:#2563eb;border:1px solid #bfdbfe;border-radius:99px;padding:1px 8px;margin-left:4px;font-weight:700;'>Admin</span>" if is_admin else ""
        user_badge  = "<span style='font-size:10px;background:#f1f5f9;color:#64748b;border:1px solid #e2e8f0;border-radius:99px;padding:1px 8px;margin-left:4px;font-weight:600;'>User</span>" if not is_admin else ""
        role_badge  = admin_badge or user_badge

        # Render logo terpisah agar tag </div> di dalam SVG tidak mengganggu markdown berikutnya
        st.markdown(f"""
        <div style="padding:28px 20px 12px;">
            {logo_html}
        </div>""", unsafe_allow_html=True)

        st.markdown(f"""
        <div style="padding:0 20px 20px;border-bottom:1px solid #f1f5f9;">
            <div style="font-size:18px;font-weight:900;color:#0f172a;
                        letter-spacing:.08em;text-transform:uppercase;
                        margin-bottom:6px;margin-top:14px;">
                SIRIUS POLINES</div>
            <div style="display:flex;align-items:center;gap:6px;margin-top:6px;flex-wrap:wrap;">
                <div style="width:7px;height:7px;background:#22c55e;
                            border-radius:50%;flex-shrink:0;"></div>
                <span style="font-size:13px;font-weight:600;color:#0f172a;">
                    {username}</span>
                {role_badge}
            </div>
        </div>""", unsafe_allow_html=True)

        # ── Nav via radio ──────────────────────────────────────────────────────
        def _nav_change():
            nav_labels_local = [f"{ic} {lb}" for _, ic, lb in nav_items]
            nav_keys_local   = [k for k, _, _ in nav_items]
            sel = st.session_state.get("nav_radio", nav_labels_local[0])
            chosen = nav_keys_local[nav_labels_local.index(sel)] if sel in nav_labels_local else nav_keys_local[0]
            st.session_state.view                   = chosen
            st.query_params["view"]                 = chosen
            st.session_state["history_detail_file"] = None
            st.session_state["analyzed_file"]       = None
            st.session_state["analyzed_result"]     = None
            st.session_state["analyzed_mitigation"] = None
            st.session_state["chat_messages"]       = []
            st.session_state.pop("history_chat_messages", None)

        nav_labels = [f"{icon} {label}" for _, icon, label in nav_items]
        nav_keys   = [k for k, _, _ in nav_items]
        active_idx = nav_keys.index(current) if current in nav_keys else 0

        selected = st.radio(
            "MENU",
            nav_labels,
            index=active_idx,
            key="nav_radio",
            on_change=_nav_change,
            label_visibility="visible",
        )



        # ── Logout poll di bawah — pakai br spacer
        st.markdown(
            "<br>" * 4,
            unsafe_allow_html=True
        )
        st.markdown(
            '<div style="border-top:1px solid #f1f5f9;padding-top:8px;">'
            '<div class="nav-logout">',
            unsafe_allow_html=True
        )
        if st.button("↩  Log Out", key="logout", use_container_width=True):
            st.query_params.clear()
            for k in list(st.session_state.keys()):
                del st.session_state[k]
            st.rerun()
        st.markdown("</div></div>", unsafe_allow_html=True)


# ─── PAGE: DASHBOARD ──────────────────────────────────────────────────────────

def page_dashboard() -> None:
    df_stats = get_detection_stats(_e())
    total    = int(df_stats["jumlah"].sum()) if not df_stats.empty else 0
    atk      = int(df_stats[df_stats["label"] == "Anomali"]["jumlah"].sum()) \
               if not df_stats.empty else 0
    norm     = int(df_stats[df_stats["label"] == "Normal"]["jumlah"].sum()) \
               if not df_stats.empty else 0
    rate     = norm / total * 100 if total > 0 else 100.0

    df_sev   = get_severity_stats(_e())
    sv_map   = df_sev.set_index("severity")["jumlah"].to_dict() \
               if not df_sev.empty else {}
    cnt_h    = int(sv_map.get("High",   0))
    cnt_m    = int(sv_map.get("Medium", 0))
    cnt_l    = int(sv_map.get("Low",    0))

    st.markdown("""
    <div style="margin-bottom:28px;">
        <h1 style="font-size:34px;font-weight:900;color:#0f172a;margin:0 0 4px;
                   letter-spacing:-.02em;">Dashboard Keamanan</h1>
        <p style="font-size:13px;font-weight:600;color:#64748b;margin:0;">
            Ringkasan deteksi intrusi dari seluruh log yang telah dianalisis</p>
    </div>""", unsafe_allow_html=True)

    # ── Metric cards row 1 — 4 kolom dengan border berwarna
    def _metric_card(label, value, color, text_color):
        return f"""
        <div style="background:#fff;border:2px solid {color};border-radius:16px;
                    padding:20px 24px;box-shadow:0 2px 12px {color}22;">
            <div style="font-size:11px;font-weight:800;color:#64748b;
                        letter-spacing:.12em;text-transform:uppercase;
                        margin-bottom:10px;">{label}</div>
            <div style="font-size:30px;font-weight:900;color:{text_color};
                        font-family:'JetBrains Mono',monospace;letter-spacing:-.02em;">
                {value}</div>
        </div>"""

    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(_metric_card("Total Requests",  f"{total:,}",    "#3b82f6", "#1d4ed8"), unsafe_allow_html=True)
    c2.markdown(_metric_card("Anomalies",       f"{atk:,}",      "#ef4444", "#dc2626"), unsafe_allow_html=True)
    c3.markdown(_metric_card("Normal Traffic",  f"{norm:,}",     "#22c55e", "#16a34a"), unsafe_allow_html=True)
    c4.markdown(_metric_card("Security Rate",   f"{rate:.1f}%",  "#f59e0b", "#d97706"), unsafe_allow_html=True)

    st.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)

    # ── Row 2: Severity (kiri) + Top IP (kanan)
    left_col, right_col = st.columns([1, 1], gap="large")

    with left_col:
        # Severity cards
        st.markdown(
            '<p style="font-size:11px;font-weight:800;color:#64748b;'
            'letter-spacing:.12em;text-transform:uppercase;margin-bottom:14px;">'
            'Klasifikasi Severity Anomali</p>',
            unsafe_allow_html=True,
        )
        s1, s2, s3 = st.columns(3)
        s1.markdown(_metric_card("🔴 HIGH",   f"{cnt_h:,}", "#ef4444", "#dc2626"), unsafe_allow_html=True)
        s2.markdown(_metric_card("🟡 MEDIUM", f"{cnt_m:,}", "#f59e0b", "#d97706"), unsafe_allow_html=True)
        s3.markdown(_metric_card("🟢 LOW",    f"{cnt_l:,}", "#22c55e", "#16a34a"), unsafe_allow_html=True)

    with right_col:
        # Top IP Penyerang
        st.markdown(
            '<p style="font-size:11px;font-weight:800;color:#64748b;'
            'letter-spacing:.12em;text-transform:uppercase;margin-bottom:14px;">'
            '💀 Top IP Penyerang</p>',
            unsafe_allow_html=True,
        )
        df_ip = get_top_ip_all(_e(), 10)
        if df_ip.empty:
            st.info("Belum ada data — upload file log terlebih dahulu.")
        else:
            # Header
            st.markdown("""
            <div style="display:grid;grid-template-columns:2fr 1fr;
                        background:#f8faff;border:1.5px solid #e2e8f0;
                        border-radius:12px 12px 0 0;padding:10px 16px;">
                <span style="font-size:11px;font-weight:800;color:#64748b;
                             letter-spacing:.1em;text-transform:uppercase;">
                    IP Address</span>
                <span style="font-size:11px;font-weight:800;color:#64748b;
                             letter-spacing:.1em;text-transform:uppercase;
                             text-align:right;">Requests</span>
            </div>""", unsafe_allow_html=True)

            rank_colors = ["#dc2626", "#dc2626", "#dc2626",
                           "#d97706", "#d97706", "#d97706",
                           "#64748b", "#64748b", "#64748b", "#64748b"]
            for i, (_, r) in enumerate(df_ip.iterrows()):
                dot   = rank_colors[i] if i < len(rank_colors) else "#64748b"
                bg    = "#fff5f5" if i < 3 else "#fff"
                badge = "#fef2f2" if i < 3 else ("#fffbeb" if i < 6 else "#f8faff")
                bcol  = "#dc2626" if i < 3 else ("#d97706" if i < 6 else "#64748b")
                st.markdown(f"""
                <div style="display:grid;grid-template-columns:2fr 1fr;
                            background:{bg};
                            border-left:1.5px solid #e2e8f0;
                            border-right:1.5px solid #e2e8f0;
                            border-bottom:1px solid #f1f5f9;
                            padding:10px 16px;align-items:center;">
                    <div style="display:flex;align-items:center;gap:8px;">
                        <span style="width:9px;height:9px;background:{dot};
                                     border-radius:50%;display:inline-block;
                                     flex-shrink:0;"></span>
                        <span style="font-size:13px;font-weight:700;color:#0f172a;
                                     font-family:'JetBrains Mono',monospace;">
                            {r["ip_address"]}</span>
                    </div>
                    <div style="text-align:right;">
                        <span style="background:{badge};color:{bcol};
                                     border:1.5px solid {bcol}33;border-radius:99px;
                                     padding:3px 10px;font-size:12px;font-weight:800;
                                     font-family:'JetBrains Mono',monospace;">
                            {int(r["jumlah_request"]):,}</span>
                    </div>
                </div>""", unsafe_allow_html=True)

            st.markdown(
                '<div style="border:1.5px solid #e2e8f0;border-top:none;'
                'border-radius:0 0 12px 12px;height:6px;background:#f8faff;"></div>',
                unsafe_allow_html=True,
            )


# ─── PAGE: STATISTIK ──────────────────────────────────────────────────────────

def page_statistics() -> None:
    st.markdown("""
    <div style="margin-bottom:28px;">
        <h1 style="font-size:34px;font-weight:900;color:#0f172a;margin:0 0 4px;
                   letter-spacing:-.02em;">Statistik & Grafik</h1>
        <p style="font-size:15px;font-weight:500;color:#64748b;margin:0;">
            Visualisasi hasil deteksi dari seluruh log yang telah dianalisis</p>
    </div>""", unsafe_allow_html=True)

    df = get_detection_stats(_e())
    if df.empty:
        st.info("Belum ada data. Upload dan analisis file log terlebih dahulu.")
        return

    cmap   = {"Normal": "#22c55e", "Anomali": "#ef4444"}
    colors = [cmap.get(c, "#64748b") for c in df["label"]]
    total  = df["jumlah"].sum()

    # Ringkasan tabel
    df_show           = df.copy()
    df_show["persen"] = (df["jumlah"] / total * 100).round(2).astype(str) + "%"
    st.dataframe(df_show, use_container_width=True, hide_index=True)
    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    # Bar + Pie
    col1, col2 = st.columns(2)
    with col1:
        fig = go.Figure(go.Bar(
            x=df["label"], y=df["jumlah"],
            marker=dict(color=colors),
            hovertemplate="<b>%{x}</b><br>%{y:,}<extra></extra>",
        ))
        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(248,250,255,.8)",
            font=dict(family="Plus Jakarta Sans", color="#475569", size=12),
            title=dict(text="Distribusi Label Deteksi",
                       font=dict(size=14, color="#1e293b"), x=0),
            xaxis=dict(showgrid=False),
            yaxis=dict(gridcolor="rgba(0,0,0,.05)"),
            margin=dict(l=0, r=0, t=44, b=0), height=300,
        )
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        fig2 = go.Figure(go.Pie(
            labels=df["label"], values=df["jumlah"], hole=0.6,
            marker=dict(colors=colors, line=dict(color="white", width=2)),
            hovertemplate="<b>%{label}</b><br>%{value:,} (%{percent})<extra></extra>",
        ))
        fig2.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            font=dict(family="Plus Jakarta Sans", color="#475569"),
            title=dict(text="Proporsi Trafik",
                       font=dict(size=14, color="#1e293b"), x=0),
            legend=dict(orientation="h", yanchor="bottom", y=-0.3),
            margin=dict(l=0, r=0, t=44, b=20), height=300,
        )
        st.plotly_chart(fig2, use_container_width=True)

    # Severity
    df_sev = get_severity_stats(_e())
    if not df_sev.empty:
        _section_label("Distribusi Severity Anomali")
        sev_colors = {"High": "#ef4444", "Medium": "#f59e0b", "Low": "#22c55e"}
        fig_sev = go.Figure(go.Bar(
            x=df_sev["severity"], y=df_sev["jumlah"],
            marker=dict(color=[sev_colors.get(s, "#64748b")
                               for s in df_sev["severity"]]),
            hovertemplate="<b>%{x}</b><br>%{y:,}<extra></extra>",
        ))
        fig_sev.update_layout(
            paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(248,250,255,.8)",
            font=dict(family="Plus Jakarta Sans", color="#475569", size=12),
            margin=dict(l=0, r=0, t=10, b=0), height=280,
            xaxis=dict(showgrid=False),
            yaxis=dict(gridcolor="rgba(0,0,0,.05)"),
        )
        st.plotly_chart(fig_sev, use_container_width=True)

    # Score distribution
    df_score = get_score_distribution(_e())
    if not df_score.empty:
        _section_label("Distribusi Anomaly Score")
        fig3 = px.histogram(
            df_score, x="anomaly_score", color="label",
            color_discrete_map={"Normal": "#22c55e", "Anomali": "#ef4444"},
            barmode="overlay", nbins=50, opacity=0.75,
        )
        fig3.update_layout(
            paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(248,250,255,.8)",
            font=dict(family="Plus Jakarta Sans", color="#475569", size=12),
            margin=dict(l=0, r=0, t=10, b=0), height=280,
            legend=dict(orientation="h", yanchor="bottom", y=1.02),
        )
        st.plotly_chart(fig3, use_container_width=True)

    # Top threats
    df_thr = get_top_threats(_e())
    if not df_thr.empty:
        _section_label("Top Threat Indicators")
        fig4 = go.Figure(go.Bar(
            x=df_thr["jumlah"], y=df_thr["threat_indicators"],
            orientation="h",
            marker=dict(color="#ef4444", opacity=0.8),
            hovertemplate="<b>%{y}</b><br>%{x:,}x<extra></extra>",
        ))
        fig4.update_layout(
            paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(248,250,255,.8)",
            font=dict(family="Plus Jakarta Sans", color="#475569", size=11),
            margin=dict(l=0, r=0, t=10, b=0), height=340,
            xaxis=dict(gridcolor="rgba(0,0,0,.05)"),
            yaxis=dict(showgrid=False, autorange="reversed"),
        )
        st.plotly_chart(fig4, use_container_width=True)


def _section_label(text: str) -> None:
    st.markdown(
        f'<p style="font-size:10px;font-weight:700;color:#94a3b8;'
        f'letter-spacing:.12em;text-transform:uppercase;margin:20px 0 10px;">'
        f"{text}</p>",
        unsafe_allow_html=True,
    )


# ─── PAGE: RIWAYAT ────────────────────────────────────────────────────────────

def page_history() -> None:
    selected = st.session_state.get("history_detail_file")

    # ── Detail view ───────────────────────────────────────────────────────────
    if selected:
        back_col, _ = st.columns([1, 6])
        with back_col:
            if st.button("← Kembali", key="btn_back_history",
                         use_container_width=True, type="secondary",
                         help="Kembali ke daftar riwayat log"):
                st.session_state["history_detail_file"] = None
                st.session_state.pop(f"hchat_{selected}", None)
                st.rerun()

        st.markdown(f"""
        <div style="margin-bottom:20px;">
            <div style="font-size:11px;font-weight:700;color:#94a3b8;
                        letter-spacing:.1em;text-transform:uppercase;margin-bottom:4px;">
                Detail Analisis</div>
            <h1 style="font-size:24px;font-weight:800;color:#0f172a;margin:0;">
                {selected}</h1>
        </div>""", unsafe_allow_html=True)

        detail = get_analysis_detail_by_file(_e(), selected)
        if "error" in detail:
            st.error(f"Gagal memuat detail: {detail['error']}")
            return

        report  = get_analysis_report(_e(), selected)
        df_anom = detail["df_anom"]
        pct     = detail["anomaly"] / detail["total"] * 100 \
                  if detail["total"] > 0 else 0.0

        # Metrics
        d1, d2, d3 = st.columns(3)
        d1.metric("Total Request",      f"{detail['total']:,}")
        d2.metric("Anomali",            f"{detail['anomaly']:,}",
                  delta=f"{pct:.1f}%",
                  delta_color="inverse" if detail["anomaly"] > 0 else "normal")
        d3.metric("Normal",             f"{detail['normal']:,}")

        if not df_anom.empty and "severity" in df_anom.columns:
            vc = df_anom["severity"].value_counts()
            st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)
            sv1, sv2, sv3 = st.columns(3)
            sv1.metric("🔴 High",   f"{int(vc.get('High',   0)):,}")
            sv2.metric("🟡 Medium", f"{int(vc.get('Medium', 0)):,}")
            sv3.metric("🟢 Low",    f"{int(vc.get('Low',    0)):,}")

        st.markdown("<div style='height:20px'></div>", unsafe_allow_html=True)

        # Anomaly table
        if not df_anom.empty:
            SEV = {"High": "🔴 High", "Medium": "🟡 Medium", "Low": "🟢 Low"}
            ds  = df_anom.copy()
            ds["Tanggal"]     = pd.to_datetime(ds["waktu"]).dt.strftime("%d %b %H:%M")
            ds["IP Address"]  = ds["ip_address"]
            ds["Request URL"] = ds["request_url"]
            ds["Severity"]    = ds.get("severity", pd.Series()).map(
                lambda x: SEV.get(x, x))
            ds["Risk Score"]  = ds.get("risk_score",  pd.Series()).round(2)
            ds["Confidence"]  = ds.get("confidence",  pd.Series()).round(3)
            show_cols         = ["Tanggal", "IP Address", "Request URL",
                                 "Severity", "Risk Score", "Confidence"]
            st.dataframe(
                ds[[c for c in show_cols if c in ds.columns]],
                use_container_width=True, hide_index=True,
            )
            st.caption(f"{len(df_anom):,} anomali — {selected}")
        else:
            st.success("✅ Tidak ada anomali pada file ini.")

        # ── Chatbot
        st.markdown("<div style='height:24px'></div>", unsafe_allow_html=True)
        _chat_header()

        chat_key = f"hchat_{selected}"
        if chat_key not in st.session_state:
            db_hist = load_chat_history(_e(), selected)
            if db_hist:
                st.session_state[chat_key] = db_hist
            else:
                init_msg = (
                    report.ai_mitigation if report and report.ai_mitigation
                    else "Ringkasan AI belum tersedia. Silakan ajukan pertanyaan."
                )
                st.session_state[chat_key] = [
                    {"role": "assistant", "content": init_msg}
                ]
                save_chat_message(_e(), selected, "assistant", init_msg)

        clr_col, _ = st.columns([1, 5])
        with clr_col:
            if st.session_state.get("user_role", "user") == "admin":
                if st.button("🗑️ Hapus Riwayat Chat", key=f"clr_{selected}",
                             use_container_width=True):
                    clear_chat_history(_e(), selected)
                    st.session_state.pop(chat_key, None)
                    st.rerun()

        chat_box = st.container(height=340)
        with chat_box:
            for m in st.session_state[chat_key]:
                with st.chat_message(m["role"]):
                    st.markdown(m["content"])

        if st.session_state.get("user_role", "user") != "admin":
            st.info("🔒 Hanya admin yang dapat mengirim pesan ke chatbot.")
            return

        sev_ctx = ""
        if not df_anom.empty and "severity" in df_anom.columns:
            vc      = df_anom["severity"].value_counts()
            sev_ctx = (f"High: {int(vc.get('High',0))}, "
                       f"Medium: {int(vc.get('Medium',0))}, "
                       f"Low: {int(vc.get('Low',0))}")

        if prompt := st.chat_input("Tanya tentang hasil analisis...",
                                   key=f"chat_{selected}"):
            full_prompt = (
                f"Kamu adalah asisten keamanan siber SIRIUS untuk Politeknik Negeri Semarang.\n"
                f"Konteks file log \"{selected}\":\n"
                f"- Total: {detail['total']:,} | Anomali: {detail['anomaly']:,} ({pct:.1f}%)\n"
                f"- Severity: {sev_ctx}\n"
                f"- Max IF score: {detail['max_score']:.4f}\n\n"
                f"Jawab dalam Bahasa Indonesia, singkat dan teknis (maks 150 kata).\n\n"
                f"Pertanyaan: {prompt}"
            )
            save_chat_message(_e(), selected, "user", prompt)
            st.session_state[chat_key].append({"role": "user", "content": prompt})
            with st.spinner("Memproses..."):
                answer = _ai(full_prompt)
            save_chat_message(_e(), selected, "assistant", answer)
            st.session_state[chat_key].append({"role": "assistant", "content": answer})
            st.rerun()
        return

    # ── List view ─────────────────────────────────────────────────────────────
    st.markdown("""
    <div style="margin-bottom:28px;">
        <h1 style="font-size:34px;font-weight:900;color:#0f172a;margin:0 0 4px;
                   letter-spacing:-.02em;">Riwayat Log</h1>
        <p style="font-size:15px;font-weight:500;color:#64748b;margin:0;">
            Semua file log yang pernah dianalisis — klik <b>Detail</b> untuk hasil lengkap</p>
    </div>""", unsafe_allow_html=True)

    history = get_log_history_summary(_e(), 50)
    if history.empty:
        st.info("Belum ada riwayat. Mulai dengan upload file log di halaman Analisis.")
        return

    # Severity per file dari anomaly_logs
    def _sev_map() -> dict:
        try:
            with _e().connect() as conn:
                df = pd.read_sql(
                    text("SELECT source_filename, severity FROM public.anomaly_logs"),
                    conn,
                )
            if df.empty:
                return {}
            grp = df.groupby(["source_filename", "severity"]).size().unstack(fill_value=0)
            return {
                fn: {
                    "high"  : int(row.get("High",   0)),
                    "medium": int(row.get("Medium", 0)),
                    "low"   : int(row.get("Low",    0)),
                }
                for fn, row in grp.iterrows()
            }
        except Exception:
            return {}

    sv_map = _sev_map()

    st.markdown(
        f'<p style="font-size:10px;font-weight:700;color:#94a3b8;letter-spacing:.12em;'
        f'text-transform:uppercase;margin-bottom:14px;">'
        f'{len(history)} FILE LOG</p>',
        unsafe_allow_html=True,
    )

    for i, row in history.iterrows():
        waktu_str = (
            pd.to_datetime(row["waktu"]).strftime("%d %b %Y · %H:%M")
            if pd.notnull(row["waktu"]) else "–"
        )
        anom_val  = int(row["total_anomali"])
        fname     = row["nama_file"]
        sev       = sv_map.get(fname, {"high": 0, "medium": 0, "low": 0})

        border = ("#ef4444" if sev["high"]   > 0 else
                  "#f59e0b" if sev["medium"] > 0 else
                  "#22c55e" if anom_val       > 0 else "#e2e8f0")
        dot    = ("#dc2626" if sev["high"]   > 0 else
                  "#d97706" if sev["medium"] > 0 else
                  "#16a34a" if anom_val       > 0 else "#94a3b8")

        badges = []
        if sev["high"]   > 0:
            badges.append(
                f'<span style="background:#fef2f2;color:#dc2626;border:1px solid #fca5a5;'
                f'border-radius:99px;padding:2px 10px;font-size:11px;font-weight:700;">'
                f'🔴 {sev["high"]} High</span>'
            )
        if sev["medium"] > 0:
            badges.append(
                f'<span style="background:#fffbeb;color:#d97706;border:1px solid #fde68a;'
                f'border-radius:99px;padding:2px 10px;font-size:11px;font-weight:700;">'
                f'🟡 {sev["medium"]} Medium</span>'
            )
        if sev["low"]    > 0:
            badges.append(
                f'<span style="background:#f0fdf4;color:#16a34a;border:1px solid #86efac;'
                f'border-radius:99px;padding:2px 10px;font-size:11px;font-weight:700;">'
                f'🟢 {sev["low"]} Low</span>'
            )
        if not badges and anom_val == 0:
            badges.append(
                '<span style="background:#f1f5f9;color:#64748b;border:1px solid #e2e8f0;'
                'border-radius:99px;padding:2px 10px;font-size:11px;font-weight:700;">'
                '✅ Bersih</span>'
            )

        is_admin_view = st.session_state.get("user_role", "user") == "admin"
        if is_admin_view:
            info_col, btn_col, del_col = st.columns([6, 1, 1])
        else:
            info_col, btn_col = st.columns([6, 1])

        with info_col:
            st.markdown(f"""
            <div style="background:#fff;border:1px solid #e8ecf4;
                        border-left:4px solid {border};border-radius:14px;
                        padding:14px 20px;box-shadow:0 2px 8px rgba(0,0,0,.03);
                        display:flex;align-items:center;gap:16px;height:100%;">
                <div style="width:10px;height:10px;background:{dot};
                            border-radius:50%;flex-shrink:0;margin-top:2px;"></div>
                <div style="flex:1;min-width:0;">
                    <div style="display:flex;align-items:center;gap:10px;
                                margin-bottom:4px;flex-wrap:wrap;">
                        <span style="font-size:14px;font-weight:700;color:#0f172a;
                                     font-family:'JetBrains Mono',monospace;">
                            📄 {fname}</span>
                        <span style="font-size:11px;color:#94a3b8;">{waktu_str}</span>
                    </div>
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                        <span style="font-size:12px;color:#64748b;">
                            Anomali: <b style="color:#0f172a;">{anom_val:,}</b></span>
                        <span style="color:#cbd5e1;">|</span>
                        {" ".join(badges)}
                    </div>
                </div>
            </div>""", unsafe_allow_html=True)
        with btn_col:
            st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)
            if st.button("🔍 Detail", key=f"vd_{i}", use_container_width=True):
                st.session_state["history_detail_file"] = fname
                st.rerun()
        if is_admin_view:
            with del_col:
                st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)

                @st.dialog(f"Hapus Log")
                def _confirm_delete(filename: str):
                    st.markdown(f"""
                    <div style="text-align:center;padding:8px 0 16px;">
                        <div style="font-size:40px;margin-bottom:12px;">🗑️</div>
                        <p style="font-size:15px;font-weight:700;color:#0f172a;margin:0 0 6px;">
                            Hapus file log ini?</p>
                        <p style="font-size:13px;color:#64748b;margin:0 0 4px;">
                            <code style="background:#f1f5f9;padding:2px 8px;border-radius:6px;
                                         font-size:12px;color:#dc2626;">{filename}</code></p>
                        <p style="font-size:12px;color:#94a3b8;margin:12px 0 0;">
                            Semua data termasuk hasil deteksi dan riwayat chat akan
                            <b style="color:#dc2626;">dihapus permanen</b> dan tidak bisa dipulihkan.</p>
                    </div>
                    """, unsafe_allow_html=True)
                    c_batal, c_hapus = st.columns(2)
                    with c_batal:
                        if st.button("Batal", use_container_width=True, key=f"dlg_batal_{filename}"):
                            st.rerun()
                    with c_hapus:
                        if st.button("🗑️ Ya, Hapus", use_container_width=True,
                                     key=f"dlg_hapus_{filename}", type="primary"):
                            if delete_log_file(filename):
                                st.rerun()
                            else:
                                st.error("Gagal menghapus. Coba lagi.")

                if st.button("🗑️ Hapus", key=f"del_{i}", use_container_width=True,
                             help=f"Hapus semua data log '{fname}'"):
                    _confirm_delete(fname)
        st.markdown("<div style='height:6px'></div>", unsafe_allow_html=True)


def _chat_header() -> None:
    st.markdown("""
    <div style="background:linear-gradient(135deg,#1d4ed8,#3b82f6);
                border-radius:16px 16px 0 0;padding:14px 20px;
                display:flex;align-items:center;gap:10px;">
        <div style="width:36px;height:36px;background:rgba(255,255,255,.2);
                    border-radius:50%;display:flex;align-items:center;
                    justify-content:center;font-size:16px;">🛡️</div>
        <div>
            <div style="font-size:13px;font-weight:700;color:#fff;">SIRIUS Assistant</div>
            <div style="font-size:11px;color:rgba(255,255,255,.75);">
                Asisten keamanan siber berbasis AI</div>
        </div>
    </div>
    <div style="border:1px solid #e2e8f0;border-top:none;
                border-radius:0 0 16px 16px;background:#f8faff;
                padding:4px 0;margin-bottom:8px;"></div>
    """, unsafe_allow_html=True)


# ─── PAGE: ANALISIS ───────────────────────────────────────────────────────────

def page_analysis() -> None:
    is_admin = st.session_state.get("user_role", "user") == "admin"

    st.markdown("""
    <div style="margin-bottom:28px;">
        <h1 style="font-size:34px;font-weight:900;color:#0f172a;margin:0 0 4px;
                   letter-spacing:-.02em;">Analisis Log</h1>
        <p style="font-size:15px;font-weight:500;color:#64748b;margin:0;">
            Upload file log Nginx (.txt) untuk deteksi anomali dan klasifikasi severity</p>
    </div>""", unsafe_allow_html=True)

    if not is_admin:
        st.info("🔒 Hanya admin yang dapat mengupload dan menganalisis file log.")
        return

    _section_label("Upload File Log")
    uploaded = st.file_uploader(
        "Pilih file log (.txt)", type=["txt"],
        label_visibility="collapsed", key="uploader",
    )

    if not uploaded:
        st.markdown("""
        <div style="text-align:center;padding:48px 24px;color:#94a3b8;
                    background:#fff;border:1px solid #e8ecf4;
                    border-radius:18px;margin-top:8px;">
            <div style="font-size:44px;margin-bottom:14px;">📂</div>
            <p style="font-size:15px;font-weight:600;color:#64748b;margin:0 0 6px;">
                Belum ada file dipilih</p>
            <p style="font-size:13px;margin:0;">
                Drag &amp; drop atau klik area di atas untuk memilih file .txt</p>
        </div>""", unsafe_allow_html=True)
        return

    content   = uploaded.getvalue().decode("utf-8", errors="replace")
    file_name = uploaded.name

    # ── Cek apakah file sudah pernah dianalisis sebelumnya di database
    existing = get_analysis_report(_e(), file_name)
    if existing and st.session_state.get("analyzed_file") != file_name:
        st.markdown(f"""
        <div style="background:#fffbeb;border:1.5px solid #f59e0b;border-radius:16px;
                    padding:20px 24px;margin-top:8px;">
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;">
                <span style="font-size:20px;">⚠️</span>
                <span style="font-size:15px;font-weight:800;color:#92400e;">
                    File sudah pernah dianalisis</span>
            </div>
            <div style="font-size:13px;color:#78350f;line-height:1.6;">
                File <b>{file_name}</b> sudah tersimpan di riwayat log.<br>
                Silakan upload file log yang <b>berbeda</b> untuk dianalisis,
                atau lihat hasil sebelumnya di menu <b>Riwayat Log</b>.
            </div>
        </div>""", unsafe_allow_html=True)
        return
    if st.session_state.get("analyzed_file") != file_name:

        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

        prog_bar  = st.progress(0)
        prog_text = st.empty()

        def _update(pct: int, msg: str):
            prog_bar.progress(pct)
            filled = int(pct / 5)   # 0–20 blok
            empty  = 20 - filled
            bar_str = "█" * filled + "░" * empty
            prog_text.markdown(f"""
            <div style="background:#ffffff;border:1.5px solid #e2e8f0;
                        border-radius:14px;padding:16px 22px;
                        box-shadow:0 2px 10px rgba(0,0,0,.05);">
                <div style="display:flex;align-items:center;
                            justify-content:space-between;margin-bottom:10px;">
                    <span style="font-size:13px;font-weight:600;
                                 color:#1e293b;">{msg}</span>
                    <span style="font-size:18px;font-weight:800;color:#2563eb;
                                 font-family:'JetBrains Mono',monospace;">{pct}%</span>
                </div>
                <div style="font-family:'JetBrains Mono',monospace;font-size:12px;
                            color:#3b82f6;letter-spacing:.05em;background:#f8faff;
                            border-radius:6px;padding:6px 10px;">
                    [{bar_str}]
                </div>
            </div>""", unsafe_allow_html=True)

        _update(5,  "Membaca & parsing baris log...")
        time.sleep(0.3)
        _update(15, "Filter IP Cloudflare & private...")
        time.sleep(0.3)
        _update(30, "Ekstraksi fitur (20 fitur ML)...")
        time.sleep(0.3)
        _update(50, "Isolation Forest — mendeteksi anomali...")
        time.sleep(0.3)
        _update(65, "Random Forest — klasifikasi severity...")

        ml_result = run_ml_pipeline(content, file_name, _e())

        if "error" in ml_result:
            prog_bar.empty()
            prog_text.empty()
            st.error(f"❌ Pipeline gagal: {ml_result['error']}")
            return

        _update(80, "Menyimpan hasil ke database...")
        time.sleep(0.3)
        _update(90, "AI sedang menyusun rekomendasi mitigasi...")

        top_threats_limited = ml_result["top_threats"][:5]
        threats_str = (
            "\n".join(f"- {t}" for t in top_threats_limited)
            or "- Pola statistik IF"
        )
        auto_prompt = f"""
Kamu adalah analis keamanan siber profesional untuk Politeknik Negeri Semarang.

Hasil deteksi SIRIUS IDS pada file log "{file_name}":
- Total request  : {ml_result['total']:,}
- Normal         : {ml_result['normal']:,}
- Anomali        : {ml_result['anomaly']:,} ({ml_result['pct_anomaly']:.1f}%)
- High severity  : {ml_result['high']}
- Medium severity: {ml_result['medium']}
- Low severity   : {ml_result['low']}

Top threat indicators:
{threats_str}

Berikan laporan dalam Bahasa Indonesia dengan format:

## 🔍 Ringkasan Ancaman
(2-3 kalimat)

## ⚠️ Tingkat Risiko
(Rendah / Sedang / Tinggi + alasan singkat)

## 🛡️ Langkah Mitigasi
(3-5 poin konkret)

## 📋 Rekomendasi Tambahan
(1-2 saran jangka panjang)

Gunakan bahasa teknis namun mudah dipahami administrator kampus.
        """.strip()

        mitigation = _ai(auto_prompt)
        save_analysis_report(_e(), file_name, ml_result, mitigation)

        _update(100, "Analisis selesai! Memuat hasil...")
        time.sleep(0.6)

        prog_bar.empty()
        prog_text.empty()

        _is_ai_error = mitigation.startswith("⚠️")

        st.session_state.analyzed_file       = file_name
        st.session_state.analyzed_result     = ml_result
        st.session_state.analyzed_mitigation = mitigation
        st.session_state.ai_error            = _is_ai_error
        st.session_state.chat_messages       = [
            {"role": "assistant", "content": mitigation}
        ]
        st.rerun()

    ml_result = st.session_state.analyzed_result
    is_attack = ml_result["anomaly"] > 0

    bg = "#fef2f2" if is_attack else "#f0fdf4"
    bd = "#fca5a5" if is_attack else "#86efac"
    tx = "#dc2626" if is_attack else "#16a34a"
    ic = "🚨" if is_attack else "✅"
    lb = "Anomali Terdeteksi" if is_attack else "Traffic Normal — Tidak Ada Ancaman"

    # ── Status banner full width
    st.markdown(f"""
    <div style="background:{bg};border:1.5px solid {bd};border-radius:16px;
                padding:18px 24px;margin-bottom:20px;
                display:flex;align-items:center;gap:16px;">
        <div style="font-size:28px;">{ic}</div>
        <div>
            <div style="font-size:11px;font-weight:700;color:{tx};
                        letter-spacing:.08em;text-transform:uppercase;
                        margin-bottom:2px;">{lb}</div>
            <div style="font-size:20px;font-weight:800;color:#0f172a;
                        font-family:'JetBrains Mono',monospace;">
                {ml_result['anomaly']:,} / {ml_result['total']:,} request
                <span style="font-size:13px;font-weight:500;color:#64748b;
                             font-family:'Plus Jakarta Sans',sans-serif;">
                    &nbsp;·&nbsp; {ml_result['pct_anomaly']:.1f}% anomali
                    &nbsp;·&nbsp; {file_name}</span>
            </div>
        </div>
    </div>""", unsafe_allow_html=True)

    # ── Metrics row — 5 kolom tanpa avg score
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Total Request", f"{ml_result['total']:,}")
    m2.metric("Anomali",       f"{ml_result['anomaly']:,}",
              delta=f"{ml_result['pct_anomaly']:.1f}%",
              delta_color="inverse" if is_attack else "normal")
    m3.metric("🔴 High",   f"{ml_result['high']:,}")
    m4.metric("🟡 Medium", f"{ml_result['medium']:,}")
    m5.metric("🟢 Low",    f"{ml_result['low']:,}")

    st.markdown("<div style='height:24px'></div>", unsafe_allow_html=True)

    col_log, col_chat = st.columns([1, 1], gap="large")

    # ── Kolom kiri: Threat Indicators + Pratinjau
    with col_log:
        if ml_result["top_threats"]:
            _section_label("Top Threat Indicators")
            for t in ml_result["top_threats"]:
                st.markdown(
                    f'<div style="background:#fff5f5;border:1px solid #fca5a5;'
                    f'border-radius:8px;padding:9px 14px;margin-bottom:6px;'
                    f'font-size:12px;color:#dc2626;font-weight:500;">⚠ {t}</div>',
                    unsafe_allow_html=True,
                )
        else:
            st.markdown("""
            <div style="background:#f0fdf4;border:1px solid #86efac;border-radius:12px;
                        padding:16px 20px;text-align:center;color:#16a34a;font-weight:600;">
                ✅ Tidak ada ancaman terdeteksi</div>
            """, unsafe_allow_html=True)

        st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)
        _section_label("Pratinjau Log")
        st.code(content[:2000], language="text")

    # ── Kolom kanan: SIRIUS Assistant chatbot
    with col_chat:
        _chat_header()

        if st.session_state.get("ai_error"):
            st.warning(
                "⚠️ Rekomendasi AI gagal dimuat karena server Gemini sedang sibuk. "
                "Klik **Coba Lagi** untuk generate ulang.",
                icon="🔄",
            )
            if st.button("🔄 Coba Lagi — Generate Rekomendasi AI",
                         use_container_width=True, key="retry_ai"):
                ml_res        = st.session_state.analyzed_result
                threats_retry = ml_res["top_threats"][:8]
                threats_str_r = (
                    "\n".join(f"- {t}" for t in threats_retry)
                    or "- Pola statistik IF"
                )
                retry_prompt = f"""
Kamu adalah analis keamanan siber profesional untuk Politeknik Negeri Semarang.

Hasil deteksi SIRIUS IDS pada file log "{file_name}":
- Total request  : {ml_res['total']:,}
- Normal         : {ml_res['normal']:,}
- Anomali        : {ml_res['anomaly']:,} ({ml_res['pct_anomaly']:.1f}%)
- High severity  : {ml_res['high']}
- Medium severity: {ml_res['medium']}
- Low severity   : {ml_res['low']}

Top threat indicators:
{threats_str_r}

Berikan laporan dalam Bahasa Indonesia dengan format:

## 🔍 Ringkasan Ancaman
(2-3 kalimat)

## ⚠️ Tingkat Risiko
(Rendah / Sedang / Tinggi + alasan singkat)

## 🛡️ Langkah Mitigasi
(3-5 poin konkret)

## 📋 Rekomendasi Tambahan
(1-2 saran jangka panjang)

Gunakan bahasa teknis namun mudah dipahami administrator kampus.
                """.strip()
                with st.spinner("🤖 Menghubungi Gemini AI..."):
                    new_mitigation = _ai(retry_prompt)
                _is_err = new_mitigation.startswith("⚠️")
                save_analysis_report(_e(), file_name, ml_res, new_mitigation)
                st.session_state.analyzed_mitigation = new_mitigation
                st.session_state.ai_error            = _is_err
                st.session_state.chat_messages       = [
                    {"role": "assistant", "content": new_mitigation}
                ]
                st.rerun()

        chat_box = st.container(height=460)
        with chat_box:
            for m in st.session_state.get("chat_messages", []):
                with st.chat_message(m["role"]):
                    st.markdown(m["content"])

        if prompt := st.chat_input(
            "Tanya lebih lanjut tentang hasil deteksi...", key="chat_input"
        ):
            ctx_prompt = (
                f"Konteks: SIRIUS IDS mendeteksi {ml_result['anomaly']} anomali "
                f"dari {ml_result['total']} request pada file \"{file_name}\". "
                f"High: {ml_result['high']}, Medium: {ml_result['medium']}, "
                f"Low: {ml_result['low']}. "
                f"Top threats: {', '.join(ml_result['top_threats'][:3])}.\n"
                f"Kamu adalah asisten keamanan siber SIRIUS. "
                f"Jawab dalam Bahasa Indonesia, singkat dan teknis.\n\n"
                f"Pertanyaan: {prompt}"
            )
            st.session_state.chat_messages.append({"role": "user", "content": prompt})
            with st.spinner("Memproses..."):
                answer = _ai(ctx_prompt)
            st.session_state.chat_messages.append({"role": "assistant", "content": answer})
            st.rerun()


# ─── PAGE: KELOLA USER (ADMIN ONLY) ───────────────────────────────────────────

def page_user_management() -> None:
    # Guard: hanya admin yang bisa akses
    if st.session_state.get("user_role", "user") != "admin":
        st.error("⛔ Akses ditolak. Halaman ini hanya untuk administrator.")
        return

    st.markdown("""
    <style>
    small.st-emotion-cache-wy7pme,
    [data-testid="InputInstructions"],
    .st-emotion-cache-wy7pme,
    .stTextInput small{display:none!important;visibility:hidden!important;}
    </style>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div style="margin-bottom:28px;">
        <h1 style="font-size:34px;font-weight:900;color:#0f172a;margin:0 0 4px;
                   letter-spacing:-.02em;">Kelola User</h1>
        <p style="font-size:15px;font-weight:500;color:#64748b;margin:0;">
            Tambah, hapus, atau reset password akun pengguna SIRIUS</p>
    </div>""", unsafe_allow_html=True)

    # ── Daftar user (full width)
    st.markdown("""
    <p style="font-size:11px;font-weight:700;color:#94a3b8;letter-spacing:.1em;
              text-transform:uppercase;margin:0 0 12px;">👥 Daftar User</p>
    """, unsafe_allow_html=True)

    users = get_all_users()
    current_username = st.session_state.get("username")

    if not users:
        st.info("Belum ada user.")
    else:
        st.markdown("""
        <div style="display:grid;grid-template-columns:2.5fr 1.5fr 1fr 1fr 1fr 0.6fr;
                    background:#f8faff;border:1px solid #e8ecf4;
                    border-radius:12px 12px 0 0;padding:10px 18px;gap:8px;">
            <span style="font-size:10px;font-weight:700;color:#94a3b8;letter-spacing:.1em;text-transform:uppercase;">Nama</span>
            <span style="font-size:10px;font-weight:700;color:#94a3b8;letter-spacing:.1em;text-transform:uppercase;">Username</span>
            <span style="font-size:10px;font-weight:700;color:#94a3b8;letter-spacing:.1em;text-transform:uppercase;">Role</span>
            <span style="font-size:10px;font-weight:700;color:#94a3b8;letter-spacing:.1em;text-transform:uppercase;">Dibuat</span>
            <span style="font-size:10px;font-weight:700;color:#94a3b8;letter-spacing:.1em;text-transform:uppercase;text-align:center;">Ubah Role</span>
            <span style="font-size:10px;font-weight:700;color:#94a3b8;letter-spacing:.1em;text-transform:uppercase;text-align:center;">Hapus</span>
        </div>""", unsafe_allow_html=True)

        for u in users:
            is_self  = (u.username == current_username)
            role_badge = (
                "<span style='background:#eff6ff;color:#2563eb;border:1px solid #bfdbfe;"
                "border-radius:99px;padding:2px 10px;font-size:11px;font-weight:700;'>Admin</span>"
                if u.role == "admin" else
                "<span style='background:#f1f5f9;color:#64748b;border:1px solid #e2e8f0;"
                "border-radius:99px;padding:2px 10px;font-size:11px;font-weight:600;'>User</span>"
            )
            created  = u.created_at.strftime("%d %b %Y") if u.created_at else "-"
            self_tag = " <span style='font-size:10px;color:#94a3b8;'>(kamu)</span>" if is_self else ""

            col_info, col_role, col_del = st.columns([7, 1, 0.7])
            with col_info:
                st.markdown(f"""
                <div style="display:grid;grid-template-columns:2.5fr 1.5fr 1fr 1fr;
                            background:#ffffff;border-left:1px solid #e8ecf4;
                            border-right:none;border-bottom:1px solid #f1f5f9;
                            padding:12px 18px;align-items:center;gap:8px;min-height:50px;">
                    <span style="font-size:13px;font-weight:600;color:#0f172a;">
                        {u.full_name or '-'}{self_tag}</span>
                    <span style="font-size:12px;color:#475569;font-family:'JetBrains Mono',monospace;">
                        @{u.username}</span>
                    <span>{role_badge}</span>
                    <span style="font-size:12px;color:#94a3b8;">{created}</span>
                </div>""", unsafe_allow_html=True)

            with col_role:
                if not is_self:
                    label = "→ User" if u.role == "admin" else "→ Admin"
                    if st.button(label, key=f"role_{u.id}", use_container_width=True,
                                 help=f"Ubah role @{u.username}"):
                        new_role = "user" if u.role == "admin" else "admin"
                        if update_user_role(u.id, new_role):
                            st.success(f"Role @{u.username} → {new_role}.")
                            st.rerun()
                        else:
                            st.error("Gagal mengubah role.")
                else:
                    st.markdown("<div style='height:38px'></div>", unsafe_allow_html=True)

            with col_del:
                if not is_self:
                    if st.button("🗑️", key=f"del_{u.id}", use_container_width=True,
                                 help=f"Hapus @{u.username}"):
                        if delete_user(u.id):
                            st.success(f"@{u.username} dihapus.")
                            st.rerun()
                        else:
                            st.error("Gagal menghapus.")
                else:
                    st.markdown("<div style='height:38px'></div>", unsafe_allow_html=True)

        st.markdown(
            '<div style="border:1px solid #e8ecf4;border-top:none;'
            'border-radius:0 0 12px 12px;height:4px;background:#f8faff;"></div>',
            unsafe_allow_html=True,
        )

    # ── Form tambah user & reset password (berdampingan di bawah)
    st.markdown("<div style='height:32px'></div>", unsafe_allow_html=True)
    col_add, col_reset = st.columns(2, gap="large")

    with col_add:
        st.markdown("""
        <p style="font-size:11px;font-weight:700;color:#94a3b8;letter-spacing:.1em;
                  text-transform:uppercase;margin:0 0 12px;">➕ Tambah User Baru</p>
        """, unsafe_allow_html=True)
        with st.form("form_add_user", clear_on_submit=True):
            new_fn   = st.text_input("Nama Lengkap", placeholder="Nama lengkap")
            new_un   = st.text_input("Username",      placeholder="Username unik")
            new_pw   = st.text_input("Password",      type="password", placeholder="Password")
            st.markdown("""
            <div style="background:#f8faff;border:1px solid #e8ecf4;border-radius:8px;
                        padding:10px 14px;margin-top:-8px;margin-bottom:8px;">
                <p style="font-size:11px;font-weight:700;color:#64748b;margin:0 0 6px;">
                    Ketentuan password:</p>
                <p style="font-size:11px;color:#94a3b8;margin:0;line-height:1.8;">
                    ✅ Minimal 8 karakter<br>
                    ✅ Huruf kapital (A-Z)<br>
                    ✅ Huruf kecil (a-z)<br>
                    ✅ Angka (0-9)<br>
                    ✅ Karakter spesial (!@#$%^&* dll)
                </p>
            </div>""", unsafe_allow_html=True)
            st.markdown("<div style='height:4px'></div>", unsafe_allow_html=True)
            if st.form_submit_button("Tambah User", use_container_width=True):
                if new_fn and new_un and new_pw:
                    valid, msg_pw = validate_password(new_pw)
                    if not valid:
                        st.error(f"❌ {msg_pw}")
                    else:
                        ok, msg = create_user(new_un, new_pw, new_fn, new_role)
                        if ok:
                            st.success(f"✅ User **{new_un}** berhasil ditambahkan.")
                            st.rerun()
                        else:
                            st.error(f"❌ {msg}")
                else:
                    st.error("Semua kolom wajib diisi.")

    with col_reset:
        st.markdown("""
        <p style="font-size:11px;font-weight:700;color:#94a3b8;letter-spacing:.1em;
                  text-transform:uppercase;margin:0 0 12px;">🔑 Reset Password</p>
        """, unsafe_allow_html=True)
        users = get_all_users()
        user_options = {f"{u.full_name} (@{u.username})": u.id for u in users
                        if u.username != st.session_state.get("username")}
        with st.form("form_reset_pw", clear_on_submit=True):
            selected_user = st.selectbox("Pilih User", list(user_options.keys()) if user_options else ["(tidak ada user lain)"])
            reset_pw = st.text_input("Password Baru", type="password", placeholder="Password baru")
            st.markdown("""
            <div style="background:#f8faff;border:1px solid #e8ecf4;border-radius:8px;
                        padding:10px 14px;margin-top:-8px;margin-bottom:8px;">
                <p style="font-size:11px;font-weight:700;color:#64748b;margin:0 0 6px;">
                    Ketentuan password:</p>
                <p style="font-size:11px;color:#94a3b8;margin:0;line-height:1.8;">
                    ✅ Minimal 8 karakter &nbsp;·&nbsp;
                    ✅ Huruf kapital &nbsp;·&nbsp;
                    ✅ Huruf kecil &nbsp;·&nbsp;
                    ✅ Angka &nbsp;·&nbsp;
                    ✅ Karakter spesial
                </p>
            </div>""", unsafe_allow_html=True)
            if st.form_submit_button("Reset Password", use_container_width=True):
                if selected_user in user_options and reset_pw:
                    valid, msg_pw = validate_password(reset_pw)
                    if not valid:
                        st.error(f"❌ {msg_pw}")
                    elif update_user_password(user_options[selected_user], reset_pw):
                        st.success("✅ Password berhasil direset.")
                    else:
                        st.error("❌ Gagal mereset password.")
                else:
                    st.error("Pilih user dan isi password baru.")


# ─── MAIN ─────────────────────────────────────────────────────────────────────

st.set_page_config(
    page_title            = "SIRIUS · Polines",
    page_icon             = "🛡️",
    layout                = "wide",
    initial_sidebar_state = "expanded",
)

init_db()
apply_styles()

# ── Persist login session via query params ─────────────────────────────────────
# Streamlit resets session_state on hard refresh, so we use query_params
# as a lightweight, server-side-safe persistence layer.
def _restore_session() -> None:
    """Re-hydrate session_state from query_params after a refresh."""
    params = st.query_params
    if "user" in params and not st.session_state.get("logged_in"):
        username = params["user"]
        try:
            with get_engine().connect() as conn:
                row = conn.execute(
                    text("SELECT id, username, full_name, role FROM public.users "
                         "WHERE username = :u"),
                    {"u": username},
                ).fetchone()
            if row:
                st.session_state.logged_in      = True
                st.session_state.username       = row.username
                st.session_state.user_full_name = row.full_name or row.username
                st.session_state.user_role      = row.role or "user"
                st.session_state.view           = params.get("view", "dashboard")
        except Exception:
            pass

_restore_session()

_DEFAULTS: dict = {
    "logged_in"           : False,
    "user_full_name"      : "",
    "user_role"           : "user",
    "view"                : "dashboard",
    "chat_messages"       : [],
    "analyzed_file"       : None,
    "analyzed_result"     : None,
    "analyzed_mitigation" : None,
    "history_detail_file" : None,
}
for k, v in _DEFAULTS.items():
    if k not in st.session_state:
        st.session_state[k] = v

if not st.session_state.logged_in:
    page_login()
else:
    # Keep query_params in sync so refresh restores the session
    st.query_params["user"] = st.session_state.get("username", st.session_state.user_full_name)
    st.query_params["view"] = st.session_state.view
    render_sidebar()
    v = st.session_state.view
    if   v == "dashboard"       : page_dashboard()
    elif v == "statistics"      : page_statistics()
    elif v == "history"         : page_history()
    elif v == "analysis"        : page_analysis()
    elif v == "user_management" : page_user_management()
