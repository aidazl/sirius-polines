# 🛡️ SIRIUS IDS
**Sistem Deteksi Intrusi Berbasis Machine Learning**
Politeknik Negeri Semarang

---

## Daftar Isi

1. [Pendahuluan](#1-pendahuluan)
2. [Arsitektur Sistem](#2-arsitektur-sistem)
3. [Struktur Folder](#3-struktur-folder)
4. [Pipeline Machine Learning](#4-pipeline-machine-learning)
5. [Fitur Aplikasi](#5-fitur-aplikasi)
6. [Skema Database](#6-skema-database)
7. [Parameter Model](#7-parameter-model)
8. [Keamanan & Autentikasi](#8-keamanan--autentikasi)
9. [Setup VPS (Ubuntu)](#9-setup-vps-ubuntu)
10. [Konfigurasi `.env`](#10-konfigurasi-env)
11. [Menjalankan Aplikasi](#11-menjalankan-aplikasi)
12. [Dependensi](#12-dependensi)

---

## 1. Pendahuluan

SIRIUS IDS adalah sistem deteksi intrusi berbasis web yang menganalisis file log Nginx secara otomatis menggunakan dua model machine learning secara bertahap: **Isolation Forest** untuk deteksi anomali dan **Random Forest** (dilatih dari dataset Unila WAF) untuk klasifikasi tingkat keparahan. Hasil analisis divisualisasikan melalui dashboard Streamlit dan dilengkapi asisten AI berbasis Gemini untuk rekomendasi mitigasi.

**Kemampuan utama:**
- Parsing log Nginx format Combined secara otomatis
- Filter IP Cloudflare dan private secara otomatis
- Rekayasa fitur 20 dimensi berbasis karakteristik URL, user agent, pola IP, dan waktu
- Deteksi anomali dua tahap: Isolation Forest → Random Forest
- Klasifikasi severity: Low / Medium / High beserta risk score 0–10
- Identifikasi threat indicators spesifik per request
- Rekomendasi mitigasi otomatis via Google Gemini AI
- Riwayat analisis per file, chatbot kontekstual, dan manajemen pengguna berbasis peran

---

## 2. Arsitektur Sistem

```
Browser (Streamlit)
        │
        ▼
┌───────────────────────┐
│      app.py           │  ← Entry point: UI, auth, routing halaman
│  (Streamlit Frontend) │
└──────────┬────────────┘
           │  memanggil
           ▼
┌───────────────────────┐
│    ml_pipeline.py     │  ← Seluruh logika ML & DB
│  (Core ML + DB Layer) │
└──────────┬────────────┘
           │
     ┌─────┴──────┐
     ▼            ▼
PostgreSQL     Model .pkl
(db_sirius)   (model/)
```

### Alur Pipeline

```
Upload log.txt
      │
      ▼
Parse Nginx Combined Log
      │
      ▼
Filter IP Cloudflare & Private
      │
      ▼
Feature Engineering (20 fitur, di memori)
      │
      ▼
Isolation Forest ──► Normal / Anomali
      │
      └── (hanya anomali)
               │
               ▼
      Random Forest (trained Unila WAF)
               │
               ▼
      Low / Medium / High + Risk Score + Threat Indicators
               │
               ▼
      Simpan ke PostgreSQL
               │
               ▼
      Rekomendasi Mitigasi (Gemini AI)
```

---

## 3. Struktur Folder

```
sirius/
├── app.py                    ← Entry point Streamlit (UI, auth, halaman)
├── ml_pipeline.py            ← Pipeline ML (parser, IF, RF, DB, chatbot)
├── model/
│   ├── isolation_forest.pkl  ← Model Isolation Forest terlatih
│   ├── random_forest_unila.pkl ← Model Random Forest (Unila WAF dataset)
│   ├── scaler.pkl            ← StandardScaler untuk normalisasi fitur IF
│   ├── features_if.pkl       ← Daftar 20 nama fitur Isolation Forest
│   └── features_unila.pkl    ← Daftar 10 nama fitur Random Forest
├── assets/
│   └── logopolines.png       ← Logo Politeknik Negeri Semarang
├── .env                      ← Kredensial DB & API key (tidak di-commit)
├── .env.example              ← Template konfigurasi
├── .gitignore
├── requirements.txt
└── README.md
```

> **Catatan:** Folder `model/` beserta seluruh file `.pkl` harus ada sebelum aplikasi dijalankan. File model tidak disertakan di repositori dan harus disalin secara manual dari hasil proses training.

---

## 4. Pipeline Machine Learning

### 4.1 Parsing Log

`parse_nginx_log()` membaca string log Nginx format **Combined Log** dengan regex:

```
<ip> - - [<timestamp>] "<method> <url> <protocol>" <status> <size> "<referer>" "<ua>"
```

Kolom hasil: `ip_address`, `timestamp`, `request_method`, `request_url`, `protocol`, `status_code`, `response_size`, `referer`, `user_agent`.

### 4.2 Filter IP

`filter_non_real_ip()` membuang baris dengan IP yang termasuk:
- **Cloudflare** (15 range IPv4, mis. `173.245.48.0/20`, `104.16.0.0/13`)
- **Private/loopback** (RFC 1918)

Hanya IP publik asli yang diteruskan ke tahap berikutnya.

### 4.3 Rekayasa Fitur

`feature_engineering()` mengekstrak **20 fitur** sepenuhnya di memori (tidak disimpan ke DB):

| Kategori | Fitur |
|---|---|
| **URL** | `url_length`, `url_depth`, `has_php_ext`, `has_query_param`, `is_suspicious_url` |
| **User Agent** | `is_scanner_ua`, `is_empty_ua`, `is_mobile_ua`, `is_old_browser` |
| **Request** | `is_post`, `is_error`, `is_connect`, `is_http1` |
| **Waktu** | `hour` |
| **Agregat per IP** | `ip_request_count`, `error_rate_per_ip`, `unique_url_count`, `request_interval`, `is_scan_pattern` |
| **Status/Ukuran** | `status_code`, `response_size` |

**Deteksi pola berbahaya:**
- URL mencurigakan: path traversal, SQL injection, XSS, shell backdoor, `wp-admin`, `.env`, `.git`, `log4shell` (`${jndi`)
- Scanner/bot UA: `python-requests`, `nikto`, `sqlmap`, `nmap`, `nuclei`, `masscan`, dll.
- Browser lawas: Firefox <60, Chrome <80, MSIE

**Pola scanning IP** (`is_scan_pattern = 1`) ditandai bila:
- `ip_request_count > 20` AND
- `unique_url_count > 10` AND
- `error_rate_per_ip > 0.3`

### 4.4 Isolation Forest

`run_isolation_forest()` menggunakan model terlatih untuk memisahkan trafik normal dari anomali. Fitur dinormalisasi dengan `scaler.pkl` sebelum prediksi.

Output kolom tambahan:
- `iso_label`: `1` (Normal) atau `-1` (Anomali)
- `iso_score`: decision function score (semakin negatif = semakin anomali)
- `iso_status`: `"Normal"` atau `"Anomali"`

### 4.5 Random Forest

`run_random_forest()` hanya dijalankan pada baris yang dilabeli anomali oleh IF. Model menggunakan **10 fitur** subset:

`url_length`, `url_depth`, `has_php_ext`, `is_suspicious_url`, `is_scanner_ua`, `is_empty_ua`, `is_mobile_ua`, `is_post`, `is_foreign`, `is_http1`

**Penentuan severity:**
- Jika `confidence < 0.55` → `Low`
- Jika `confidence ≥ 0.55` dan `pred == 0` → `High`
- Jika `confidence ≥ 0.55` dan `pred != 0` → `Medium`

**Perhitungan risk score (0–10):**
```
base      = High:8 | Medium:5 | Low:2
conf_bon  = confidence × 1.5         (maks +1.5)
iso_bon   = max(0, -iso_score × 5)   (maks +0.5)
risk_score = min(10, base + conf_bon + iso_bon)
```

### 4.6 Threat Indicators

`build_threat_indicators()` menghasilkan label ancaman spesifik per baris anomali:

| Kondisi | Label |
|---|---|
| URL cocok pola berbahaya | `Suspicious URL pattern` |
| UA cocok pola scanner | `Scanner/bot user agent` |
| UA kosong/null | `Empty user agent` |
| Browser lawas | `Outdated browser UA` |
| Metode CONNECT | `CONNECT proxy tunneling` |
| `is_scan_pattern == 1` | `IP scan pattern` |
| `error_rate_per_ip > 0.5` | `High error rate (xx%)` |
| `ip_request_count > 100` | `High request count (N)` |
| PHP extension + severity tinggi | `PHP file probe` |
| IP bukan Indonesia | `Foreign IP` |
| Tidak ada indikator lain | `Statistical anomaly (IF)` |

---

## 5. Fitur Aplikasi

Aplikasi terdiri dari 5 halaman dengan kontrol akses berbasis peran (`admin` / `user`):

### 🏠 Dashboard
- Ringkasan total request, jumlah anomali, trafik normal, security rate
- Breakdown severity: High / Medium / Low
- Tabel Top 10 IP penyerang dari seluruh riwayat analisis

### 📊 Statistik & Grafik
- Tabel distribusi label deteksi (Normal/Anomali) beserta persentase
- Bar chart dan pie chart distribusi trafik
- Bar chart distribusi severity anomali
- Histogram distribusi anomaly score (Normal vs Anomali)
- Bar chart horizontal Top Threat Indicators

### 📋 Riwayat Log
- Daftar seluruh file log yang pernah dianalisis beserta ringkasan
- Detail per file: metrik, tabel anomali, pratinjau log, dan riwayat chat AI
- Opsi hapus data per file dari seluruh tabel database

### 🔍 Analisis Log *(Admin only)*
- Upload file log `.txt`
- Progress bar bertahap selama pipeline berjalan
- Banner status (anomali terdeteksi / trafik normal)
- Metrik: Total Request, Anomali, High, Medium, Low
- Panel Top Threat Indicators + pratinjau isi log
- Chatbot SIRIUS Assistant (Gemini) dengan rekomendasi mitigasi otomatis dan sesi tanya-jawab lanjutan
- Retry otomatis jika Gemini API gagal (503)

### 👥 Kelola User *(Admin only)*
- Tambah, ubah, hapus akun pengguna
- Reset kata sandi
- Penetapan peran: `admin` atau `user`

### 🔐 Autentikasi
- Login dengan CAPTCHA aritmatika (rate-limiting lokal)
- Sesi disimpan via Streamlit session state + query params
- Logout membersihkan seluruh session state

---

## 6. Skema Database

Database: **PostgreSQL** (`db_sirius`), schema `public`.

| Tabel | Isi |
|---|---|
| `raw_logs` | Semua baris log hasil parse (sebelum filtering) |
| `detection_results` | Semua baris setelah filter + hasil Isolation Forest |
| `anomaly_logs` | Hanya anomali + hasil Random Forest (severity, risk_score, threat_indicators) |
| `analysis_reports` | Ringkasan per file: total, anomali, avg score, rekomendasi AI |
| `chat_history` | Riwayat chat Gemini per file log |
| `users` | Akun autentikasi (username, password plain, full_name, role) |

### DDL Utama

**`raw_logs`**
```sql
CREATE TABLE IF NOT EXISTS public.raw_logs (
    id              SERIAL PRIMARY KEY,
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
);
```

**`detection_results`**
```sql
CREATE TABLE IF NOT EXISTS public.detection_results (
    id              SERIAL PRIMARY KEY,
    source_filename TEXT,
    ip_address      VARCHAR(50),
    timestamp       TIMESTAMP,
    request_url     TEXT,
    user_agent      TEXT,
    prediction      SMALLINT,      -- 1: Normal, -1: Anomali
    anomaly_score   FLOAT,
    label           VARCHAR(20),   -- 'Normal' / 'Anomali'
    detected_at     TIMESTAMP DEFAULT NOW()
);
```

**`anomaly_logs`**
```sql
CREATE TABLE IF NOT EXISTS public.anomaly_logs (
    id                SERIAL PRIMARY KEY,
    source_filename   TEXT,
    ip_address        VARCHAR(50),
    timestamp         TIMESTAMP,
    request_url       TEXT,
    user_agent        TEXT,
    iso_score         FLOAT,
    severity          VARCHAR(10),   -- 'Low' / 'Medium' / 'High'
    confidence        FLOAT,
    risk_score        FLOAT,         -- 0.0 – 10.0
    threat_indicators TEXT,
    detected_at       TIMESTAMP DEFAULT NOW()
);
```

**`analysis_reports`**
```sql
CREATE TABLE IF NOT EXISTS public.analysis_reports (
    id                SERIAL PRIMARY KEY,
    source_filename   TEXT UNIQUE,
    total_request     INTEGER DEFAULT 0,
    total_anomaly     INTEGER DEFAULT 0,
    total_normal      INTEGER DEFAULT 0,
    avg_anomaly_score FLOAT   DEFAULT 0,
    max_anomaly_score FLOAT   DEFAULT 0,
    ai_mitigation     TEXT,
    analyzed_at       TIMESTAMP DEFAULT NOW()
);
```

**Index yang dibuat otomatis:**
```sql
CREATE INDEX idx_det_fn    ON public.detection_results(source_filename);
CREATE INDEX idx_det_pred  ON public.detection_results(prediction);
CREATE INDEX idx_anom_fn   ON public.anomaly_logs(source_filename);
CREATE INDEX idx_anom_sev  ON public.anomaly_logs(severity);
CREATE INDEX idx_anom_risk ON public.anomaly_logs(risk_score DESC);
CREATE INDEX idx_chat_fn   ON public.chat_history(source_filename);
```

> Seluruh tabel dan index dibuat otomatis saat pertama kali aplikasi dijalankan (`init_db()`).

---

## 7. Parameter Model

| Model | Parameter |
|---|---|
| Isolation Forest | `n_estimators=200`, `max_features=0.8`, `contamination=0.03` |
| Random Forest | `n_estimators=100`, `max_depth=20`, `class_weight=balanced` |
| Confidence threshold | `0.55` |
| Fitur IF | 20 fitur |
| Fitur RF | 10 fitur (`url_length`, `url_depth`, `has_php_ext`, `is_suspicious_url`, `is_scanner_ua`, `is_empty_ua`, `is_mobile_ua`, `is_post`, `is_foreign`, `is_http1`) |

**Risk score baseline per severity:**

| Severity | Base | Maks (dengan bonus) |
|---|---|---|
| High | 8.0 | 10.0 |
| Medium | 5.0 | 7.0 |
| Low | 2.0 | 4.0 |

---

## 8. Keamanan & Autentikasi

### Autentikasi
- Login via form dengan **CAPTCHA aritmatika** untuk mencegah brute force sederhana
- Sesi disimpan di `st.session_state` dan disinkronkan ke query params browser
- Logout menghapus seluruh session state dan query params

### Kontrol Akses Berbasis Peran

| Fitur | User | Admin |
|---|---|---|
| Dashboard | ✅ | ✅ |
| Statistik & Grafik | ✅ | ✅ |
| Riwayat Log | ✅ | ✅ |
| Upload & Analisis Log | ❌ | ✅ |
| Kelola User | ❌ | ✅ |
| Hapus data file | ❌ | ✅ |

### Catatan Keamanan
> ⚠️ Saat ini kata sandi disimpan dalam bentuk **plain text** di tabel `users`. Untuk deployment produksi, implementasikan hashing (bcrypt/Argon2) sebelum go-live.

---

## 9. Setup VPS (Ubuntu)

```bash
# 1. Install dependencies
sudo apt update && sudo apt install -y python3-pip python3-venv postgresql

# 2. Setup PostgreSQL
sudo -u postgres psql -c "CREATE DATABASE db_sirius;"
sudo -u postgres psql -c "CREATE USER sirius_user WITH PASSWORD 'your_password';"
sudo -u postgres psql -c "GRANT ALL PRIVILEGES ON DATABASE db_sirius TO sirius_user;"

# 3. Clone & install
git clone https://github.com/your-repo/sirius.git
cd sirius
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# 4. Konfigurasi .env
cp .env.example .env
nano .env   # isi DB credentials & Gemini API key

# 5. Salin model .pkl ke folder model/
cp /path/to/models/*.pkl model/

# 6. Jalankan
streamlit run app.py --server.port 8501
```

### Menjalankan sebagai Background Service (systemd)

```ini
# /etc/systemd/system/sirius.service
[Unit]
Description=SIRIUS IDS - Streamlit
After=network.target postgresql.service

[Service]
User=ubuntu
WorkingDirectory=/home/ubuntu/sirius
ExecStart=/home/ubuntu/sirius/venv/bin/streamlit run app.py --server.port 8501 --server.headless true
Restart=always
EnvironmentFile=/home/ubuntu/sirius/.env

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable sirius
sudo systemctl start sirius
```

---

## 10. Konfigurasi `.env`

```env
# PostgreSQL
DB_USER=sirius_user
DB_PASSWORD=your_password
DB_HOST=localhost
DB_PORT=5432
DB_NAME=db_sirius

# Google Gemini AI
GEMINI_API_KEY=your_gemini_api_key
```

> Jika `GEMINI_API_KEY` tidak diisi, fitur rekomendasi AI dan chatbot akan dinonaktifkan. Pipeline ML tetap berjalan normal.

---

## 11. Menjalankan Aplikasi

```bash
# Aktifkan virtual environment
source venv/bin/activate

# Jalankan Streamlit
streamlit run app.py --server.port 8501
```

Akses via browser: `http://<ip-server>:8501`

Login default pertama kali memerlukan pembuatan akun admin langsung ke database:

```sql
INSERT INTO public.users (username, password, full_name, role)
VALUES ('admin', 'password_anda', 'Administrator', 'admin');
```

---

## 12. Dependensi

```
streamlit
pandas
numpy
scikit-learn
joblib
sqlalchemy
psycopg2-binary
plotly
python-dotenv
google-genai
```

Install:
```bash
pip install -r requirements.txt
```
