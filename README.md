# 🛡️ SIRIUS IDS (Sistem Deteksi Intrusi Berbasis Machine Learning)

An AI-powered intrusion detection system developed for **Politeknik Negeri Semarang** to analyze Nginx web server logs, detect anomalous activities using Machine Learning, classify attack severity, and provide mitigation recommendations through Google Gemini AI.

---

## 📌 Overview

SIRIUS IDS is a web-based intrusion detection system that automates website log analysis using a two-stage machine learning pipeline.

The system first detects anomalous requests using **Isolation Forest**, then classifies the severity of detected attacks using **Random Forest** trained on the **UNILA WAF Dataset**. The analysis results are visualized through an interactive Streamlit dashboard and enhanced with AI-generated mitigation recommendations using **Google Gemini**.

---

## ✨ Key Features

- Automatic Nginx Combined Log parsing
- Cloudflare and private IP filtering
- Feature engineering from web server logs
- Two-stage Machine Learning detection
  - Isolation Forest (Anomaly Detection)
  - Random Forest (Severity Classification)
- Risk score calculation
- Threat indicator identification
- AI-powered mitigation recommendations (Gemini)
- Interactive Streamlit dashboard
- User authentication and role-based access control
- Analysis history and chatbot interaction

---

## 🏗️ System Architecture

```text
Nginx Log File
      │
      ▼
Log Parser
      │
      ▼
Feature Engineering
      │
      ▼
Isolation Forest
      │
      ▼
Random Forest
      │
      ▼
PostgreSQL Database
      │
      ▼
Google Gemini AI
      │
      ▼
Streamlit Dashboard
```

---

## 🛠️ Tech Stack

| Category | Technology |
|-----------|------------|
| Programming Language | Python |
| Framework | Streamlit |
| Database | PostgreSQL |
| Machine Learning | Scikit-learn |
| Data Processing | Pandas, NumPy |
| AI Integration | Google Gemini API |
| ORM | SQLAlchemy |
| Visualization | Plotly |
| Deployment | Ubuntu Linux |

---

## 📂 Project Structure

```text
sirius-polines/
├── app.py
├── ml_pipeline.py
├── model/
├── assets/
├── requirements.txt
├── .env.example
└── README.md
```

---

## 🚀 Installation

Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/sirius-polines.git
```

Install dependencies

```bash
pip install -r requirements.txt
```

Create an environment file

```bash
cp .env.example .env
```

Configure:

- PostgreSQL credentials
- Gemini API Key

Run the application

```bash
streamlit run app.py
```

---

## 🧠 Machine Learning Pipeline

1. Parse Nginx access logs
2. Filter Cloudflare and private IP addresses
3. Extract security-related features
4. Detect anomalies using Isolation Forest
5. Classify attack severity using Random Forest
6. Calculate risk scores
7. Generate mitigation recommendations using Gemini AI

---

## 🔐 Security Features

- Login authentication
- Role-based access control
- CAPTCHA verification
- Threat indicator detection
- Analysis history
- AI-assisted incident response

---

## 👩‍💻 Authors

- **Maidatuz Zahraul Maulida**
- **Putri Cantika Sihombing**

---

## 📄 License

This project was developed for academic and research purposes at **Politeknik Negeri Semarang**.
