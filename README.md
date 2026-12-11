# 🛡️ Sentinel-Gate: 4-Layer AI Guardrail & ICT Triage Router
![Sentinel-Gate ICT Triage Dashboard](assets/dashboard_demo.png)

**Sentinel-Gate** is an enterprise middleware and governance gateway designed to protect corporate IT helpdesks and AI assistants against **POPIA data leaks**, **phishing**, and **social engineering attacks** in real time.

Built specifically to demonstrate practical **ICT Analyst, IT Governance, and Junior SOC Analyst** workflows—combining sub-millisecond Data Loss Prevention (DLP), local Machine Learning threat scoring, intent-based SLA routing, and exportable compliance audit logs.

---

## 🏗️ 4-Layer Defense-in-Depth Architecture

1. **Layer 1 — Input POPIA & Secret Scrubber (`src/dlp_scrubber.py`)**
   - Uses pre-compiled Regular Expressions (`re.compile`) to detect and mask South African ID numbers, SA mobile numbers, payment card numbers, and internal API/webhook tokens in **< 0.5 ms** before data leaves the local environment.
2. **Layer 2 — Local ML Phishing & Attack Classifier (`src/threat_classifier.py`)**
   - A locally trained `scikit-learn` pipeline (`TfidfVectorizer` + `LogisticRegression`) that evaluates message intent and assigns a real-time **Threat Risk Score (0–100%)** to block credential harvesting, OTP scams, and system prompt overrides.
3. **Layer 3 — Smart Intent Router (`src/sentinel_engine.py`)**
   - Automatically triages approved requests into the appropriate enterprise queue (*Network & Infrastructure*, *Desktop & Hardware Support*, *IT Governance & Compliance*, or *Tier-1 IT Service Desk*).
4. **Layer 4 — Output POPIA Guardrail (`src/dlp_scrubber.py`)**
   - Performs a final exit scan on outbound AI responses to prevent accidental data exposure.

---

## 📊 Key ICT Governance & Analyst Features

- **POPIA Compliance Enforcement:** Automated redaction of Personally Identifiable Information (PII).
- **Sub-Millisecond Latency Telemetry:** High-precision `perf_counter()` benchmarking across every security layer.
- **Live Audit Trail & CSV Export:** Generates unique ticket IDs (`SG-XXXXXX`), timestamps, risk scores, and downloadable CSV governance logs via an interactive **Streamlit** dashboard.

---

## 🚀 How to Run Locally (Windows)

```powershell
# 1. Clone the repository
[git clone https://github.com](https://github.com/DenzelSec/SentinelGate.git)
cd SentinelGate

# 2. Create and activate a virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Train the local ML classifier
python src\train_classifier.py

# 5. Launch the ICT Analyst Web Dashboard
streamlit run app.py
```
