# SentinelAI 🛡️
### AI-Powered Authentication Anomaly Detection and Investigation Platform

SentinelAI is a prototype security monitoring platform that analyses authentication logs, detects unusual login behaviour, assigns risk scores, and provides behavioural indicators to help security analysts investigate suspicious events.

> **Important:** SentinelAI is a hackathon/research prototype trained and evaluated on synthetic data. An anomaly is not proof of malicious activity, and risk scores are not calibrated probabilities of an attack. Validate alerts before taking action.

## Key Features

- **Autoencoder-based anomaly detection:** Learns patterns from normal login activity and flags events with high reconstruction error.
- **Risk scoring:** Converts reconstruction error into a 0–100 risk score and risk category.
- **Behavioural explanations:** Highlights indicators such as unfamiliar devices, locations or IP addresses, failed authentication, missing MFA, unusual login times, and short sessions.
- **Security alert review:** Presents suspicious events for analyst inspection.
- **Anomaly analytics:** Summarises detection activity and risk patterns.
- **Login monitoring:** Supports inspection of authentication events.
- **Synthetic data:** Uses fictional login records and documentation-only IP ranges for safe prototyping.

## How to Use SentinelAI

1. **Start the application** by following the setup instructions below and running `streamlit run app.py`.
2. **Open the dashboard** using the local URL shown in your terminal (usually `http://localhost:8501`).
3. **Upload your login-log CSV** using the log upload option in the dashboard. The file should contain the required fields listed in the [Input Data](#input-data) section.
4. **Run the analysis** to let SentinelAI process the login events and identify unusual authentication behaviour.
5. **Review the alerts** to see flagged events, their anomaly scores, risk levels, and behavioural indicators that may help explain why an event was flagged.
6. **Investigate and export** the results using the dashboard's monitoring and analytics views and CSV export option, if available.

Use synthetic or otherwise authorised, non-sensitive logs only. Remove personal or confidential information before uploading. SentinelAI flags events for review; it does not prove that an account has been compromised.

## Model and Method

The primary model is a dense Autoencoder trained on normal login events only.

1. Extract temporal and behavioural features from login records.
2. Encode categorical features and scale numerical features.
3. Train the Autoencoder to reconstruct normal authentication behaviour.
4. Calculate mean squared reconstruction error for each event.
5. Flag events whose reconstruction error exceeds the validation-derived threshold.
6. Generate a risk score and behavioural indicators for investigation.

An Isolation Forest model was also evaluated as a baseline.

### Evaluation on the held-out synthetic test set

| Metric | Autoencoder |
|---|---:|
| Accuracy | 0.9752 |
| Precision | 0.8494 |
| Recall | 0.7474 |
| F1-score | 0.7952 |
| ROC-AUC | 0.9244 |
| PR-AUC | 0.8311 |

These results apply only to the generated synthetic dataset and should not be interpreted as real-world security performance.

## Technology Stack

- Python
- TensorFlow / Keras
- NumPy and Pandas
- Scikit-learn
- Streamlit
- Plotly
- Joblib
- SQLite (if enabled in the application)

## Project Structure

The exact folder layout may vary depending on the current project version. A suggested structure is:

```text
SentinelAI/
├── app.py
├── requirements.txt
├── README.md
├── data/
│   ├── synthetic_logs.csv
│   ├── user_profiles.csv
│   ├── sentinelai_autoencoder.keras
│   ├── preprocessor.pkl
│   └── inference_config.pkl
├── models/
│   └── (optional model files)
└── outputs/
    └── (optional exported reports)
```

Keep the model, preprocessing artefacts, and data paths in the application consistent with the files actually present in your repository. Do not commit sensitive or real authentication logs.

## Setup

### 1. Requirements

- Python 3.10 or 3.11 recommended
- pip
- The model and preprocessing artefacts generated during training

### 2. Create and activate a virtual environment

**Windows (PowerShell):**

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
```

**macOS / Linux:**

```bash
python3.11 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Run the dashboard

From the project root:

```bash
streamlit run app.py
```

Streamlit will print the local URL in the terminal, normally `http://localhost:8501`.

## Input Data

The inference pipeline expects login-event fields such as:

- `user_id`
- `timestamp`
- `ip_address`
- `country` and `city`
- `device_id`, `device_type`, `browser`, and `os`
- `login_status`
- `session_duration`
- `mfa_used`
- `failed_attempts_1h`

The inference input should not contain the synthetic ground-truth fields `is_anomaly` or `anomaly_type`. Those fields are for offline evaluation only and must not be used as model inputs or presented as evidence in a live investigation.

## Responsible Use and Limitations

- This project uses synthetic, fictional login data.
- The generated anomaly patterns are simplified and may be easier to distinguish than real attacks.
- Behavioural explanation rules are indicators, not feature-attribution explanations from the Autoencoder.
- A false positive may represent legitimate user activity.
- A low score does not guarantee that an event is safe.
- Do not use this prototype as the sole basis for account suspension, employee action, or incident conclusions.
- Before production use, validate on representative, authorised data; calibrate thresholds; assess false-positive rates; add access controls, audit logging, privacy safeguards, and human review.

## Future Improvements

- Evaluate on more diverse and realistic authorised datasets.
- Tune thresholds against operational false-positive and false-negative costs.
- Add per-user behavioural baselines and model drift monitoring.
- Improve explainability with feature-level contribution methods.
- Add analyst feedback and alert disposition tracking.
- Add role-based access control, audit trails, and secure deployment.
- Integrate with SIEM/SOAR platforms through documented APIs.

## Project Status

Hackathon prototype — core synthetic-data pipeline, Autoencoder training, anomaly scoring, baseline comparison, inference pipeline, and behavioural explanations completed. Dashboard and final integration testing are in progress.

## Acknowledgement

Developed as a prototype for the DECODEP HACKDAY 2.0 — FOR04 Cybercrime Log Anomaly Detector challenge.

---

**SentinelAI — Detect unusual authentication behaviour. Help analysts investigate.**
