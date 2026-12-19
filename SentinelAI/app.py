
import streamlit as st
import pandas as pd
import numpy as np
import joblib
import tensorflow as tf
import plotly.express as px
import keras
from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

MODEL_PATH = DATA_DIR / "sentinelai_autoencoder.keras"
CONFIG_PATH = DATA_DIR / "inference_config.pkl"
LOG_PATH = DATA_DIR / "synthetic_logs.csv"


st.set_page_config(
    page_title="SentinelAI | Security Operations",
    page_icon="🛡️",
    layout="wide"
)


# ============================================================
# CUSTOM CSS
# ============================================================

st.markdown("""
<style>

.stApp {
    background-color: #0b1120;
    color: #e2e8f0;
}

[data-testid="stSidebar"] {
    background-color: #111827;
}

.metric-card {
    background: #172033;
    border: 1px solid #263449;
    padding: 20px;
    border-radius: 12px;
}

.metric-label {
    color: #94a3b8;
    font-size: 14px;
}

.metric-value {
    color: #f8fafc;
    font-size: 28px;
    font-weight: 700;
}

.section-title {
    color: #f1f5f9;
    font-size: 22px;
    font-weight: 600;
}

</style>
""", unsafe_allow_html=True)


# ============================================================
# LOAD MODEL AND CONFIGURATION
# ============================================================

@st.cache_resource
def load_artifacts():

    model = keras.models.load_model(
        MODEL_PATH,
        compile=False
    )

    config = joblib.load(CONFIG_PATH)

    return model, config


try:
    model, config = load_artifacts()

    preprocessor = config["preprocessor"]
    threshold = config["threshold"]
    feature_columns = config["feature_columns"]
    profile_map = config["profile_map"]

except Exception as e:

    st.error(f"Could not load model artifacts: {e}")
    st.stop()


# ============================================================
# INFERENCE FUNCTION
# ============================================================

def predict_events(events):

    events = events.copy()

    required_columns = [
        "user_id",
        "timestamp",
        "ip_address",
        "country",
        "city",
        "device_id",
        "device_type",
        "browser",
        "os",
        "login_status",
        "session_duration",
        "mfa_used",
        "failed_attempts_1h"
    ]

    missing = [
        col for col in required_columns
        if col not in events.columns
    ]

    if missing:
        raise ValueError(
            f"Missing columns: {missing}"
        )

    events["timestamp"] = pd.to_datetime(
        events["timestamp"],
        errors="coerce"
    )

    if events["timestamp"].isna().any():
        raise ValueError("Invalid timestamps detected.")

    if not events["user_id"].isin(profile_map).all():
        raise ValueError(
            "Unknown user IDs found. This demo requires "
            "users present in the supplied profile file."
        )

    # Time features
    hour = events["timestamp"].dt.hour
    day = events["timestamp"].dt.dayofweek

    events["hour_sin"] = np.sin(
        2 * np.pi * hour / 24
    )

    events["hour_cos"] = np.cos(
        2 * np.pi * hour / 24
    )

    events["day_sin"] = np.sin(
        2 * np.pi * day / 7
    )

    events["day_cos"] = np.cos(
        2 * np.pi * day / 7
    )

    events["is_weekend"] = (
        day >= 5
    ).astype(int)

    # User profile features
    events["is_known_device"] = events.apply(
        lambda r: int(
            r["device_id"] in
            profile_map[r["user_id"]]["devices"]
        ),
        axis=1
    )

    events["is_home_country"] = events.apply(
        lambda r: int(
            r["country"] ==
            profile_map[r["user_id"]]["home_country"]
        ),
        axis=1
    )

    events["is_home_city"] = events.apply(
        lambda r: int(
            r["city"] ==
            profile_map[r["user_id"]]["home_city"]
        ),
        axis=1
    )

    events["is_known_ip"] = events.apply(
        lambda r: int(
            r["ip_address"] in
            profile_map[r["user_id"]]["ip_pool"]
        ),
        axis=1
    )

    events["login_failed"] = (
        events["login_status"] == "Failed"
    ).astype(int)

    events["mfa_used"] = events["mfa_used"].astype(int)

    # Preprocessing
    X = events[feature_columns].copy()

    X_processed = preprocessor.transform(X)

    X_processed = np.asarray(
        X_processed,
        dtype=np.float32
    )

    # Reconstruction
    reconstructed = model.predict(
        X_processed,
        verbose=0
    )

    errors = np.mean(
        np.square(X_processed - reconstructed),
        axis=1
    )

    predictions = (
        errors > threshold
    ).astype(int)

    risk_scores = np.clip(
        (errors / threshold) * 50,
        0,
        100
    )

    results = events.copy()

    results["reconstruction_error"] = errors
    results["risk_score"] = risk_scores
    results["predicted_anomaly"] = predictions

    results["risk_level"] = pd.cut(
        risk_scores,
        bins=[-0.01, 40, 70, 90, 100],
        labels=[
            "Low",
            "Medium",
            "High",
            "Critical"
        ]
    )

    return results


# ============================================================
# EXPLAINABILITY
# ============================================================

def explain_event(row):

    profile = profile_map[row["user_id"]]

    reasons = []

    if row["device_id"] not in profile["devices"]:
        reasons.append("Unfamiliar device")

    if row["country"] != profile["home_country"]:
        reasons.append("Unfamiliar country")

    elif row["city"] != profile["home_city"]:
        reasons.append("Unfamiliar city")

    if row["ip_address"] not in profile["ip_pool"]:
        reasons.append("Unfamiliar IP address")

    if row["login_status"] == "Failed":
        reasons.append("Authentication failed")

    if int(row["mfa_used"]) == 0:
        reasons.append("MFA not used")

    hour = row["timestamp"].hour
    preferred = profile.get("preferred_hour")

    if preferred is not None:

        difference = min(
            abs(hour - preferred),
            24 - abs(hour - preferred)
        )

        if difference >= 7:
            reasons.append("Unusual login time")

    if row["failed_attempts_1h"] >= 3:
        reasons.append("Multiple recent failed attempts")

    if row["session_duration"] < 30:
        reasons.append("Very short session")

    if not reasons:
        reasons.append(
            "No specific behavioural indicator identified"
        )

    return reasons


# ============================================================
# SIDEBAR
# ============================================================

st.sidebar.title("🛡️ SentinelAI")

st.sidebar.caption(
    "AI-Powered Authentication Anomaly Detection"
)

page = st.sidebar.radio(
    "Navigation",
    [
        "Overview",
        "Security Alerts",
        "Anomaly Analytics",
        "Login Monitoring"
    ]
)

st.sidebar.divider()

st.sidebar.caption(
    "Deep Learning | Autoencoder"
)

st.sidebar.caption(
    "Synthetic-data demonstration"
)


# ============================================================
# DATA INPUT
# ============================================================

st.title("SentinelAI")
st.caption(
    "Authentication Anomaly Detection and Investigation Platform"
)

uploaded_file = st.file_uploader(
    "Upload authentication logs (CSV)",
    type=["csv"]
)

try:

    if uploaded_file is not None:
        input_data = pd.read_csv(uploaded_file)

    elif LOG_PATH.exists():
        input_data = pd.read_csv(LOG_PATH)

    else:
        st.warning("Upload an authentication CSV.")
        st.stop()

    results = predict_events(input_data)

    # Rule explanations
    results["explanation"] = results.apply(
        explain_event,
        axis=1
    )

except Exception as e:

    st.error(f"Processing error: {e}")
    st.stop()


alerts = results[
    results["predicted_anomaly"] == 1
].copy()

normal_count = len(results) - len(alerts)


# ============================================================
# OVERVIEW
# ============================================================

if page == "Overview":

    st.subheader("Security Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Total Login Events",
        f"{len(results):,}"
    )

    c2.metric(
        "Suspicious Events",
        f"{len(alerts):,}"
    )

    c3.metric(
        "Normal Events",
        f"{normal_count:,}"
    )

    c4.metric(
        "Detection Rate",
        f"{len(alerts) / max(len(results), 1) * 100:.2f}%"
    )

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("Login Classification")

        class_data = pd.DataFrame({
            "Type": ["Normal", "Suspicious"],
            "Count": [normal_count, len(alerts)]
        })

        fig = px.pie(
            class_data,
            names="Type",
            values="Count",
            hole=0.55,
            title="Authentication Events"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    with right:

        st.subheader("Risk Distribution")

        risk_data = (
            results["risk_level"]
            .value_counts()
            .reset_index()
        )

        risk_data.columns = ["Risk", "Count"]

        fig = px.bar(
            risk_data,
            x="Risk",
            y="Count",
            title="Risk Categories"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    st.subheader("Latest Suspicious Events")

    display_columns = [
        "user_id",
        "timestamp",
        "reconstruction_error",
        "risk_score",
        "risk_level"
    ]

    st.dataframe(
        alerts[display_columns].head(15),
        use_container_width=True
    )


# ============================================================
# SECURITY ALERTS
# ============================================================

elif page == "Security Alerts":

    st.subheader("Suspicious Login Alerts")

    risk_filter = st.multiselect(
        "Filter by risk",
        ["Medium", "High", "Critical"],
        default=["High", "Critical"]
    )

    filtered = alerts[
        alerts["risk_level"].astype(str).isin(risk_filter)
    ]

    st.dataframe(
        filtered[
            [
                "user_id",
                "timestamp",
                "ip_address",
                "country",
                "device_id",
                "risk_score",
                "risk_level"
            ]
        ],
        use_container_width=True
    )

    st.subheader("Investigate an Event")

    if not filtered.empty:

        selected_index = st.selectbox(
            "Select an alert",
            filtered.index,
            format_func=lambda x: (
                f"{filtered.loc[x, 'user_id']} | "
                f"{filtered.loc[x, 'timestamp']} | "
                f"{filtered.loc[x, 'risk_level']}"
            )
        )

        event = filtered.loc[selected_index]

        st.write("**User:**", event["user_id"])

        st.write("**Timestamp:**", event["timestamp"])

        st.write(
            "**Reconstruction error:**",
            round(event["reconstruction_error"], 5)
        )

        st.write(
            "**Risk score:**",
            round(event["risk_score"], 2)
        )

        st.write("**Behavioural indicators:**")

        for reason in event["explanation"]:
            st.warning(reason)

    else:

        st.info("No alerts match the selected risk categories.")


# ============================================================
# ANOMALY ANALYTICS
# ============================================================

elif page == "Anomaly Analytics":

    st.subheader("Reconstruction Error Analysis")

    fig = px.histogram(
        results,
        x="reconstruction_error",
        color="predicted_anomaly",
        nbins=60,
        title="Reconstruction Error Distribution"
    )

    fig.add_vline(
        x=threshold,
        line_dash="dash",
        line_color="red",
        annotation_text="Detection threshold"
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    st.subheader("Risk Score Distribution")

    fig = px.histogram(
        results,
        x="risk_score",
        nbins=40
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    st.subheader("Explanation Frequency")

    reason_counts = {}

    for reasons in alerts["explanation"]:

        for reason in reasons:

            reason_counts[reason] = (
                reason_counts.get(reason, 0) + 1
            )

    reason_data = pd.DataFrame(
        reason_counts.items(),
        columns=["Reason", "Count"]
    ).sort_values(
        "Count",
        ascending=False
    )

    if not reason_data.empty:

        fig = px.bar(
            reason_data,
            x="Count",
            y="Reason",
            orientation="h"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )


# ============================================================
# LOGIN MONITORING
# ============================================================

elif page == "Login Monitoring":

    st.subheader("Authentication Event Explorer")

    search_user = st.text_input(
        "Search user ID"
    )

    view = results.copy()

    if search_user:

        view = view[
            view["user_id"].str.contains(
                search_user,
                case=False,
                na=False
            )
        ]

    st.dataframe(
        view[
            [
                "user_id",
                "timestamp",
                "ip_address",
                "country",
                "device_type",
                "login_status",
                "risk_score",
                "predicted_anomaly"
            ]
        ],
        use_container_width=True
    )


# ============================================================
# DOWNLOAD ALERTS
# ============================================================

st.sidebar.divider()

st.sidebar.download_button(
    "Download Security Alerts",
    data=alerts.to_csv(index=False),
    file_name="sentinelai_alerts.csv",
    mime="text/csv"
)

st.sidebar.caption(
    "SentinelAI | Research Prototype"
)
