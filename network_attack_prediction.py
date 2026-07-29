"""
Network Attack Prediction — Streamlit App
-------------------------------------------
Interactive web app that loads the model trained in `network_attack_prediction.ipynb`
and predicts whether a network connection is NORMAL or an ATTACK based on
connection-level traffic features.

Run locally with:
    streamlit run network_attack_prediction.py
"""

import streamlit as st
import pandas as pd
import numpy as np
import joblib
import matplotlib.pyplot as plt
import seaborn as sns

# ----------------------------------------------------------------------------
# Page config
# ----------------------------------------------------------------------------
st.set_page_config(
    page_title="Network Attack Prediction",
    page_icon="🛡️",
    layout="wide",
)

# ----------------------------------------------------------------------------
# Load model artifacts (cached so they load once per session)
# ----------------------------------------------------------------------------
@st.cache_resource
def load_artifacts():
    model = joblib.load("network_attack_model.pkl")
    scaler = joblib.load("scaler.pkl")
    encoders = joblib.load("label_encoders.pkl")
    feature_cols = joblib.load("feature_cols.pkl")
    return model, scaler, encoders, feature_cols

@st.cache_data
def load_dataset():
    return pd.read_csv("network_attack_dataset.csv")

try:
    model, scaler, encoders, feature_cols = load_artifacts()
    artifacts_ok = True
except FileNotFoundError:
    artifacts_ok = False

# ----------------------------------------------------------------------------
# Sidebar navigation
# ----------------------------------------------------------------------------
st.sidebar.title("🛡️ Navigation")
page = st.sidebar.radio("Go to", ["Predict", "Batch Prediction (CSV)", "Dataset Explorer", "About"])

st.sidebar.markdown("---")
st.sidebar.info(
    "This app predicts whether a network connection is **Normal** or an "
    "**Attack** using a model trained in `network_attack_prediction.ipynb`."
)

if not artifacts_ok:
    st.error(
        "Model artifacts not found. Please run all cells in "
        "`network_attack_prediction.ipynb` first (or run `generate_dataset.py` "
        "then the notebook) so that `network_attack_model.pkl`, `scaler.pkl`, "
        "`label_encoders.pkl`, and `feature_cols.pkl` exist in this folder."
    )
    st.stop()

# ----------------------------------------------------------------------------
# Helper: build a feature row from user input and run prediction
# ----------------------------------------------------------------------------
def predict_single(input_dict):
    row = pd.DataFrame([input_dict])

    for col, le in encoders.items():
        # handle unseen categories gracefully by mapping to the first known class
        val = row[col].iloc[0]
        known = list(le.classes_)
        if val not in known:
            val = known[0]
        row[col + "_enc"] = le.transform([val])

    X = row[feature_cols]
    X_scaled = scaler.transform(X)
    pred = model.predict(X_scaled)[0]
    proba = model.predict_proba(X_scaled)[0]
    return pred, proba

# ----------------------------------------------------------------------------
# PAGE: Predict (single record)
# ----------------------------------------------------------------------------
if page == "Predict":
    st.title("🛡️ Network Attack Prediction")
    st.write(
        "Enter the traffic characteristics of a network connection below to "
        "predict whether it is **normal** or a potential **attack**."
    )

    col1, col2, col3 = st.columns(3)

    with col1:
        st.subheader("Connection Info")
        protocol_type = st.selectbox("Protocol Type", list(encoders["protocol_type"].classes_))
        service = st.selectbox("Service", list(encoders["service"].classes_))
        flag = st.selectbox("Connection Flag", list(encoders["flag"].classes_))
        duration = st.number_input("Duration (seconds)", min_value=0.0, value=10.0, step=1.0)
        logged_in = st.selectbox("Logged In?", [0, 1], format_func=lambda x: "Yes" if x else "No")

    with col2:
        st.subheader("Traffic Volume")
        src_bytes = st.number_input("Source Bytes", min_value=0.0, value=300.0, step=10.0)
        dst_bytes = st.number_input("Destination Bytes", min_value=0.0, value=500.0, step=10.0)
        count = st.number_input("Connection Count (same host, last 2s)", min_value=0, value=5, step=1)
        srv_count = st.number_input("Service Count (same service, last 2s)", min_value=0, value=5, step=1)
        dst_host_count = st.number_input("Dest Host Count", min_value=0, value=20, step=1)
        dst_host_srv_count = st.number_input("Dest Host Service Count", min_value=0, value=15, step=1)

    with col3:
        st.subheader("Behavioral / Error Rates")
        serror_rate = st.slider("SYN Error Rate", 0.0, 1.0, 0.02)
        rerror_rate = st.slider("REJ Error Rate", 0.0, 1.0, 0.02)
        same_srv_rate = st.slider("Same Service Rate", 0.0, 1.0, 0.8)
        diff_srv_rate = st.slider("Different Service Rate", 0.0, 1.0, 0.1)
        num_failed_logins = st.number_input("Failed Logins", min_value=0, value=0, step=1)
        hot = st.number_input("'Hot' Indicators", min_value=0, value=0, step=1)
        wrong_fragment = st.number_input("Wrong Fragments", min_value=0, value=0, step=1)
        urgent = st.number_input("Urgent Packets", min_value=0, value=0, step=1)

    st.markdown("---")

    if st.button("🔍 Predict", type="primary", use_container_width=True):
        input_dict = {
            "duration": duration,
            "protocol_type": protocol_type,
            "service": service,
            "flag": flag,
            "src_bytes": src_bytes,
            "dst_bytes": dst_bytes,
            "wrong_fragment": wrong_fragment,
            "urgent": urgent,
            "hot": hot,
            "num_failed_logins": num_failed_logins,
            "logged_in": logged_in,
            "count": count,
            "srv_count": srv_count,
            "serror_rate": serror_rate,
            "rerror_rate": rerror_rate,
            "same_srv_rate": same_srv_rate,
            "diff_srv_rate": diff_srv_rate,
            "dst_host_count": dst_host_count,
            "dst_host_srv_count": dst_host_srv_count,
        }

        pred, proba = predict_single(input_dict)

        res_col1, res_col2 = st.columns([1, 1])
        with res_col1:
            if pred == 1:
                st.error(f"🚨 **ATTACK DETECTED**\n\nConfidence: {proba[1]*100:.2f}%")
            else:
                st.success(f"✅ **NORMAL TRAFFIC**\n\nConfidence: {proba[0]*100:.2f}%")

        with res_col2:
            fig, ax = plt.subplots(figsize=(4, 3))
            ax.bar(["Normal", "Attack"], proba, color=["#2ecc71", "#e74c3c"])
            ax.set_ylim(0, 1)
            ax.set_ylabel("Probability")
            ax.set_title("Prediction Confidence")
            st.pyplot(fig)

# ----------------------------------------------------------------------------
# PAGE: Batch prediction via CSV upload
# ----------------------------------------------------------------------------
elif page == "Batch Prediction (CSV)":
    st.title("📂 Batch Prediction from CSV")
    st.write(
        "Upload a CSV file with the same columns as the training data "
        "(see the *Dataset Explorer* page for the expected schema) to score "
        "many connections at once."
    )

    uploaded = st.file_uploader("Upload CSV", type=["csv"])
    if uploaded is not None:
        batch_df = pd.read_csv(uploaded)
        st.write("Preview of uploaded data:", batch_df.head())

        try:
            work = batch_df.copy()
            for col in ["duration", "src_bytes", "dst_bytes", "dst_host_count"]:
                if col in work.columns:
                    work[col] = work[col].fillna(work[col].median())

            for col, le in encoders.items():
                known = list(le.classes_)
                work[col] = work[col].apply(lambda v: v if v in known else known[0])
                work[col + "_enc"] = le.transform(work[col])

            X = work[feature_cols]
            X_scaled = scaler.transform(X)
            preds = model.predict(X_scaled)
            proba = model.predict_proba(X_scaled)[:, 1]

            batch_df["predicted_label"] = np.where(preds == 1, "Attack", "Normal")
            batch_df["attack_probability"] = proba.round(4)

            st.success(f"Scored {len(batch_df)} records.")
            st.dataframe(batch_df)

            st.download_button(
                "⬇️ Download Predictions as CSV",
                data=batch_df.to_csv(index=False).encode("utf-8"),
                file_name="network_attack_predictions.csv",
                mime="text/csv",
            )

            st.subheader("Prediction Summary")
            st.bar_chart(batch_df["predicted_label"].value_counts())

        except Exception as e:
            st.error(f"Could not process file — check that all required columns are present. Error: {e}")

# ----------------------------------------------------------------------------
# PAGE: Dataset explorer
# ----------------------------------------------------------------------------
elif page == "Dataset Explorer":
    st.title("📊 Dataset Explorer")
    df = load_dataset()

    st.write(f"Shape: **{df.shape[0]:,} rows × {df.shape[1]} columns**")
    st.dataframe(df.head(50))

    st.subheader("Attack Type Distribution")
    fig, ax = plt.subplots(figsize=(8, 4))
    sns.countplot(x="attack_type", data=df, order=df["attack_type"].value_counts().index, ax=ax, palette="mako")
    ax.set_title("Attack Type Distribution")
    st.pyplot(fig)

    st.subheader("Protocol Type vs Attack Type")
    fig2, ax2 = plt.subplots(figsize=(8, 4))
    sns.countplot(x="protocol_type", hue="attack_type", data=df, ax=ax2, palette="viridis")
    st.pyplot(fig2)

    st.subheader("Column Reference (required for Batch CSV upload)")
    st.code(", ".join(df.drop(columns=["attack_type", "is_attack"]).columns.tolist()))

# ----------------------------------------------------------------------------
# PAGE: About
# ----------------------------------------------------------------------------
else:
    st.title("ℹ️ About This Project")
    st.markdown(
        """
### Network Attack Prediction

This app is the deployment layer for a full data-science project on network
intrusion / attack detection:

1. **`network_attack_prediction.ipynb`** — EDA, preprocessing, model training,
   and evaluation (Logistic Regression, Random Forest, Gradient Boosting).
2. **`network_attack_prediction.py`** (this app) — Streamlit interface for
   real-time and batch predictions using the trained model.

**Attack categories represented in the underlying data:**
- **DoS** — Denial of Service (traffic floods)
- **Probe** — network/port scanning
- **R2L** — Remote-to-Local (unauthorized remote access attempts)
- **U2R** — User-to-Root (privilege escalation)

The model predicts a binary outcome: **Normal** vs **Attack**.

Built with `scikit-learn`, `pandas`, `seaborn`/`matplotlib`, and `streamlit`.
        """
    )
