# 🛡️ Network Attack Prediction — Data Science Project

An end-to-end data science project that predicts whether a network connection
is **normal** or an **attack**, using traffic-level features (duration, bytes
transferred, error rates, login behavior, etc.). The feature schema is
inspired by the well-known NSL-KDD / KDD Cup 99 network intrusion datasets.

## 📁 Project Structure

```
network_attack_prediction/
├── network_attack_prediction.ipynb   # Full EDA + model training notebook (already executed, with outputs/plots)
├── network_attack_prediction.py      # Streamlit deployment app (same base name as the notebook)
├── network_attack_dataset.csv        # Dataset used (synthetic, NSL-KDD-style schema, 12,000 rows)
├── generate_dataset.py               # Script that generated the dataset (re-run to regenerate)
├── network_attack_model.pkl          # Trained model (Random Forest, saved from the notebook)
├── scaler.pkl                        # Fitted StandardScaler
├── label_encoders.pkl                # Fitted LabelEncoders for categorical features
├── feature_cols.pkl                  # Exact feature column order used by the model
├── requirements.txt                  # Python dependencies
└── README.md                         # This file
```

## 📊 About the Dataset

Since no dataset was supplied, a **synthetic but realistic** dataset was
generated (`generate_dataset.py`) with 12,000 records and 21 columns,
following the schema of classic network intrusion detection datasets:

- **Numeric features:** `duration`, `src_bytes`, `dst_bytes`, `count`,
  `srv_count`, `serror_rate`, `rerror_rate`, `same_srv_rate`,
  `diff_srv_rate`, `dst_host_count`, `dst_host_srv_count`,
  `num_failed_logins`, `hot`, `wrong_fragment`, `urgent`, `logged_in`
- **Categorical features:** `protocol_type` (tcp/udp/icmp), `service`
  (http/ftp/ssh/…), `flag` (SF/S0/REJ/…)
- **Target:** `attack_type` (`normal`, `dos`, `probe`, `r2l`, `u2r`) and a
  binary `is_attack` column used for the classification model

Realistic noise, class imbalance, and ~1% missing values were injected so the
EDA and modeling sections reflect real-world messiness (final model accuracy
≈ 96–97%, not a trivial 100%).

## 🧪 What's Inside the Notebook

`network_attack_prediction.ipynb` is a single, fully executed notebook containing:

1. Library imports & setup
2. Data loading
3. **EDA**: structure/dtypes, missing-value map, statistical summary, target
   distribution, categorical distributions, protocol-vs-attack breakdown,
   numeric feature histograms, outlier boxplots, correlation heatmap,
   violin plots of error rates by attack type
4. Data cleaning (missing-value imputation) & categorical encoding
5. Feature engineering, train/test split, scaling
6. Model training: **Logistic Regression, Random Forest, Gradient Boosting**
7. Evaluation: accuracy/precision/recall/F1/ROC-AUC comparison chart,
   confusion matrix, ROC curves, feature importance, 5-fold cross-validation
8. Saving the final model + preprocessing artifacts for deployment

## 🚀 Step-by-Step Deployment Guide (Streamlit)

### Option A — Run locally

**1. Unzip the project and move into the folder**
```bash
unzip network_attack_prediction.zip
cd network_attack_prediction
```

**2. (Recommended) Create a virtual environment**
```bash
python -m venv venv
source venv/bin/activate        # on Windows: venv\Scripts\activate
```

**3. Install dependencies**
```bash
pip install -r requirements.txt
```

**4. (Optional) Re-run the notebook**
The notebook already ships fully executed with outputs, so this step is
optional — only needed if you want to regenerate the dataset/model yourself:
```bash
jupyter notebook network_attack_prediction.ipynb
# Run All Cells — this regenerates network_attack_model.pkl, scaler.pkl,
# label_encoders.pkl, and feature_cols.pkl
```

**5. Launch the Streamlit app**
```bash
streamlit run network_attack_prediction.py
```

**6. Open the app**
Streamlit will print a local URL, typically:
```
Local URL: http://localhost:8501
```
Open it in your browser. Use the sidebar to switch between:
- **Predict** — single-connection prediction with an interactive form
- **Batch Prediction (CSV)** — upload a CSV of connections and download scored results
- **Dataset Explorer** — browse the dataset and view distribution charts
- **About** — project summary

### Option B — Deploy for free on Streamlit Community Cloud

**1. Push the project to a GitHub repository**
```bash
git init
git add .
git commit -m "Initial commit: Network Attack Prediction project"
git branch -M main
git remote add origin https://github.com/<your-username>/network-attack-prediction.git
git push -u origin main
```
> Make sure `network_attack_model.pkl`, `scaler.pkl`, `label_encoders.pkl`,
> `feature_cols.pkl`, and `network_attack_dataset.csv` are committed — the
> app needs them at runtime.

**2. Go to** [share.streamlit.io](https://share.streamlit.io) **and sign in with GitHub**

**3. Click "New app"**
- Repository: `<your-username>/network-attack-prediction`
- Branch: `main`
- Main file path: `network_attack_prediction.py`

**4. Click "Deploy"**
Streamlit Cloud will install `requirements.txt` automatically and launch the
app. You'll get a public URL like:
```
https://<your-app-name>.streamlit.app
```

### Option C — Deploy with Docker

**1. Create a `Dockerfile` in the project folder:**
```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -r requirements.txt
EXPOSE 8501
CMD ["streamlit", "run", "network_attack_prediction.py", "--server.port=8501", "--server.address=0.0.0.0"]
```

**2. Build and run:**
```bash
docker build -t network-attack-prediction .
docker run -p 8501:8501 network-attack-prediction
```

**3. Open** `http://localhost:8501` **in your browser.**

## 🔁 Retraining on Real Data

To use this project with a real network intrusion dataset (e.g. NSL-KDD,
CICIDS2017, or your own logs), replace `network_attack_dataset.csv` with your
data (keeping the same column names, or updating `feature_cols` in the
notebook to match), re-run the notebook end-to-end, and the newly saved
`.pkl` artifacts will automatically be picked up by the Streamlit app.

## 🛠️ Tech Stack

`pandas` · `numpy` · `scikit-learn` · `matplotlib` · `seaborn` · `joblib` · `streamlit`
