"""
Synthetic Network Intrusion / Attack Dataset Generator
--------------------------------------------------------
Generates a realistic, NSL-KDD-style network traffic dataset with a mix of
normal traffic and 4 broad attack categories: DoS, Probe, R2L, U2R.

This is used because no real dataset was supplied. The feature schema and
value ranges are modeled closely on well-known public network intrusion
datasets so the notebook/app generalize well to real data of the same shape.
"""

import numpy as np
import pandas as pd

np.random.seed(42)

N = 12000  # total records

protocol_types = ["tcp", "udp", "icmp"]
services = ["http", "ftp", "smtp", "dns", "ssh", "telnet", "pop3",
            "ftp_data", "other", "private", "finger", "auth"]
flags = ["SF", "S0", "REJ", "RSTR", "S1", "SH"]

attack_types = ["normal", "dos", "probe", "r2l", "u2r"]
# realistic class imbalance (normal traffic dominates, u2r is rare)
attack_probs = [0.55, 0.25, 0.12, 0.06, 0.02]

rows = []
for i in range(N):
    attack = np.random.choice(attack_types, p=attack_probs)

    protocol = np.random.choice(protocol_types, p=[0.6, 0.3, 0.1])
    service = np.random.choice(services)
    flag = np.random.choice(flags, p=[0.55, 0.15, 0.1, 0.1, 0.05, 0.05])

    if attack == "normal":
        duration = np.random.exponential(50)
        src_bytes = np.random.exponential(500)
        dst_bytes = np.random.exponential(1500)
        count = np.random.poisson(5)
        srv_count = np.random.poisson(5)
        serror_rate = np.random.beta(1, 20)
        rerror_rate = np.random.beta(1, 20)
        same_srv_rate = np.random.beta(8, 2)
        diff_srv_rate = np.random.beta(2, 8)
        dst_host_count = np.random.poisson(20)
        dst_host_srv_count = np.random.poisson(15)
        logged_in = np.random.choice([0, 1], p=[0.3, 0.7])
        num_failed_logins = 0
        wrong_fragment = 0
        urgent = 0
        hot = np.random.poisson(0.2)

    elif attack == "dos":
        # DoS: huge volume, short duration, many connections, high error rates
        duration = np.random.exponential(2)
        src_bytes = np.random.exponential(50)
        dst_bytes = np.random.exponential(20)
        count = np.random.poisson(180) + 50
        srv_count = np.random.poisson(180) + 50
        serror_rate = np.random.beta(15, 2)
        rerror_rate = np.random.beta(10, 5)
        same_srv_rate = np.random.beta(8, 2)
        diff_srv_rate = np.random.beta(1, 10)
        dst_host_count = np.random.poisson(220) + 30
        dst_host_srv_count = np.random.poisson(200) + 30
        logged_in = 0
        num_failed_logins = 0
        wrong_fragment = np.random.choice([0, 1, 3], p=[0.7, 0.2, 0.1])
        urgent = 0
        hot = 0

    elif attack == "probe":
        # Probe/scan: many distinct services touched, low bytes, short conns
        duration = np.random.exponential(1)
        src_bytes = np.random.exponential(20)
        dst_bytes = np.random.exponential(10)
        count = np.random.poisson(30) + 5
        srv_count = np.random.poisson(5)
        serror_rate = np.random.beta(6, 4)
        rerror_rate = np.random.beta(6, 4)
        same_srv_rate = np.random.beta(2, 8)
        diff_srv_rate = np.random.beta(8, 2)
        dst_host_count = np.random.poisson(100) + 10
        dst_host_srv_count = np.random.poisson(10)
        logged_in = 0
        num_failed_logins = 0
        wrong_fragment = 0
        urgent = 0
        hot = 0

    elif attack == "r2l":
        # Remote-to-Local: repeated failed logins, low volume, longer duration
        duration = np.random.exponential(120)
        src_bytes = np.random.exponential(300)
        dst_bytes = np.random.exponential(300)
        count = np.random.poisson(3)
        srv_count = np.random.poisson(3)
        serror_rate = np.random.beta(2, 10)
        rerror_rate = np.random.beta(4, 8)
        same_srv_rate = np.random.beta(5, 5)
        diff_srv_rate = np.random.beta(5, 5)
        dst_host_count = np.random.poisson(10)
        dst_host_srv_count = np.random.poisson(10)
        logged_in = np.random.choice([0, 1], p=[0.6, 0.4])
        num_failed_logins = np.random.poisson(2) + 1
        wrong_fragment = 0
        urgent = 0
        hot = np.random.poisson(1)

    else:  # u2r
        # User-to-Root: rare, privileged escalation, high 'hot' / root shell indicators
        duration = np.random.exponential(200)
        src_bytes = np.random.exponential(800)
        dst_bytes = np.random.exponential(800)
        count = np.random.poisson(2)
        srv_count = np.random.poisson(2)
        serror_rate = np.random.beta(1, 15)
        rerror_rate = np.random.beta(1, 15)
        same_srv_rate = np.random.beta(6, 4)
        diff_srv_rate = np.random.beta(4, 6)
        dst_host_count = np.random.poisson(5)
        dst_host_srv_count = np.random.poisson(5)
        logged_in = 1
        num_failed_logins = np.random.poisson(0.5)
        wrong_fragment = 0
        urgent = np.random.poisson(1)
        hot = np.random.poisson(3) + 1

    rows.append({
        "duration": max(duration, 0),
        "protocol_type": protocol,
        "service": service,
        "flag": flag,
        "src_bytes": max(src_bytes, 0),
        "dst_bytes": max(dst_bytes, 0),
        "wrong_fragment": wrong_fragment,
        "urgent": urgent,
        "hot": hot,
        "num_failed_logins": num_failed_logins,
        "logged_in": logged_in,
        "count": count,
        "srv_count": srv_count,
        "serror_rate": np.clip(serror_rate, 0, 1),
        "rerror_rate": np.clip(rerror_rate, 0, 1),
        "same_srv_rate": np.clip(same_srv_rate, 0, 1),
        "diff_srv_rate": np.clip(diff_srv_rate, 0, 1),
        "dst_host_count": dst_host_count,
        "dst_host_srv_count": dst_host_srv_count,
        "attack_type": attack,
    })

df = pd.DataFrame(rows)

# binary target: 0 = normal, 1 = attack
df["is_attack"] = (df["attack_type"] != "normal").astype(int)

# --- add realistic noise / class overlap so the problem isn't trivially separable ---
noise_cols = ["duration", "src_bytes", "dst_bytes", "count", "srv_count",
              "serror_rate", "rerror_rate", "same_srv_rate", "diff_srv_rate",
              "dst_host_count", "dst_host_srv_count"]
for col in noise_cols:
    col_std = df[col].std()
    df[col] = df[col] + np.random.normal(0, col_std * 0.9, size=len(df))
    if col in ["serror_rate", "rerror_rate", "same_srv_rate", "diff_srv_rate"]:
        df[col] = df[col].clip(0, 1)
    else:
        df[col] = df[col].clip(lower=0)

# randomly flip a small fraction of rows' auxiliary field to blur the boundary further
flip_idx = df.sample(frac=0.06, random_state=7).index
df.loc[flip_idx, "logged_in"] = 1 - df.loc[flip_idx, "logged_in"]

# small amount of label noise (real-world labeling ambiguity) on the target itself
label_flip_idx = df.sample(frac=0.03, random_state=11).index
df.loc[label_flip_idx, "is_attack"] = 1 - df.loc[label_flip_idx, "is_attack"]

# inject a small amount of missing values to make EDA realistic
for col in ["duration", "src_bytes", "dst_bytes", "dst_host_count"]:
    mask = np.random.rand(len(df)) < 0.01
    df.loc[mask, col] = np.nan

# shuffle rows
df = df.sample(frac=1, random_state=42).reset_index(drop=True)

df.to_csv("network_attack_dataset.csv", index=False)
print("Dataset generated:", df.shape)
print(df["attack_type"].value_counts())
