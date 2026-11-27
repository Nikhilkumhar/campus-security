import os
import numpy as np
import pandas as pd

rng = np.random.default_rng(42)
N = 2000
n_attack = int(N * 0.06)      # brute-force rows
n_takeover = 20               # account-takeover rows
n_normal = N - n_attack - n_takeover

# Normal users: daytime, few failures
normal = pd.DataFrame({
    "hour": np.clip(rng.normal(13, 3, n_normal), 7, 21).astype(int),
    "failed_user": rng.poisson(0.3, n_normal),
    "failed_ip": rng.poisson(0.3, n_normal),
    "distinct_ips": rng.choice([0, 1, 2], n_normal, p=[0.2, 0.75, 0.05]),
    "activities": rng.poisson(3, n_normal),
    "success": rng.random(n_normal) < 0.93,
    "attack_ip": False,
    "takeover": False,
})

# Brute force: many failed logins, any hour, no activity
attack = pd.DataFrame({
    "hour": rng.integers(0, 24, n_attack),
    "failed_user": rng.integers(5, 40, n_attack),
    "failed_ip": rng.integers(8, 60, n_attack),
    "distinct_ips": rng.choice([0, 1], n_attack),
    "activities": 0,
    "success": False,
    "attack_ip": True,
    "takeover": False,
})

# Account takeover: odd hour, many IPs, many actions, login succeeds
takeover = pd.DataFrame({
    "hour": rng.integers(0, 5, n_takeover),
    "failed_user": rng.integers(3, 8, n_takeover),
    "failed_ip": rng.integers(0, 3, n_takeover),
    "distinct_ips": rng.integers(3, 6, n_takeover),
    "activities": rng.integers(10, 25, n_takeover),
    "success": True,
    "attack_ip": False,
    "takeover": True,
})

df = pd.concat([normal, attack, takeover], ignore_index=True)
df = df.sample(frac=1, random_state=42).reset_index(drop=True)
df["ts"] = pd.date_range("2026-11-01", periods=len(df), freq="20min")

os.makedirs("data", exist_ok=True)
df.to_csv("data/campus_logins_small.csv", index=False)
print(df.shape, "saved to data/campus_logins_small.csv")
print(df[["attack_ip", "takeover"]].sum().to_dict())