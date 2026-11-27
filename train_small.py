import os
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score, precision_score, recall_score

FEATURES = ["hour", "failed_user", "failed_ip", "distinct_ips", "activities"]

f = pd.read_csv("data/campus_logins_small.csv")

# 1. Normal IPs vs attack IPs
print("1) Average of each feature (False = normal IP, True = attack IP)")
print(f.groupby("attack_ip")[FEATURES].mean().round(2))
print("\n   Percent of logins that failed")
print(f.groupby("attack_ip")["success"].apply(lambda s: round((~s).mean() * 100, 1)))

# 2. Time split: first 70% train, last 30% test
cut = int(len(f) * 0.7)
train, test = f.iloc[:cut], f.iloc[cut:]
train_normal = train[~train["attack_ip"]]
print(f"\n2) Training rows (normal IPs only): {len(train_normal)}")
print(f"   Test rows: {len(test)} (attack-IP rows in test: {int(test['attack_ip'].sum())})")

# 3. Train
model = IsolationForest(n_estimators=200, contamination=0.02,
                        random_state=42, n_jobs=-1)
model.fit(train_normal[FEATURES])

# 4. Test
X = test[FEATURES]
y = test["attack_ip"].astype(int)
score = -model.decision_function(X)
pred = (model.predict(X) == -1).astype(int)

print("\n3) Results on the test part")
print(f"   AUC score    : {roc_auc_score(y, score):.3f}")
print(f"   Rows flagged : {pred.mean() * 100:.1f}% of all test rows")
print(f"   Precision    : {precision_score(y, pred, zero_division=0):.3f}")
print(f"   Recall       : {recall_score(y, pred, zero_division=0):.3f}")

tk = test[test["takeover"]]
if len(tk):
    flagged = int((model.predict(tk[FEATURES]) == -1).sum())
    print(f"\n4) Account-takeover rows in test: {len(tk)} | flagged: {flagged}")

os.makedirs("backend/ml_models", exist_ok=True)
joblib.dump(model, "backend/ml_models/isolation_forest_small.joblib")
print("\nSaved: backend/ml_models/isolation_forest_small.joblib")