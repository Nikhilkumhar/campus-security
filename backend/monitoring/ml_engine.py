import os
from datetime import timedelta

import joblib
import numpy as np
import pandas as pd
from django.conf import settings
from django.utils import timezone
from sklearn.ensemble import IsolationForest

from .models import LoginLog, ActivityLog, ThreatAnalysis, SecurityAlert

MODEL_DIR = os.path.join(settings.BASE_DIR, 'ml_models')
MODEL_PATH = os.path.join(MODEL_DIR, 'isolation_forest.joblib')

# Small training CSV: campus_security/data/campus_logins_small.csv
CSV_PATH = os.path.join(os.path.dirname(settings.BASE_DIR), 'data', 'campus_logins_small.csv')
FEATURES = ['hour', 'failed_user', 'failed_ip', 'distinct_ips', 'activities']

SEVERITY_RANK = {'low': 1, 'medium': 2, 'high': 3}

# Rule: this many login attempts within the window is always suspicious
RAPID_LIMIT = 10
RAPID_WINDOW_SECONDS = 60

_model = None  # kept in memory so we don't reload the file every time


def build_features(user, username, ip):
    """Turn the current situation into 5 numbers the model understands."""
    now = timezone.now()
    ten_min_ago = now - timedelta(minutes=10)
    hour_ago = now - timedelta(hours=1)

    hour = timezone.localtime(now).hour

    failed_user = LoginLog.objects.filter(
        username_tried=username, success=False, timestamp__gte=ten_min_ago
    ).count()

    failed_ip = 0
    if ip:
        failed_ip = LoginLog.objects.filter(
            ip_address=ip, success=False, timestamp__gte=ten_min_ago
        ).count()

    distinct_ips = 0
    activities = 0
    if user:
        distinct_ips = LoginLog.objects.filter(
            user=user, success=True, timestamp__gte=hour_ago
        ).values('ip_address').distinct().count()
        activities = ActivityLog.objects.filter(
            user=user, timestamp__gte=ten_min_ago
        ).count()

    return [hour, failed_user, failed_ip, distinct_ips, activities]


def count_rapid_attempts(username, ip):
    """Count ALL login attempts (good or bad) in the last minute."""
    since = timezone.now() - timedelta(seconds=RAPID_WINDOW_SECONDS)
    by_user = LoginLog.objects.filter(
        username_tried=username, timestamp__gte=since
    ).count()
    by_ip = 0
    if ip:
        by_ip = LoginLog.objects.filter(
            ip_address=ip, timestamp__gte=since
        ).count()
    return by_user, by_ip


def generate_normal_data(n=1000):
    """Fallback: fake 'normal' behavior if the CSV is missing."""
    rng = np.random.default_rng(42)
    hour = np.clip(rng.normal(13, 3, n), 7, 21).astype(int)
    failed_user = rng.poisson(0.2, n)
    failed_ip = rng.poisson(0.3, n)
    distinct_ips = rng.choice([0, 1, 2], size=n, p=[0.2, 0.75, 0.05])
    activities = rng.poisson(3, n)
    return np.column_stack([hour, failed_user, failed_ip, distinct_ips, activities])


def load_training_data():
    """Read normal behavior from the small CSV (falls back to fake data)."""
    if os.path.exists(CSV_PATH):
        df = pd.read_csv(CSV_PATH)
        normal = df[(~df['attack_ip']) & (~df['takeover'])]
        print(f"Training on {len(normal)} normal rows from {CSV_PATH}")
        return normal[FEATURES].to_numpy()
    print("CSV not found - using generated data instead")
    return generate_normal_data()


def train_and_save():
    global _model
    X = load_training_data()
    model = IsolationForest(n_estimators=200, contamination=0.02, random_state=42)
    model.fit(X)
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    _model = model
    return model


def load_model():
    global _model
    if _model is None:
        if not os.path.exists(MODEL_PATH):
            return None
        _model = joblib.load(MODEL_PATH)
    return _model


def explain(features):
    """Plain-English reasons, so the admin understands the alert."""
    hour, failed_user, failed_ip, distinct_ips, activities = features
    reasons = []
    if failed_user >= 3:
        reasons.append(f"{failed_user} failed logins for this account in 10 minutes")
    if failed_ip >= 3:
        reasons.append(f"{failed_ip} failed logins from this IP in 10 minutes")
    if hour < 5 or hour >= 23:
        reasons.append(f"activity at an unusual hour ({hour}:00)")
    if distinct_ips >= 3:
        reasons.append(f"logins from {distinct_ips} different IPs within an hour")
    if activities >= 15:
        reasons.append(f"{activities} actions in 10 minutes")
    return reasons


def analyze_event(user, username, ip, login_log=None, activity_log=None):
    """Score one event. Create (or update) an alert if it looks suspicious."""
    model = load_model()

    features = build_features(user, username, ip)

    # ---- ML score (if the model is missing, only the rule below can fire) ----
    if model is not None:
        X = np.array([features])
        score = float(model.decision_function(X)[0])  # lower = more unusual
        is_anomaly = bool(model.predict(X)[0] == -1)
    else:
        score = 0.0
        is_anomaly = False

    # ---- Rule: 10 or more login attempts within 1 minute ----
    rapid_user = rapid_ip = 0
    if login_log is not None:
        rapid_user, rapid_ip = count_rapid_attempts(username, ip)
    rapid = rapid_user >= RAPID_LIMIT or rapid_ip >= RAPID_LIMIT

    if model is None and not rapid:
        return None  # nothing to record

    # Every event is saved, so the full history is kept
    threat = ThreatAnalysis.objects.create(
        user=user,
        login_log=login_log,
        activity_log=activity_log,
        anomaly_score=score,
        is_anomaly=is_anomaly or rapid,
    )

    if is_anomaly or rapid:
        # High if the score is very low OR there are many failed logins
        if score < -0.12 or features[1] >= 8 or features[2] >= 8:
            severity = 'high'
        elif score < -0.05:
            severity = 'medium'
        else:
            severity = 'low'

        reasons = []
        if rapid:
            severity = 'high'
            if rapid_user >= RAPID_LIMIT:
                reasons.append(
                    f"{rapid_user} login attempts for this account within 1 minute "
                    f"(possible automated attack)")
            if rapid_ip >= RAPID_LIMIT:
                reasons.append(
                    f"{rapid_ip} login attempts from this IP within 1 minute "
                    f"(possible automated attack)")
        reasons += explain(features)

        # Successful login, but the account itself has no failures:
        # the warning comes only from other attempts on a shared IP
        if (not rapid and login_log and login_log.success and features[1] < 3):
            if severity == 'high':
                severity = 'medium'
            reasons.insert(0, "successful login with no failures on this account")

        if not reasons:
            reasons = ["unusual combination of behavior"]

        label = username or 'Unknown user'
        message = f"{label}: " + "; ".join(reasons)
        now = timezone.now()

        # Is there already an open alert for this name + IP in the last 10 minutes?
        existing = SecurityAlert.objects.filter(
            is_resolved=False,
            ip_address=ip,
            created_at__gte=now - timedelta(minutes=10),
            message__startswith=f"{label}:",
        ).order_by('-created_at').first()

        if existing:
            # Update it instead of creating a duplicate; never lower the severity
            if SEVERITY_RANK[existing.severity] > SEVERITY_RANK[severity]:
                severity = existing.severity
            SecurityAlert.objects.filter(pk=existing.pk).update(
                threat=threat,
                user=user or existing.user,
                severity=severity,
                message=message,
                created_at=now,   # moves it to the top of the list
            )
        else:
            SecurityAlert.objects.create(
                user=user,
                threat=threat,
                alert_type='Suspicious activity detected',
                severity=severity,
                message=message,
                ip_address=ip,
            )
    return threat