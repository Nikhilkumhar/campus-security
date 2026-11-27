# 🛡️ Campus Security System

A security monitoring system for a college campus. It records logins and user activity, uses machine learning (Isolation Forest) to spot suspicious behavior, and shows alerts on an admin dashboard.

## Features

- Register, login and logout with token authentication
- Roles: student, faculty and admin
- Every login attempt (successful or failed) is logged
- Every user activity is logged
- IP address tracking, with admin block and unblock
- Isolation Forest anomaly detection, with plain-English reasons for each alert
- Security alerts with severity levels (low, medium, high)
- Admin dashboard: overview charts, alert filters, resolve button, login logs and IP monitor

## Technology Stack

| Part | Technology | Purpose |
|---|---|---|
| Frontend | Streamlit | Login page and admin dashboard |
| Backend | Django + Django REST Framework | Authentication, APIs, business logic |
| Database | SQLite | Users, logs, alerts |
| Machine Learning | Scikit-learn | Isolation Forest anomaly detection |
| Data processing | Pandas + NumPy | Training data and dashboard tables |

## Architecture

```
Streamlit Frontend  (login, dashboard)
        |
        |  REST API (HTTP + token)
        v
Django REST API  (authentication, logging, admin APIs)
        |                     |
        v                     v
   SQLite database       ML Engine (Isolation Forest)
```

**Key design rule:** Django is the only component that talks to SQLite. Streamlit only calls Django through REST APIs, so the database has a single owner.

## Project Structure

```
campus_security/
├── venv/
├── requirements.txt
├── README.md
├── DEMO_GUIDE.md
├── test_api.py              # tests register, login, activity, logout
├── test_ml.py               # simulates a brute-force attack
├── frontend/
│   └── app.py               # Streamlit app
└── backend/
    ├── manage.py
    ├── db.sqlite3
    ├── ml_models/
    │   └── isolation_forest.joblib
    ├── backend/             # Django project settings and urls
    └── monitoring/
        ├── models.py        # database tables
        ├── serializers.py
        ├── views.py         # API endpoints
        ├── urls.py
        ├── permissions.py   # admin-only access
        ├── utils.py         # IP helpers
        ├── ml_engine.py     # Isolation Forest logic
        └── management/commands/train_model.py
```

## Database Tables

| Table | Purpose |
|---|---|
| User (Django) + UserProfile | Accounts and roles (student, faculty, admin) |
| LoginLog | Every login attempt with IP and result |
| ActivityLog | Actions performed by users |
| IPLog | Request and failed-attempt counts per IP, block status |
| ThreatAnalysis | ML score for each event |
| SecurityAlert | Alerts shown to the admin |

## Setup

### 1. Create and activate a virtual environment

```bash
python -m venv venv
venv\Scripts\activate          # Windows
source venv/bin/activate       # Mac/Linux
```

### 2. Install libraries

```bash
pip install django djangorestframework streamlit scikit-learn pandas numpy requests
```

Or, if you have a `requirements.txt`:

```bash
pip install -r requirements.txt
```

### 3. Prepare the database

```bash
cd backend
python manage.py migrate
python manage.py createsuperuser
```

### 4. Train the ML model

```bash
python manage.py train_model
```

This creates `ml_models/isolation_forest.joblib`.

### 5. Give your admin account a role (optional)

Superusers are treated as admins automatically. To add a profile anyway, open `http://127.0.0.1:8000/admin/`, go to **User profiles → Add**, choose your user and set the role to **admin**.

## Running the Project

Use two terminals, both with the virtual environment active.

**Terminal 1: Django backend**

```bash
cd backend
python manage.py runserver
```

**Terminal 2: Streamlit frontend**

```bash
streamlit run frontend/app.py
```

If the `streamlit` command is not found, use `python -m streamlit run frontend/app.py`.

Open **http://localhost:8501** in your browser.

## API Endpoints

Base URL: `http://127.0.0.1:8000/api/`

### Public

| Method | Endpoint | Description |
|---|---|---|
| POST | `register/` | Create a student or faculty account |
| POST | `login/` | Log in and receive a token |

### Logged-in users (header: `Authorization: Token <token>`)

| Method | Endpoint | Description |
|---|---|---|
| POST | `logout/` | Log out and delete the token |
| GET | `activity/` | List your latest 50 activities |
| POST | `activity/` | Record an activity |

### Admin only

| Method | Endpoint | Description |
|---|---|---|
| GET | `admin/summary/` | Dashboard numbers |
| GET | `admin/stats/` | Chart data |
| GET | `admin/alerts/` | List alerts (`?unresolved=true` to filter) |
| POST | `admin/alerts/<id>/resolve/` | Resolve an alert |
| GET | `admin/login-logs/` | Recent login attempts |
| GET | `admin/ip-logs/` | IP activity records |
| POST | `admin/ip-logs/<id>/toggle-block/` | Block or unblock an IP |

## How the ML Detection Works

For each login or activity, the system builds 5 numbers:

1. Hour of the day
2. Failed logins for this account in the last 10 minutes
3. Failed logins from this IP in the last 10 minutes
4. Different IPs used by this account in the last hour
5. Number of actions in the last 10 minutes

An **Isolation Forest** model, trained on simulated normal behavior, scores these numbers. Unusual combinations get a low score and are flagged as anomalies. Each anomaly creates a `ThreatAnalysis` row and a `SecurityAlert` with a readable reason, for example:

> student1: 5 failed logins for this account in 10 minutes; 5 failed logins from this IP in 10 minutes

Severity depends on the score: below -0.15 is **high**, below -0.05 is **medium**, otherwise **low**.

If the ML part fails for any reason, users can still log in. The error is only printed in the Django terminal.

## Testing

```bash
python test_api.py     # checks register, login, activity, logout
python test_ml.py      # simulates 10 wrong passwords, then a normal login
```

After `test_ml.py`, check **Security alerts** in the Django admin page or the Alerts tab in the dashboard.

## Troubleshooting

| Problem | Fix |
|---|---|
| `streamlit` is not recognized | Run `pip install streamlit` inside the venv, or use `python -m streamlit run frontend/app.py` |
| "Cannot reach the Django server" | Start Django with `python manage.py runserver` |
| `http://127.0.0.1:8000/` shows "Page not found" | Normal. Use `/admin/` or `/api/...` |
| No alerts appear | Run `python manage.py train_model`, then run `test_ml.py` again |
| "ML error:" in the Django terminal | Paste the full line and check that `ml_models/isolation_forest.joblib` exists |
| Admin page says "not allowed" | Log in with a superuser, or give the user a profile with role **admin** |
| You blocked `127.0.0.1` and cannot log in | Open `/admin/`, go to **IP logs**, and untick `is_blocked` |
| PowerShell blocks venv activation | Run `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` once |

## Limitations

- The model is trained on **simulated** normal data, not real campus data.
- SQLite is fine for development and a small demo. For heavy concurrent traffic, move to PostgreSQL.
- Django runs in development mode (`DEBUG = True`). Before any real deployment, set `DEBUG = False`, use a secret key from an environment variable, set `ALLOWED_HOSTS`, and use HTTPS.
- Tokens do not expire. Add an expiry or switch to JWT for production.
- Behind a proxy, the `X-Forwarded-For` header can be faked. Only trust it when you control the proxy.

## Future Improvements

- Retrain the model on real logs with a scheduled command
- Auto-block IPs after repeated failures
- Email or SMS notifications for high-severity alerts
- Rate limiting on the login API
- Migrate to PostgreSQL
- User management page for admins