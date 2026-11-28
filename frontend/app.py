import os 
import requests
import pandas as pd
import streamlit as st

API = os.environ.get("API_URL", "http://127.0.0.1:8000/api")

st.set_page_config(page_title="Campus Security", page_icon="🛡️", layout="wide")


# ---------- Helper functions that talk to Django ----------

def api_login(username, password):
    try:
        r = requests.post(f"{API}/login/",
                          json={"username": username, "password": password}, timeout=90)
        return r.status_code, r.json()
    except requests.exceptions.RequestException:
        return 0, {"error": "Cannot reach the server. It may be waking up. Wait a minute and try again."}

def api_get(path):
    headers = {"Authorization": f"Token {st.session_state['token']}"}
    return requests.get(f"{API}/{path}", headers=headers, timeout=10)


def api_post(path, data=None):
    headers = {"Authorization": f"Token {st.session_state['token']}"}
    return requests.post(f"{API}/{path}", json=data or {}, headers=headers, timeout=10)


def logout():
    try:
        api_post("logout/")
    except Exception:
        pass
    for key in ["token", "username", "role"]:
        st.session_state.pop(key, None)
    st.rerun()


# ---------- Login page ----------

def show_login():
    st.title("🛡️ Campus Security System")
    st.subheader("Please log in")

    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Login")

    if submitted:
        if not username or not password:
            st.warning("Enter both username and password.")
            return
        status, data = api_login(username, password)
        if status == 200:
            st.session_state["token"] = data["token"]
            st.session_state["username"] = data["username"]
            st.session_state["role"] = data["role"]
            st.rerun()
        else:
            st.error(data.get("error", "Login failed"))


# ---------- Page for students and faculty ----------

def show_user_page():
    st.header("My Activity")

    with st.form("activity_form"):
        action = st.selectbox("Action", ["view_grades", "download_file", "view_timetable", "update_profile"])
        details = st.text_input("Details (optional)")
        send = st.form_submit_button("Record activity")
    if send:
        r = api_post("activity/", {"action": action, "details": details})
        if r.status_code == 201:
            st.success("Activity recorded")
        else:
            st.error("Could not save activity")

    r = api_get("activity/")
    if r.status_code == 200 and r.json():
        st.dataframe(pd.DataFrame(r.json()), use_container_width=True)


# ---------- Admin dashboard ----------

def tab_overview():
    r = api_get("admin/summary/")
    if r.status_code != 200:
        st.error("You are not allowed to see this page.")
        return
    s = r.json()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total users", s["total_users"])
    c2.metric("Logins (24h)", s["logins_24h"])
    c3.metric("Failed logins (24h)", s["failed_logins_24h"])
    c4.metric("Anomalies (24h)", s["anomalies_24h"])

    c5, c6, c7, _ = st.columns(4)
    c5.metric("Open alerts", s["open_alerts"])
    c6.metric("High severity", s["high_alerts"])
    c7.metric("Blocked IPs", s["blocked_ips"])

    st.divider()
    r = api_get("admin/stats/")
    if r.status_code != 200:
        return
    stats = r.json()

    left, right = st.columns(2)

    with left:
        st.subheader("Logins per hour (last 24h)")
        if stats["timeline"]:
            df = pd.DataFrame(stats["timeline"])
            df["hour"] = pd.to_datetime(df["hour"])
            df["type"] = df["success"].map({True: "Successful", False: "Failed"})
            chart = df.pivot_table(index="hour", columns="type", values="count",
                                   aggfunc="sum", fill_value=0)
            st.bar_chart(chart)
        else:
            st.info("No login data in the last 24 hours.")

    with right:
        st.subheader("Open alerts by severity")
        if stats["severity"]:
            df = pd.DataFrame(stats["severity"]).set_index("severity")
            st.bar_chart(df)
        else:
            st.info("No open alerts.")


def tab_alerts():
    st.subheader("Security alerts")

    col1, col2 = st.columns(2)
    severities = col1.multiselect("Severity", ["high", "medium", "low"],
                                  default=["high", "medium", "low"])
    only_open = col2.checkbox("Show only unresolved", value=True)

    path = "admin/alerts/?unresolved=true" if only_open else "admin/alerts/"
    r = api_get(path)
    if r.status_code != 200:
        st.error("Could not load alerts.")
        return
    data = r.json()
    if not data:
        st.info("No alerts found.")
        return

    df = pd.DataFrame(data)
    df = df[df["severity"].isin(severities)]
    if df.empty:
        st.info("No alerts match this filter.")
        return

    st.dataframe(df, use_container_width=True, hide_index=True)

    st.markdown("#### Resolve an alert")
    open_ids = df[~df["is_resolved"]]["id"].tolist()
    if open_ids:
        alert_id = st.selectbox("Alert ID", open_ids)
        if st.button("Mark as resolved"):
            res = api_post(f"admin/alerts/{alert_id}/resolve/")
            if res.status_code == 200:
                st.success(f"Alert {alert_id} resolved.")
                st.rerun()
            else:
                st.error("Could not resolve the alert.")
    else:
        st.caption("All alerts shown here are already resolved.")


def tab_login_logs():
    st.subheader("Recent login attempts")
    r = api_get("admin/login-logs/")
    if r.status_code != 200:
        st.error("Could not load login logs.")
        return
    data = r.json()
    if not data:
        st.info("No login attempts yet.")
        return

    df = pd.DataFrame(data)
    result = st.radio("Show", ["All", "Failed only", "Successful only"], horizontal=True)
    if result == "Failed only":
        df = df[~df["success"]]
    elif result == "Successful only":
        df = df[df["success"]]
    st.dataframe(df, use_container_width=True, hide_index=True)


def tab_ip_monitor():
    st.subheader("IP address monitor")
    r = api_get("admin/ip-logs/")
    if r.status_code != 200:
        st.error("Could not load IP logs.")
        return
    data = r.json()
    if not data:
        st.info("No IP records yet.")
        return

    df = pd.DataFrame(data)
    st.dataframe(df, use_container_width=True, hide_index=True)

    st.markdown("#### Block or unblock an IP")
    st.caption("Do not block 127.0.0.1 while testing. It is your own computer.")
    options = {f"{row['ip_address']}  ({'BLOCKED' if row['is_blocked'] else 'active'})": row["id"]
               for _, row in df.iterrows()}
    choice = st.selectbox("IP address", list(options.keys()))
    if st.button("Toggle block"):
        res = api_post(f"admin/ip-logs/{options[choice]}/toggle-block/")
        if res.status_code == 200:
            st.success("IP status updated.")
            st.rerun()
        else:
            st.error("Could not update the IP.")


def show_admin_page():
    st.title("🛡️ Admin Security Dashboard")
    if st.button("🔄 Refresh data"):
        st.rerun()

    tab1, tab2, tab3, tab4 = st.tabs(["Overview", "Alerts", "Login Logs", "IP Monitor"])
    with tab1:
        tab_overview()
    with tab2:
        tab_alerts()
    with tab3:
        tab_login_logs()
    with tab4:
        tab_ip_monitor()


# ---------- Main ----------

if "token" not in st.session_state:
    show_login()
else:
    st.sidebar.write(f"👤 **{st.session_state['username']}**")
    st.sidebar.write(f"Role: {st.session_state['role']}")
    if st.sidebar.button("Logout"):
        logout()

    if st.session_state["role"] == "admin":
        show_admin_page()
    else:
        show_user_page()