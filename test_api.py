import requests

BASE = "http://127.0.0.1:8000/api"

# 1. Register
r = requests.post(f"{BASE}/register/", json={
    "username": "student1",
    "password": "Test@12345",
    "email": "student1@college.edu",
    "role": "student",
    "department": "Computer Science",
})
print("Register:", r.status_code, r.json())

# 2. Wrong password (this should be saved as a FAILED login)
r = requests.post(f"{BASE}/login/", json={"username": "student1", "password": "wrongpass"})
print("Bad login:", r.status_code, r.json())

# 3. Correct login
r = requests.post(f"{BASE}/login/", json={"username": "student1", "password": "Test@12345"})
print("Login:", r.status_code, r.json())
token = r.json()["token"]
headers = {"Authorization": f"Token {token}"}

# 4. Record an activity
r = requests.post(f"{BASE}/activity/", json={"action": "view_grades", "details": "Semester 3"}, headers=headers)
print("Activity saved:", r.status_code, r.json())

# 5. List my activities
r = requests.get(f"{BASE}/activity/", headers=headers)
print("My activities:", r.json())

# 6. Logout
r = requests.post(f"{BASE}/logout/", headers=headers)
print("Logout:", r.status_code, r.json())