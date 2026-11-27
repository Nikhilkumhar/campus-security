import requests

BASE = "http://127.0.0.1:8000/api"

# Simulate a brute-force attack: 10 wrong passwords in a row
for i in range(10):
    r = requests.post(f"{BASE}/login/", json={"username": "student1", "password": f"wrong{i}"})
    print(f"Attempt {i+1}:", r.status_code)

# A normal login afterwards
r = requests.post(f"{BASE}/login/", json={"username": "student1", "password": "Test@12345"})
print("Normal login:", r.status_code)