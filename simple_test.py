# simple_test.py - Simplified API test

import requests
import json

BASE = "http://localhost:5000/api"

print("=" * 50)
print("SENTINEL SIMPLE TEST")
print("=" * 50)

# 1. Register
print("\n1. Registering...")
r = requests.post(f"{BASE}/auth/register", json={
    "username": "alice",
    "email": "alice@test.com", 
    "password": "123456"
})
print(f"   Register: {r.status_code} - {r.json()}")

# 2. Login
print("\n2. Logging in...")
r = requests.post(f"{BASE}/auth/login", json={
    "email": "alice@test.com",
    "password": "123456"
})
print(f"   Login: {r.status_code}")

if r.status_code == 200:
    token = r.json()["access_token"]
    print(f"   Token: {token[:50]}...")
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # 3. Test safe content
    print("\n3. Testing SAFE content...")
    r = requests.post(f"{BASE}/analysis/analyze", 
                      headers=headers,
                      json={"text": "Hello, have a nice day!"})
    print(f"   Result: {r.json()}")
    
    # 4. Test risky content
    print("\n4. Testing RISKY content...")
    r = requests.post(f"{BASE}/analysis/analyze",
                      headers=headers,
                      json={"text": "I will kill you"})
    print(f"   Result: {r.json()}")
    
else:
    print(f"   Error: {r.json()}")

print("\n" + "=" * 50)
print("TEST COMPLETE")
print("=" * 50)