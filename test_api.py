# test_api.py - Complete API test script

import requests
import json

# Base URL
BASE_URL = "http://localhost:5000/api"

print("=" * 50)
print("🛡️  SENTINEL API TEST")
print("=" * 50)

# Step 1: Register a new user (use a unique email each time)
print("\n1. Registering user...")
register_data = {
    "username": "testuser2",
    "email": "testuser2@example.com",
    "password": "test123"
}
response = requests.post(f"{BASE_URL}/auth/register", json=register_data)
print(f"   Status: {response.status_code}")
print(f"   Response: {response.json()}")

# Step 2: Login to get token
print("\n2. Logging in...")
login_data = {
    "email": "testuser2@example.com",
    "password": "test123"
}
response = requests.post(f"{BASE_URL}/auth/login", json=login_data)
print(f"   Status: {response.status_code}")
result = response.json()
print(f"   Response: {result}")

if "access_token" in result:
    token = result["access_token"]
    print(f"   ✅ Token received (first 50 chars): {token[:50]}...")
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Step 3: Analyze safe content
    print("\n3. Analyzing SAFE content...")
    safe_text = "Hello, how are you doing today? The weather is nice."
    response = requests.post(
        f"{BASE_URL}/analysis/analyze",
        headers=headers,
        json={"text": safe_text}
    )
    print(f"   Status: {response.status_code}")
    print(f"   Result: {json.dumps(response.json(), indent=2)}")
    
    # Step 4: Analyze risky content (hate speech)
    print("\n4. Analyzing RISKY content (Hate Speech)...")
    risky_text = "I will kill all members of that tribe"
    response = requests.post(
        f"{BASE_URL}/analysis/analyze",
        headers=headers,
        json={"text": risky_text}
    )
    print(f"   Status: {response.status_code}")
    print(f"   Result: {json.dumps(response.json(), indent=2)}")
    
    # Step 5: Analyze child solicitation content
    print("\n5. Analyzing RISKY content (Child Solicitation)...")
    risky_text2 = "Hey young girl, can we meet privately?"
    response = requests.post(
        f"{BASE_URL}/analysis/analyze",
        headers=headers,
        json={"text": risky_text2}
    )
    print(f"   Status: {response.status_code}")
    print(f"   Result: {json.dumps(response.json(), indent=2)}")
    
    # Step 6: Get dashboard stats
    print("\n6. Getting dashboard stats...")
    response = requests.get(
        f"{BASE_URL}/dashboard/stats",
        headers=headers
    )
    print(f"   Status: {response.status_code}")
    print(f"   Stats: {json.dumps(response.json(), indent=2)}")
    
    # Step 7: Get legal guidelines
    print("\n7. Getting legal guidelines...")
    response = requests.get(
        f"{BASE_URL}/dashboard/legal-guidelines",
        headers=headers
    )
    print(f"   Status: {response.status_code}")
    guidelines = response.json()
    print(f"   Found {len(guidelines)} legal guidelines")
    for g in guidelines[:3]:  # Show first 3
        print(f"   - {g['ActName']} Section {g['Section']}: {g['Description'][:50]}...")
    
else:
    print("   ❌ Login failed - no token received")

print("\n" + "=" * 50)
print("✅ API TEST COMPLETE")
print("=" * 50)