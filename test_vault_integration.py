import urllib.request
import json
import time

BASE_URL = "http://127.0.0.1:8000"

def post(url, data, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{BASE_URL}{url}", data=json.dumps(data).encode("utf-8"), headers=headers)
    try:
        with urllib.request.urlopen(req) as res:
            return res.status, json.loads(res.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))

def get(url, token=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{BASE_URL}{url}", headers=headers)
    try:
        with urllib.request.urlopen(req) as res:
            return res.status, json.loads(res.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))

print("1. Testing Vault status without token...")
status, body = get("/api/vault/status")
print("   Status:", status, body)
assert body.get("authenticated") is False

print("2. Testing Vault logs without token (expect 401)...")
status, body = get("/api/vault/logs")
print("   Status:", status, body)
assert status == 401

print("3. Testing Vault login with WRONG password (expect 401)...")
status, body = post("/api/vault/verify", {"password": "wrongpassword"})
print("   Status:", status, body)
assert status == 401

print("4. Testing Vault login with default password 'admin123' (expect 200)...")
status, body = post("/api/vault/verify", {"password": "admin123"})
print("   Status:", status, "Success:", body.get("success"), "Token exists:", bool(body.get("token")))
assert status == 200 and body.get("success") is True
token = body.get("token")

print("5. Testing Vault status WITH token...")
status, body = get("/api/vault/status", token=token)
print("   Status:", status, body)
assert body.get("authenticated") is True

print("6. Running code analysis to trigger automated audit logging...")
sample_code = """#include <stdio.h>
int main() {
    int user_input;
    scanf("%d", user_input);
    return 0;
}"""
status, body = post("/api/analyze", {"source": sample_code, "language": "c"})
print("   Analysis status:", status, "Issues found:", len(body.get("issues", [])))

time.sleep(0.5)

print("7. Fetching Vault logs with token...")
status, body = get("/api/vault/logs", token=token)
logs = body.get("logs", [])
print("   Logs count in vault:", len(logs))
assert len(logs) >= 1
first_log = logs[0]
print("   Latest log:", first_log["id"], first_log["action"], f"Issues: {first_log['total_issues']}")

print("8. Fetching full details for log", first_log["id"])
status, body = get(f"/api/vault/log?id={first_log['id']}", token=token)
assert body.get("success") is True
log_detail = body.get("log")
print("   Detail issues count:", len(log_detail.get("issues", [])))

print("9. Testing password change...")
status, body = post("/api/vault/change-password", {"old_password": "admin123", "new_password": "vaultSecure2026"}, token=token)
print("   Change password status:", status, body)
assert status == 200 and body.get("success") is True

print("10. Verifying login with NEW password...")
status, body = post("/api/vault/verify", {"password": "vaultSecure2026"})
assert status == 200 and body.get("success") is True
new_token = body.get("token")
print("   New password verified successfully!")

print("11. Resetting password back to 'admin123' for default ease of use...")
status, body = post("/api/vault/change-password", {"old_password": "vaultSecure2026", "new_password": "admin123"}, token=new_token)
assert status == 200 and body.get("success") is True
print("   Reset back to 'admin123' successful!")

print("\n==========================================")
print(">>> ALL VAULT INTEGRATION TESTS PASSED! <<<")
print("==========================================")
