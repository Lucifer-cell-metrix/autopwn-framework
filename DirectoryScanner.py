import requests

# ✅ COOKIES HERE
cookies = {
    "PHPSESSID":"llkkbinpl49hm5m1vl197kng06",        
    "security": "low"
}

base_url = "http://localhost/dvwa/"

dirs = [
    "admin", "login", "dashboard",
    "backup", "config", ".env",
    "phpinfo.php", "setup.php",
    "upload", "images", "vulnerabilities",
    "about.php", "logout.php"
]

print("[*] Scanning DVWA directories...")
print("-" * 40)

for directory in dirs:
    url = base_url + directory
    
    # ✅ cookies=cookies IN REQUEST
    response = requests.get(url, cookies=cookies)
    
    if response.status_code == 200:
        print(f"[FOUND!]    {url}")
    elif response.status_code == 403:
        print(f"[FORBIDDEN] {url} ← exists!")
    elif response.status_code == 302:
        print(f"[REDIRECT]  {url}")
    else:
        print(f"[NOT FOUND] {url}")