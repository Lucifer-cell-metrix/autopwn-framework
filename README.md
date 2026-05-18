# Autopwn Framework v6.0

A fully automated, modular web pentesting framework designed to quickly scan, detect, and exploit common web vulnerabilities. Built specifically for educational environments and lab use (such as DVWA).

## Features

The framework acts as a complete penetration testing pipeline, covering 8 distinct phases:

- **Phase 0 - Parameter Discovery:** Automatically discover vulnerable endpoints and parameters.
- **Phase 1 - Reconnaissance:** Directory and file brute-forcing to uncover hidden paths.
- **Phase 2 - SQL Injection (SQLi):** Automated detection and data extraction (dumps databases, tables, and credentials).
- **Phase 3 - Cross-Site Scripting (XSS):** Tests for both Reflected and Stored XSS vulnerabilities.
- **Phase 4 - Command Injection:** Injects OS commands and extracts execution output directly from the target.
- **Phase 5 - Directory Traversal:** Attempts Local File Inclusion (LFI) to read sensitive system files (e.g., `/etc/passwd`).
- **Phase 6 - File Upload:** Tests upload forms with various malicious file extensions and wrappers.
- **Phase 7 - Open Redirect:** Detects unsafe URL redirections.
- **Phase 8 - Hash Cracking:** Built-in MD5 dictionary cracker to automatically crack hashes dumped during the SQLi phase.
- **Reporting:** Automatically generates comprehensive, timestamped pentest reports containing summaries, payloads used, and extracted data.

## Demonstration

Watch the tool in action:

<video src="Screen Recording 2026-05-18 024758.mp4" controls="controls" style="max-width: 100%;">
  Your browser does not support the video tag.
</video>

## Installation & Setup

1. Clone the repository
2. Install dependencies:
   ```bash
   pip install requests colorama
   ```
3. Ensure you have a `payloads` directory in the same folder as the script containing your wordlists (e.g., `sqlpaylods.txt`, `xsspaylod.txt`).

## Usage

Run the script interactively:

```bash
python autopwn.py
```

1. **Setup Target & Login:** Provide the base URL and authenticate (via username/password or cookie).
2. **Execute Phases:** Select the phases you wish to run from the interactive menu. If targeting DVWA, the tool will automatically select the correct default endpoints for each vulnerability type.
3. **View Summary:** Generate a final summary and save the comprehensive report to disk.

## Disclaimer

**For Educational / Lab Use Only.** 
This tool was created for use in authorized, controlled environments. Do not use this framework against targets you do not have explicit permission to test.
