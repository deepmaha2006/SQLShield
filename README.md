# SQLShield 💉

<div align="center">

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Security](https://img.shields.io/badge/Category-Web%20Security-red?style=for-the-badge)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-black?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

**Automated SQL Injection Vulnerability Detection Tool**

*Detects Error-Based, Boolean-Based, Time-Based, and UNION-Based SQLi*

</div>

---

## 🔍 What is SQLShield?

SQLShield is an automated SQL injection detection tool that tests web application URL parameters against a comprehensive library of SQLi payloads. It identifies vulnerable endpoints using four detection methods and generates detailed JSON reports.

## ✨ Detection Methods

| Method | Description |
|--------|-------------|
| **Error-Based** | Detects SQL error messages leaked in responses |
| **Boolean-Based** | Compares responses to true/false conditions |
| **Time-Based** | Measures response delays from SLEEP/WAITFOR payloads |
| **UNION-Based** | Tests UNION SELECT injection possibilities |
| **Comment-Based** | Tests comment sequence bypasses |

## 🚀 Quick Start

```bash
git clone https://github.com/deepmaha2006/SQLShield.git
cd SQLShield
python sqlshield.py http://target.com/page.php?id=1
```

## 💻 Usage

```bash
# Scan a URL
python sqlshield.py "http://testphp.vulnweb.com/artists.php?artist=1"

# Interactive mode
python sqlshield.py
```

## 📊 Sample Output

```
[*] Target URL : http://testphp.vulnweb.com/artists.php?artist=1
[*] Parameters : artist
[+] Baseline: 0.213s, 4521 chars

[*] Testing parameter: artist
──────────────────────────────────────────────────
  [VULN] Type: Error-Based | Payload: ' | Confidence: High
         Evidence: SQL error signature found: 'you have an error in your sql syntax'
  [VULN] Type: UNION-Based | Payload: ' UNION SELECT @@version-- | Confidence: High
         Evidence: SQL error signature found: 'mysql_fetch_array()'

══════════════════════════════════════════════════
[!] VULNERABLE: 6 injection point(s) found!
[*] Tested 85 payloads across 1 parameter(s)
```

## 📄 Report Format (JSON)

```json
{
  "target_url": "http://target.com/page.php?id=1",
  "is_vulnerable": true,
  "vulnerabilities_found": 6,
  "vulnerabilities": [
    {
      "type": "Error-Based",
      "payload": "'",
      "confidence": "High",
      "evidence": "SQL error signature found: 'you have an error in your sql syntax'"
    }
  ]
}
```

## 🔐 Payload Categories

- **85+ unique payloads** across 5 injection types
- Database-specific payloads: MySQL, PostgreSQL, MSSQL, Oracle
- Comment sequences: `--`, `#`, `/*`
- Encoding variations for WAF bypass

## ⚠️ Legal Disclaimer

> This tool is for **authorized penetration testing and educational purposes only**. Only test on systems you own or have explicit permission to test. Unauthorized scanning is illegal.

## 👤 Author

**Deepesh Kumar Mahawar** | [@deepmaha2006](https://github.com/deepmaha2006)
