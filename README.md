# 🛡️ Attack and Defend Web Application — Bincom Dev Week 3

> **Bincom Dev Cybersecurity Internship | Assignment 3 | June 2026**  
> Objective: Execute real web attacks, build a WAF defence layer, harden a production e-commerce platform, and validate every control.

---

## 📋 Table of Contents

- [Overview](#overview)
- [Environment Setup](#environment-setup)
- [Phase 1 — DVWA Attack Simulation](#phase-1--dvwa-attack-simulation)
- [Phase 1 — ModSecurity WAF Configuration](#phase-1--modsecurity-waf-configuration)
- [Phase 1 — WAF Validation](#phase-1--waf-validation)
- [Phase 2 — PrestaShop Deployment](#phase-2--prestashop-deployment)
- [Phase 2a — Security Checklist](#phase-2a--security-checklist)
- [Phase 2b — PrestaShop Attack Simulation](#phase-2b--prestashop-attack-simulation)
- [Deliverables](#deliverables)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Tools Used](#tools-used)

---

## Overview

This project is a full attack-and-defend web application lab completed as part of the Bincom Dev cybersecurity internship. It covers:

1. **SQL Injection and XSS attacks** against DVWA at security level Low
2. **ModSecurity WAF configuration** with OWASP CRS + 5 custom rules to block all attack vectors
3. **PrestaShop 8.1.7 deployment** on Ubuntu VM (Apache2 + MySQL 8.4.9)
4. **14-item security hardening checklist** executed and validated against the live PrestaShop instance
5. **Attack simulation** against PrestaShop with WAF blocking confirmed via log evidence

**Target:** `http://10.94.200.43` (Ubuntu VM, VirtualBox host-only network)  
**Attacker:** Kali Linux (same host-only network)  
**WAF:** ModSecurity 2.9.12 with custom rules 9500001–9500005

---

## Environment Setup

| Component | Details |
|---|---|
| Target OS | Ubuntu 24.04 LTS (VirtualBox) |
| Web Server | Apache 2.4.66 |
| Database | MySQL 8.4.9 |
| WAF | ModSecurity 2.9.12 + OWASP CRS 3.3.8 |
| Attacker | Kali Linux (VirtualBox, host-only) |
| Network | Host-only: `10.94.200.43` |
| DVWA | `/var/www/html/DVWA` |
| PrestaShop | `/var/www/html/prestashop` |

---

## Phase 1 — DVWA Attack Simulation

DVWA was configured at **Security Level: Low** to demonstrate unmitigated vulnerabilities.

### SQL Injection — Boolean-Based (`' OR '1'='1`)

Payload injected into the User ID field dumped all 5 database records:

```
' OR '1'='1
```

**Result:** Full database dump — admin, Gordon Brown, Hack Me, Pablo Picasso, Bob Smith returned without authentication.

### SQL Injection — UNION-Based (Password Hash Extraction)

```
' UNION SELECT user, password FROM users-- -
```

**Result:** Extracted MD5 password hashes for all 5 users including admin (`5f4dcc3b5aa765d61d8327deb882cf99`).

### XSS Reflected — Cookie Theft

```
<script>alert(document.cookie)</script>
```

**Result:** Session cookie exposed — `PHPSESSID=2984a27a5007a698aa7a5ea8c202b685; security=low`

### XSS Reflected — Custom Payload

```
<script>alert('XSS by CyberRay007')</script>
```

**Result:** JavaScript executed in browser context — alert popup confirmed.

### XSS Stored — Persistent Injection

Payload injected into the guestbook form:

```
<script>alert('stored XSS - Persistent!')</script>
```

**Result:** Script persisted to database and executed on every page load for all visitors.

---

## Phase 1 — ModSecurity WAF Configuration

### Installation

```bash
sudo apt install -y libapache2-mod-security2 modsecurity-crs
sudo a2enmod security2
sudo cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf
sudo sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/modsecurity/modsecurity.conf
```

### OWASP CRS Integration

```bash
sudo ln -s /usr/share/modsecurity-crs /etc/modsecurity/crs
echo 'IncludeOptional /usr/share/modsecurity-crs.load' | sudo tee -a /etc/apache2/mods-enabled/security2.conf
sudo systemctl restart apache2
```

### Custom WAF Rules (`/etc/modsecurity/custom-rules.conf`)

```apache
# Rule 9500001 — Block SQL Injection (libinjection engine)
SecRule ARGS|ARGS_GET|ARGS_POST "@detectSQLi" \
    "id:9500001,phase:2,block,log,msg:'SQLi Blocked',deny,status:403"

# Rule 9500002 — Block XSS (libinjection engine)
SecRule ARGS|ARGS_GET|ARGS_POST "@detectXSS" \
    "id:9500002,phase:2,block,log,msg:'XSS Blocked',deny,status:403"

# Rule 9500003 — Block raw <script> tag injection
SecRule ARGS|ARGS_GET|ARGS_POST "<script" \
    "id:9500003,phase:2,t:lowercase,block,log,msg:'Script Tag Blocked',deny,status:403"

# Rule 9500004 — Block boolean-based SQLi (OR x=x pattern)
SecRule ARGS|ARGS_GET|ARGS_POST "(?i)(\bor\b.{0,10}=)" \
    "id:9500004,phase:2,block,log,msg:'Boolean SQLi Blocked',deny,status:403"

# Rule 9500005 — Restrict admin panel to trusted IPs only
SecRule REQUEST_URI "@beginsWith /prestashop/admin633agwp5gprlii9em0u" \
    "id:9500005,phase:1,block,log,msg:'Admin panel access restricted',chain"
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,10.94.200.43"
```

---

## Phase 1 — WAF Validation

All attacks re-tested from Kali Linux after WAF activation:

| Attack | HTTP Response | Rule Triggered |
|---|---|---|
| SQLi `' OR '1'='1` | **403 Forbidden** | 9500001 |
| XSS `<script>alert('XSS by CyberRay007')` | **403 Forbidden** | 9500002 |

**ModSecurity log evidence** (`/var/log/apache2/error.log`):
```
ModSecurity: Access denied with code 403 (phase 2). detected SQLi [id "9500001"] [msg "SQLi Blocked"]
ModSecurity: Access denied with code 403 (phase 2). detected XSS using libinjection [id "9500002"] [msg "XSS Blocked"]
```

---

## Phase 2 — PrestaShop Deployment

### Stack Installation

```bash
sudo apt update && sudo apt install -y apache2 mysql-server php php-mysql \
    php-curl php-gd php-intl php-mbstring php-xml php-zip php-json unzip wget
```

### PrestaShop 8.1.7 Download & Deploy

```bash
cd /tmp
wget https://github.com/PrestaShop/PrestaShop/releases/download/8.1.7/prestashop_8.1.7.zip
unzip prestashop_8.1.7.zip -d /var/www/html/prestashop
sudo chown -R www-data:www-data /var/www/html/prestashop
```

Installation completed via web installer at `http://localhost/prestashop/install/index.php`. Store name: **Raymond & Sons**.

### SSL Configuration

```bash
sudo nano /etc/apache2/sites-available/prestashop-ssl.conf
sudo a2ensite prestashop-ssl.conf
sudo a2enmod ssl
sudo systemctl restart apache2
```

HTTP → HTTPS redirect confirmed: `curl -I http://localhost/prestashop` returns `301 Moved Permanently → https://localhost/prestashop`

---

## Phase 2a — Security Checklist

| # | Checklist Item | Finding | Status |
|---|---|---|---|
| 1 | App/modules up to date | PrestaShop 8.1.7 installed | ✅ PASS |
| 2 | Install folder removed | `/install` absent post-setup | ✅ PASS |
| 3 | Admin path renamed | `admin633agwp5gprlii9em0u` | ✅ PASS |
| 4 | Strong admin password & MFA | Score 3 — "safely unguessable" configured | ✅ PASS |
| 5 | File/folder permissions | 14,221 PHP files had +x bit; removed with `chmod -x` | ✅ PASS |
| 6 | Directory listing disabled | `Options -Indexes` in both vhosts | ✅ PASS |
| 7 | Session cookie — HttpOnly | `session.cookie_httponly = 1` set in php.ini | ✅ PASS |
| 8 | Session cookie — Secure | `session.cookie_secure = 1` set in php.ini | ✅ PASS |
| 9 | Session cookie — SameSite | `session.cookie_samesite = Strict` set in php.ini | ✅ PASS |
| 10 | Demo accounts disabled | `danielakanji001@gmail.com` deactivated via DB | ✅ PASS |
| 11 | Sensitive files blocked | `config/defines.inc.php`, `composer.lock`, `composer.json` → 403 | ✅ PASS |
| 12 | TLS configured & enforced | `prestashop-ssl.conf` active on port 443; HTTP → HTTPS redirect | ✅ PASS |
| 13 | Admin path WAF-protected | ModSecurity rule 9500005 restricts access by IP | ✅ PASS |
| 14 | Backup & recovery | Verified via Admin → Advanced → Backup | ✅ PASS |

**Result: 14/14 PASS**

### Key Hardening Commands

```bash
# Fix directory listing in SSL vhost
sudo sed -i 's/Options Indexes FollowSymLinks/Options -Indexes +FollowSymLinks/' \
    /etc/apache2/sites-enabled/prestashop-ssl.conf

# Harden PHP cookie settings
sudo sed -i 's/;session.cookie_secure =/session.cookie_secure = 1/' /etc/php/*/apache2/php.ini
sudo sed -i 's/session.cookie_httponly =/session.cookie_httponly = 1/' /etc/php/*/apache2/php.ini
sudo sed -i 's/session.cookie_samesite =/session.cookie_samesite = Strict/' /etc/php/*/apache2/php.ini

# Remove executable bit from all PHP files
sudo find /var/www/html/prestashop -type f -name "*.php" -exec chmod -x {} \;

# Block sensitive files at Apache level
sudo tee -a /etc/apache2/conf-available/prestashop-security.conf <<'EOF'
<Directory /var/www/html/prestashop/config>
    Require all denied
</Directory>
<Files "composer.lock">
    Require all denied
</Files>
<Files "composer.json">
    Require all denied
</Files>
EOF
sudo a2enconf prestashop-security && sudo systemctl reload apache2

# Disable demo account
sudo mysql -e "UPDATE prestashop.ps_employee SET active=0 WHERE email='danielakanji001@gmail.com';"
```

---

## Phase 2b — PrestaShop Attack Simulation

All attacks fired via `curl` from the Ubuntu VM against the PrestaShop storefront.

```bash
# SQLi — Basic OR
curl -s -o /dev/null -w "%{http_code}" \
  "http://10.94.200.43/prestashop/index.php?controller=search&s=1'+OR+'1'='1"
# → 403

# SQLi — UNION SELECT
curl -s -o /dev/null -w "%{http_code}" \
  "http://10.94.200.43/prestashop/index.php?controller=search&s=1+UNION+SELECT+1,2,3--"
# → 403

# SQLi — Boolean OR 1=1
curl -s -o /dev/null -w "%{http_code}" \
  "http://10.94.200.43/prestashop/index.php?id_product=1+OR+1=1"
# → 403

# XSS — Script tag
curl -s -o /dev/null -w "%{http_code}" \
  "http://10.94.200.43/prestashop/index.php?controller=search&s=<script>alert('XSS')</script>"
# → 403

# XSS — IMG onerror
curl -s -o /dev/null -w "%{http_code}" \
  "http://10.94.200.43/prestashop/index.php?id_product=1&<img+src=x+onerror=alert(1)>"
# → 403
```

### WAF Log Evidence

```
[Mon Jun 22 09:30:52] ModSecurity: Access denied 403 (phase 2). detected SQLi fingerprint 's&sos' [id:9500001] [uri:/prestashop/index.php]
[Mon Jun 22 09:30:52] ModSecurity: Access denied 403 (phase 2). detected SQLi fingerprint '1UE1c' [id:9500001] [uri:/prestashop/index.php]
[Mon Jun 22 09:30:52] ModSecurity: Access denied 403 (phase 2). detected SQLi fingerprint '1&1' [id:9500001] [uri:/prestashop/index.php]
[Mon Jun 22 09:30:52] ModSecurity: Access denied 403 (phase 2). detected XSS using libinjection [id:9500002] [uri:/prestashop/index.php]
[Mon Jun 22 09:30:52] ModSecurity: Access denied 403 (phase 2). detected XSS using libinjection [id:9500002] [uri:/prestashop/index.php]
```

**Result: 5/5 attacks blocked. WAF 100% effective.**

---

## Deliverables

| Deliverable | File |
|---|---|
| Screenshots of attack success + WAF block | `/screenshots/` |
| Configured WAF rule file | `waf-rules-assignment3.conf` |
| ModSecurity main config | `modsecurity-main.conf` |
| PrestaShop security checklist (completed) | `PrestaShop_Security_Assessment_Week3.docx` |
| PrestaShop attack simulation report | `PrestaShop_Security_Assessment_Week3.docx` |

---

## MITRE ATT&CK Mapping

| Technique | ID | Phase |
|---|---|---|
| Exploit Public-Facing Application | T1190 | Attack |
| SQL Injection | T1190 | Attack |
| Cross-Site Scripting | T1059.007 | Attack |
| Session Hijacking via Cookie Theft | T1539 | Attack |
| Stored/Persistent XSS | T1059.007 | Attack |
| Network Traffic Filtering (WAF) | M1037 | Defence |
| Exploit Protection (ModSecurity) | M1050 | Defence |
| Account Management (demo account disable) | M1018 | Defence |
| Data Encryption in Transit (TLS/HTTPS) | M1041 | Defence |

---

## Tools Used

| Tool | Purpose |
|---|---|
| DVWA | Vulnerable web app target |
| ModSecurity 2.9.12 | Web Application Firewall engine |
| OWASP CRS 3.3.8 | Core Rule Set for ModSecurity |
| Apache 2.4.66 | Web server |
| MySQL 8.4.9 | Database server |
| PrestaShop 8.1.7 | E-commerce platform (Phase 2 target) |
| curl | HTTP attack simulation tool |
| Kali Linux | Attacker machine |
| Ubuntu 24.04 | Target/server machine |
| VirtualBox | Lab virtualisation |

---

*Bincom Dev Cybersecurity Internship — Week 3 | Raymond Favour Joshua (CyberRay007) | June 2026*
