# Security Misconfiguration & Info Disclosure

**Falla:** config insicure: directory listing, debug mode, `.git` esposto, backup file, header mancanti, default creds, verbose errors, cloud bucket pubblici.

**Sfruttamento:**
- Discovery: `ffuf`/`feroxbuster` con `/usr/share/seclists/Discovery/Web-Content/` (common.txt, raft-large).
- `.git` esposto → `git-dumper` + `git log` / secrets nel history.
- Backup: `index.php.bak`, `.env`, `config.php~`, `.DS_Store`.
- Header check: `curl -sI` → mancano CSP/HSTS/X-Frame-Options.
- Default creds: seclists `Passwords/Default-Credentials/`.

## Riferimenti
- OWASP Top 10 A05: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
- OWASP Testing Configuration: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/README
- HackTricks web recon: https://book.hacktricks.wiki/en/pentesting-web/index.html
- SecLists Web-Content: https://github.com/danielmiessler/SecLists/tree/master/Discovery/Web-Content
- git-dumper: https://github.com/arthaud/git-dumper
- CWE-16: https://cwe.mitre.org/data/definitions/16.html
