# Authentication Attacks

**Falla:** login deboli, enumerazione utenti, lockout assenti, reset password vulnerabile, MFA bypassabile.

**Sfruttamento:**
- Bruteforce: `hydra -L users.txt -P best110.txt http-post-form "/login:user=^USER^&pass=^PASS^:F=Invalid"`
  (wizard slconsole: `wordfind`, `passfind`, `burp` per wordlist mirate).
- User enumeration: risposte/timing diversi tra utente valido e non.
- Password reset: token predicibili, host header injection nel link di reset, riuso token.
- MFA: response manipulation, code bruteforce senza rate limit, bypass via endpoint API legacy.

## Riferimenti
- OWASP Top 10 A07: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
- OWASP Testing AuthN: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/README
- OWASP Brute force: https://owasp.org/www-community/attacks/Brute_force_attack
- PortSwigger: https://portswigger.net/web-security/authentication
- HackTricks login bypass: https://book.hacktricks.wiki/en/pentesting-web/login-bypass/index.html
- HackTricks reset password: https://book.hacktricks.wiki/en/pentesting-web/reset-password.html
- CWE-307: https://cwe.mitre.org/data/definitions/307.html · CAPEC-16: https://capec.mitre.org/data/definitions/16.html
