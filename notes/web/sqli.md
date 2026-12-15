# SQL Injection (SQLi)

**Falla:** input utente concatenato in query SQL → lettura/modifica DB, auth bypass, RCE (xp_cmdshell, UDF).

**Sfruttamento:** `sqlmap -u "URL" --batch` / `sqlmap -r req.txt`; manuale: `' OR 1=1-- -`, UNION, time-based.
Nota completa: `notes sql-attack`. Wordlist bruteforce DB in `notes sql-attack` sez. 7.

**Varianti:** Error-based · UNION-based · Boolean/Time-based Blind · Out-of-band · Second-order · Stacked queries.

## Riferimenti
- OWASP: https://owasp.org/www-community/attacks/SQL_Injection
- OWASP Testing: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/sql-injection/index.html
- PortSwigger: https://portswigger.net/web-security/sql-injection
- Cheat sheet payload: https://portswigger.net/web-security/sql-injection/cheat-sheet
- Blind SQLi: https://portswigger.net/web-security/sql-injection/blind
- OOB SQLi: https://book.hacktricks.wiki/en/pentesting-web/sql-injection/sqlmap.html
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/SQL%20Injection
- CWE-89: https://cwe.mitre.org/data/definitions/89.html · CAPEC-66: https://capec.mitre.org/data/definitions/66.html
