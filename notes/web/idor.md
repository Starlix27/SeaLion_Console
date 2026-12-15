# IDOR & Broken Access Control

**Falla:** riferimento diretto a oggetti senza controllo autorizzativo → accesso a dati/funzioni altrui (orizzontale) o privilegi superiori (verticale).

**Sfruttamento:** cambia ID numerici/GUID (`/user/1234`→`1235`), parametri nascosti (`role=admin`),
HTTP method tampering (GET→PUT), forced browsing su path admin trovati con `ffuf`/`feroxbuster`.
Automazione: Burp Autorize/Authz per confrontare risposte tra utenti.

**Varianti:** IDOR orizzontale · PrivEsc verticale · Parameter pollution · Forced browsing · Method/verb tampering · CORS-based.

## Riferimenti
- OWASP Top 10 A01: https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- OWASP Testing IDOR: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
- HackTricks IDOR: https://book.hacktricks.wiki/en/pentesting-web/idor.html
- PortSwigger: https://portswigger.net/web-security/access-control
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Direct%20Object%20References
- CWE-639: https://cwe.mitre.org/data/definitions/639.html · CWE-862: https://cwe.mitre.org/data/definitions/862.html
