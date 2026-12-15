# CORS Misconfiguration

**Falla:** `Access-Control-Allow-Origin` riflette origin arbitrari (o `null`) con `Allow-Credentials: true` → lettura risposte cross-origin da dominio attaccante.

**Sfruttamento:** invia `Origin: https://evil.com` e osserva se viene riflesso; PoC: fetch da pagina hostata
(`quick delivery`) con `credentials: 'include'` che esfiltra la risposta verso listener `catch`.
Testa anche `Origin: null` (sandbox/redirect) e sottodomini trustati con XSS.

**Varianti:** Origin riflesso · Null origin · Trust su sottodomini · Preflight cache poisoning · CORS + XSS chain.

## Riferimenti
- PortSwigger: https://portswigger.net/web-security/cors
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/cors-bypass.html
- OWASP Testing: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/CORS%20Misconfiguration
- CWE-942: https://cwe.mitre.org/data/definitions/942.html
