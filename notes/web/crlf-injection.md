# CRLF Injection / HTTP Response Splitting

**Falla:** `\r\n` (%0d%0a) iniettato negli header HTTP di risposta → header arbitrari, Set-Cookie malevolo, XSS via response splitting, cache poisoning, log injection.

**Sfruttamento:** `?q=%0d%0aSet-Cookie:%20pwned=1` · `%0d%0a%0d%0a<script>alert(1)</script>` (body splitting).
Bypass filtri: doppio encoding `%250d%250a`, unicode.

**Varianti:** Response splitting · Header injection · Log injection · HTTP Request Smuggling (vedi `notes web request-smuggling`).

## Riferimenti
- OWASP: https://owasp.org/www-community/vulnerabilities/CRLF_Injection
- OWASP Testing: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/15-Testing_for_HTTP_Splitting_Smuggling
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/crlf-0d-0a.html
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/CRLF%20Injection
- CWE-93: https://cwe.mitre.org/data/definitions/93.html · CAPEC-34: https://capec.mitre.org/data/definitions/34.html
