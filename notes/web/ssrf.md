# SSRF — Server-Side Request Forgery

**Falla:** il server esegue richieste verso URL controllati dall'attaccante → port scan interna, accesso a servizi interni, metadata cloud, RCE (gopher/Redis).

**Sfruttamento:** `http://127.0.0.1:PORT/`, `http://169.254.169.254/latest/meta-data/` (AWS),
bypass filtri: decimal/hex IP, `localtest.me`, redirect 302, DNS rebinding. Verifica OOB con listener `catch` (HTTP/DNS).

**Varianti:** Basic · Blind (conferma via OOB) · Semi-blind (timing/errori) · SSRF → RCE via gopher:// (Redis, MySQL, Memcached).

## Riferimenti
- OWASP: https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/ssrf-server-side-request-forgery/index.html
- PortSwigger: https://portswigger.net/web-security/ssrf
- Cloud SSRF: https://book.hacktricks.wiki/en/pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.html
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Request%20Forgery
- CWE-918: https://cwe.mitre.org/data/definitions/918.html · CAPEC-664: https://capec.mitre.org/data/definitions/664.html
