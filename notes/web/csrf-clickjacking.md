# CSRF & Clickjacking

**Falla (CSRF):** azione di stato eseguita col browser autenticato della vittima; manca token anti-CSRF/SameSite.
**Falla (Clickjacking):** pagina incapsulata in iframe trasparente; mancano `X-Frame-Options`/`frame-ancestors`.

**Sfruttamento:**
- CSRF PoC: form HTML auto-submit hostato con `quick delivery`; bypass: rimuovere token, riusare token, method change POST→GET, Content-Type switch JSON→form.
- Clickjacking PoC: iframe + overlay trasparente; impatto maggiore se combinato con DOM XSS su state-changing actions.
- Login CSRF e Self-CSRF hanno impatto minore ma valutabili.

## Riferimenti
- OWASP CSRF: https://owasp.org/www-community/attacks/csrf
- OWASP CSRF Prevention: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- PortSwigger CSRF: https://portswigger.net/web-security/csrf
- OWASP Clickjacking: https://owasp.org/www-community/attacks/Clickjacking
- PortSwigger Clickjacking: https://portswigger.net/web-security/clickjacking
- HackTricks Clickjacking: https://book.hacktricks.wiki/en/pentesting-web/clickjacking.html
- CWE-352: https://cwe.mitre.org/data/definitions/352.html · CWE-1021: https://cwe.mitre.org/data/definitions/1021.html
