# Open Redirect

**Falla:** redirect verso URL controllato (`?next=https://evil.com`) → phishing credibile, furto token OAuth, bypass filtri SSRF/XSS.

**Sfruttamento:** `?url=//evil.com`, `?url=/\/evil.com`, `?url=https://trusted.com.evil.com`,
javascript: scheme per XSS (`?next=javascript:alert(1)`), redirect-based SSRF filter bypass.

**Varianti:** Header-based (`Location`) · Meta refresh · JS-based · OAuth `redirect_uri` manipulation.

## Riferimenti
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/open-redirect.html
- OWASP: https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html
- PortSwigger (DOM-based): https://portswigger.net/web-security/dom-based/open-redirection
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Open%20Redirect
- CWE-601: https://cwe.mitre.org/data/definitions/601.html
