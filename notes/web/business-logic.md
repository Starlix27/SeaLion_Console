# Business Logic & Race Conditions

**Falla:** logica applicativa abusabile: quantità negative, coupon riutilizzabili, step saltati, race condition su operazioni non atomiche (double spend, over-redeem).

**Sfruttamento:**
- Manipola prezzi/quantità/valute nel body o nei parametri nascosti.
- Salta step del workflow (accedi direttamente all'endpoint finale).
- Race condition: invia N richieste identiche in parallelo (Burp Turbo Intruder / single-packet attack HTTP/2) su coupon, trasferimenti, votazioni.
- Limit abuse: password reset flooding, MFA code bruteforce nel gap del rate limit.

## Riferimenti
- PortSwigger Business logic: https://portswigger.net/web-security/logic-flaws
- PortSwigger Race conditions: https://portswigger.net/web-security/race-conditions
- PortSwigger research (single-packet): https://portswigger.net/research/smashing-the-state-machine
- OWASP Testing Business Logic: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/README
- HackTricks race condition: https://book.hacktricks.wiki/en/pentesting-web/race-condition.html
- CWE-362: https://cwe.mitre.org/data/definitions/362.html · CWE-840: https://cwe.mitre.org/data/definitions/840.html
