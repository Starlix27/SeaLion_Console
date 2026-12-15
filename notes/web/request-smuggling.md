# HTTP Request Smuggling

**Falla:** disaccordo front-end/back-end su dove finisce una richiesta (CL vs Transfer-Encoding) → smuggling di richieste: bypass ACL, cache poisoning, session hijack, credential capture.

**Sfruttamento:** varianti CL.TE, TE.CL, TE.TE (obfuscation); detection con timing o differential responses.
Tool: Burp "HTTP Request Smuggler" extension, `smuggler.py` (defparam).
Impatto tipico: smugglare richiesta verso `/admin`, avvelenare cache, catturare richieste di altri utenti.

## Riferimenti
- PortSwigger: https://portswigger.net/web-security/request-smuggling
- PortSwigger research: https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/http-request-smuggling/index.html
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Request%20Smuggling
- smuggler: https://github.com/defparam/smuggler
- CWE-444: https://cwe.mitre.org/data/definitions/444.html
