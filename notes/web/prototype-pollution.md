# Prototype Pollution (JS)

**Falla:** merge/ricorsione su oggetti JS permette di scrivere su `__proto__` → property injection globale: client-side DOM XSS, server-side (Node) RCE.

**Sfruttamento:** `?__proto__[polluted]=yes`, JSON body `{"__proto__": {"isAdmin": true}}`;
gadget noti: `shell`/`NODE_OPTIONS` per RCE Node, gadget DOM per XSS (`__proto__[src]` su script).

**Varianti:** Client-side (DOM XSS via gadget) · Server-side (Node: RCE, auth bypass) · via query string / JSON / merge libraries.

## Riferimenti
- PortSwigger: https://portswigger.net/web-security/prototype-pollution
- PortSwigger server-side: https://portswigger.net/web-security/prototype-pollution/server-side
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/deserialization/nodejs-proto-prototype-pollution.html
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Prototype%20Pollution
- CWE-1321: https://cwe.mitre.org/data/definitions/1321.html
