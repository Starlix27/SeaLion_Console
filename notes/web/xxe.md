# XXE — XML External Entity

**Falla:** parser XML con entità esterne abilitate → lettura file, SSRF, DoS (billion laughs), a volte RCE.

**Sfruttamento:**
```xml
<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>
<root>&e;</root>
```
Blind: DTD esterno hostato su `quick delivery` + esfiltrazione via listener `catch`.
Varianti file-based: XXE dentro DOCX/XLSX/SVG uploadati.

**Varianti:** Classic (in-band) · Blind/OOB (via DTD esterno) · Error-based · XXE→SSRF · XInclude injection.

## Riferimenti
- OWASP: https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/xxe-xee-xml-external-entity.html
- PortSwigger: https://portswigger.net/web-security/xxe
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XXE%20Injection
- CWE-611: https://cwe.mitre.org/data/definitions/611.html · CAPEC-201: https://capec.mitre.org/data/definitions/201.html
