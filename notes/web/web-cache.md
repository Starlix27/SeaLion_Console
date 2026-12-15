# Web Cache Poisoning & Deception

**Falla (Poisoning):** input non keyed (header `X-Forwarded-Host`, parametri non cachati) finisce nella risposta cachata servita a tutti → XSS di massa, redirect malevoli.
**Falla (Deception):** path confusion (`/profile/pic.css`) fa cachare come statica una pagina privata → leak dati vittima.

**Sfruttamento:** identifica le chiavi cache, poi inietta header/param non keyed con payload riflesso;
tool: Burp Param Miner. Per deception testa stacking di path con estensioni statiche.

## Riferimenti
- PortSwigger Poisoning: https://portswigger.net/web-security/web-cache-poisoning
- PortSwigger Deception: https://portswigger.net/web-security/web-cache-deception
- PortSwigger research: https://portswigger.net/research/practical-web-cache-poisoning
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/cache-deception.html
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Web%20Cache%20Deception
- CWE-525: https://cwe.mitre.org/data/definitions/525.html
