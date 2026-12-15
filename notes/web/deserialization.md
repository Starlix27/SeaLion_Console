# Insecure Deserialization

**Falla:** oggetti serializzati (Java, PHP, .NET, Python pickle, Ruby) manipolati → tampering dati, auth bypass, RCE via gadget chain.

**Sfruttamento:**
- Java: magic bytes `AC ED 00 05` → `ysoserial <gadget> <cmd>`.
- PHP: `O:8:"..."` → `phpggc Laravel/RCE1 system id -b`.
- .NET: `ysoserial.net` (ViewState, BinaryFormatter, JSON.NET TypeNameHandling).
- Python: pickle con `__reduce__` (biscotti Flask: `flask-unsign`).
- Ruby: `ruby -rsomething` gadget chain (Universal RCE su Marshal.load).

## Riferimenti
- OWASP: https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/
- OWASP Deserialization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/deserialization/index.html
- PortSwigger: https://portswigger.net/web-security/deserialization
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Deserialization
- ysoserial: https://github.com/frohoff/ysoserial · phpggc: https://github.com/ambionics/phpggc
- CWE-502: https://cwe.mitre.org/data/definitions/502.html
