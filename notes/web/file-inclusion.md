# LFI / RFI & Path Traversal

**Falla:** path di file controllato dall'utente → lettura file locali (LFI/traversal) o inclusione remota (RFI) → RCE.

**Sfruttamento:** `../../../../etc/passwd`, encoding `..%2f`, null byte (PHP legacy);
wrapper PHP: `php://filter/convert.base64-encode/resource=index.php`, `php://input`, `data://`;
log poisoning (`/var/log/apache2/access.log` + User-Agent PHP) → RCE.
Fuzzing: `ffuf -w /usr/share/seclists/Fuzzing/LFI/LFI-Jhaddix.txt`.

**Varianti:** Path traversal · LFI → RCE (log/session/wrapper) · RFI · ZIP/phar wrapper.

## Riferimenti
- OWASP Path Traversal: https://owasp.org/www-community/attacks/Path_Traversal
- OWASP Testing LFI: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.1-Testing_for_Local_File_Inclusion
- HackTricks LFI: https://book.hacktricks.wiki/en/pentesting-web/file-inclusion/index.html
- HackTricks LFI2RCE: https://book.hacktricks.wiki/en/pentesting-web/file-inclusion/lfi2rce-via-phpinfo.html
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/File%20Inclusion
- CWE-22: https://cwe.mitre.org/data/definitions/22.html · CWE-98: https://cwe.mitre.org/data/definitions/98.html
