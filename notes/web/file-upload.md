# File Upload Attacks

**Falla:** upload non validato → webshell (`docs webshells`), XSS via SVG/HTML, DoS, overwrite via path traversal nel filename.

**Sfruttamento:** estensioni alternative (`.php5 .phtml .phar`), doppia estensione (`shell.jpg.php`),
Content-Type forzato, magic bytes GIF89a, filename `../../shell.php`, race condition sull'upload temporaneo.
Serve la shell con `quick delivery` e ricevi con listener.

**Varianti:** Webshell · XSS via file (SVG/HTML) · XXE via DOCX/SVG · DoS (decompression bomb) · Path traversal nel nome file.

## Riferimenti
- OWASP: https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload
- OWASP Testing: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/09-Test_Upload_of_Malicious_Files
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/file-upload/index.html
- PortSwigger: https://portswigger.net/web-security/file-upload
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Upload%20Insecure%20Files
- CWE-434: https://cwe.mitre.org/data/definitions/434.html
