# SSTI — Server-Side Template Injection

**Falla:** l'input viene valutato dal template engine (Jinja2, Twig, Freemarker, ERB...) → da info leak a RCE.

**Sfruttamento:** detection con `${{<%[%'"}}%\` e `{{7*7}}` → `49`; poi RCE specifica per engine
(Jinja2: `{{ self.__init__.__globals__.__builtins__.__import__('os').popen('id').read() }}`).
Tool: `tplmap` (tipo sqlmap per SSTI).

**Varianti per engine:** Jinja2 (Python) · Twig (PHP) · Freemarker/Velocity (Java) · Razor (.NET) · ERB (Ruby) · Handlebars (JS, spesso solo XSS).

## Riferimenti
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/ssti-server-side-template-injection/index.html
- PortSwigger: https://portswigger.net/web-security/server-side-template-injection
- OWASP: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection
- Ricerca originale (PortSwigger): https://portswigger.net/research/server-side-template-injection
- tplmap: https://github.com/epinna/tplmap
- CWE-1336: https://cwe.mitre.org/data/definitions/1336.html · CWE-94: https://cwe.mitre.org/data/definitions/94.html
