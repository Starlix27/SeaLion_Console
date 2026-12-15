# NoSQL / LDAP / XPath Injection

**Falla:** input iniettato in query NoSQL, filtri LDAP o query XPath → auth bypass, enumerazione, estrazione dati.

**Sfruttamento:**
- NoSQL (Mongo): `{"$ne": null}`, `?user[$ne]=x&pass[$ne]=x`, `$where`, operatore `$regex` per estrarre password carattere per carattere.
- LDAP: `*)(uid=*))(|(uid=*` · `admin*` per blind extraction; blind su attributi con `)(attribute=*))`.
- XPath: `' or '1'='1` · blind: `' or substring(//user[1]/pass,1,1)='a`.

## Riferimenti
- HackTricks NoSQL: https://book.hacktricks.wiki/en/pentesting-web/nosql-injection.html
- PayloadsAllTheThings NoSQL: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/NoSQL%20Injection
- OWASP LDAP Injection: https://owasp.org/www-community/attacks/LDAP_Injection
- HackTricks LDAP: https://book.hacktricks.wiki/en/pentesting-web/ldap-injection.html
- OWASP XPath Injection: https://owasp.org/www-community/attacks/XPATH_Injection
- PortSwigger NoSQL: https://portswigger.net/web-security/nosql-injection
- CWE-943: https://cwe.mitre.org/data/definitions/943.html · CWE-90: https://cwe.mitre.org/data/definitions/90.html
