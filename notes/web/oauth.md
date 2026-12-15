# OAuth & SSO Attacks

**Falla:** implementazioni OAuth/SAML deboli → account takeover via redirect_uri aperto, state mancante (CSRF), token leakage, implicit flow abusato.

**Sfruttamento:**
- `redirect_uri` manipulation: sottodomini, open redirect chain, `..` path, backslash tricks.
- `state` assente/prevedibile → login CSRF / account linking attack.
- Token nel fragment/referer → leak verso terze parti.
- SAML: signature stripping, XML comment injection, XSW (XML Signature Wrapping). Tool: SAML Raider (Burp).

## Riferimenti
- PortSwigger OAuth: https://portswigger.net/web-security/oauth
- HackTricks OAuth: https://book.hacktricks.wiki/en/pentesting-web/oauth-to-account-takeover.html
- HackTricks SAML: https://book.hacktricks.wiki/en/pentesting-web/saml-attacks/index.html
- OWASP Cheat Sheet OAuth: https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html
- CWE-346: https://cwe.mitre.org/data/definitions/346.html
