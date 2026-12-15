# JWT Attacks

**Falla:** token JWT mal validati → forgia di token, privilege escalation, auth bypass.

**Sfruttamento:**
- `alg=none` / header senza firma.
- Alg confusion RS256→HS256: firma con la chiave pubblica come segreto HMAC.
- Bruteforce secret: `hashcat -m 16500 jwt.txt rockyou.txt` oppure `jwt-cracker`.
- `kid` injection: path traversal (`kid=../../dev/null`), SQLi nel kid, jku/x5u verso server proprio.
- Claim tampering: `admin=true`, `sub` altrui, `exp` esteso.

Tool: `jwt_tool` (ticarpi), jwt.io per decodifica rapida.

## Riferimenti
- HackTricks: https://book.hacktricks.wiki/en/pentesting-web/hacking-jwt-json-web-tokens.html
- PortSwigger: https://portswigger.net/web-security/jwt
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/JSON%20Web%20Token
- jwt_tool: https://github.com/ticarpi/jwt_tool
- CWE-347: https://cwe.mitre.org/data/definitions/347.html
