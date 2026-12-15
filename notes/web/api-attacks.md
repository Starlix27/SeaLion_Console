# API, GraphQL & WebSocket Attacks

**Falla:** API moderne ereditano le classiche falle + problemi specifici: BOLA (IDOR API), mass assignment, rate limit assenti, introspection GraphQL aperta, WebSocket senza auth.

**Sfruttamento:**
- REST: cambia method (GET→PUT/DELETE), versioni vecchie (`/api/v1/`), mass assignment (`"role":"admin"` nel body).
- GraphQL: introspection query per schema completo; poi query/mutation arbitrarie, batching per bruteforce, field suggestion. Tool: `graphqlmap`, `clairvoyance`.
- WebSocket: handshake senza auth, CSWSH (cross-site WS hijacking se Origin non validato), injection nei messaggi. Tool: `websocat`, Burp.

## Riferimenti
- OWASP API Security Top 10: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP GraphQL Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html
- HackTricks GraphQL: https://book.hacktricks.wiki/en/network-services-pentesting/pentesting-web/graphql.html
- HackTricks WebSocket: https://book.hacktricks.wiki/en/pentesting-web/websocket-attacks.html
- PortSwigger API testing: https://portswigger.net/web-security/api-testing
- PayloadsAllTheThings GraphQL: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/GraphQL%20Injection
