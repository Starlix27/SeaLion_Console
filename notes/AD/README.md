# Active Directory — Indice

Appunti dal modulo AD di TryHackMe, divisi per macrocategoria.

## Macrocategorie

| # | File | Categoria | Contenuto |
|---|------|-----------|-----------|
| 1 | [ad-basics.md](ad-basics.md) | Fondamenti | Oggetti AD, OU/gruppi, tree/forest/trust, GPO, promo DC, join dominio |
| 2 | [enumerazione-base.md](enumerazione-base.md) | Enumerazione (non autenticata) | Host discovery, SMB, LDAP, RPC, Kerbrute, password spraying |
| 3 | [breaching.md](breaching.md) | Breaching (prime credenziali) | OSINT, credential discovery, spraying, coercion (LDAP passback, .url + Responder) |
| 4 | [enumerazione-autenticata.md](enumerazione-autenticata.md) | Enumerazione (autenticata) | cmd `net`/whoami, PowerShell AD module, PowerView, AS-REP Roasting, BloodHound |
| 5 | [autenticazione.md](autenticazione.md) | Autenticazione | NTLM vs Kerberos, PtH, Kerberoasting, Golden Ticket, detection |
| 6 | [credential-harvesting.md](credential-harvesting.md) | Credential Harvesting | mimikatz (vault/SAM/LSASS/cache), secretsdump, DCSync, crack DCC2 |
| 7 | [lateral-movement.md](lateral-movement.md) | Movimento Laterale | PsExec, Evil-WinRM, WMI/SMBExec/AtExec, PtH, SSH tunnel, SOCKS, Chisel |

## Tool usati (in `tool/`)

Linux: `kerbrute` · `responder` · `bloodhound` · `trufflehog` · `fping` · `rpcclient` · `chisel` · `proxychains`
Windows (delivery su target): `mimikatz` · `sharphound` · `powerview` · `rubeus`
Già presenti: `nmap` · `smbmap` · `enum4linux-ng` · `impacket` · `crackmapexec`/`netexec` · `hashcat` · `evil-winrm` · `john`
