# Enumerazione AD non autenticata

> Da THM "AD: Basic Enumeration". Obiettivo: mappare rete, share, utenti e ottenere le prime credenziali **senza** avere credenziali valide.

## Host Discovery

```bash
# Host vivi nella subnet via ICMP (veloce, gira su tutta la rete)
fping -agq 10.211.11.0/24

# Alternativa con nmap (ping scan, niente port scan)
nmap -sn 10.211.11.0/24
```
`-a`=solo alive · `-g`=genera target dalla netmask · `-q`=quiet

## Port scan — identificare il DC

```bash
# Scan mirato sulle porte AD con versioni e script di default
nmap -p 88,135,139,389,445,636 -sV -sC -iL hosts.txt

# Full scan tutte le porte (valutazioni esaustive)
nmap -sS -p- -T3 -iL hosts.txt -oN full_port_scan.txt
```
Il DC si riconosce: 88+389+445 aperte, banner "Windows Server", nome dominio in output LDAP.

## Enumerazione SMB (null session)

```bash
# Lista share in anonimo (-N = nessuna password)
smbclient -L //TARGET_IP -N

# Permessi read/write per share (più leggibile)
smbmap -H TARGET_IP

# Enumerazione share via script Nmap
nmap -p445 --script smb-enum-shares TARGET_IP

# Connessione a una share anonima + download
smbclient //TARGET_IP/SharedFiles -N
# poi nella shell smb: ls  →  get file.txt

# Con credenziali di dominio
smbclient //TARGET_IP/share -U 'utente%password' -W DOMINIO
```
Nelle share anonime cercare: config, backup, script, file con credenziali.

## Enumerazione LDAP (anonymous bind)

```bash
# Test anonymous bind (info di base sul dominio)
ldapsearch -x -H ldap://TARGET_IP -s base

# Query utenti (se il bind anonimo è permesso)
ldapsearch -x -H ldap://TARGET_IP -b "dc=tryhackme,dc=loc" "(objectClass=person)"
```

## Enum4linux-ng — tutto in uno

```bash
# Enumerazione completa (utenti, gruppi, share, policy, RID cycling) + output file
enum4linux-ng -A TARGET_IP -oA results.txt
```

## RPC null session + RID cycling

```bash
# Connessione anonima a IPC$ via RPC
rpcclient -U "" TARGET_IP -N

# Nella shell rpcclient:
enumdomusers        # lista utenti del dominio
getdompwinfo        # password policy (lunghezza min, complessità)

# RID cycling manuale se enumdomusers è ristretto (lento, 2-3 min)
for i in $(seq 500 2000); do echo "queryuser $i" | rpcclient -U "" -N TARGET_IP 2>/dev/null | grep -i "User Name"; done
```
RID noti: 500=Administrator, 501=Guest, 512=Domain Admins; utenti da 1000 in su.

## Validazione utenti con Kerbrute

```bash
# Verifica quali username esistono davvero (abusa la pre-auth Kerberos)
kerbrute userenum --dc DC_IP -d dominio.loc users.txt
```
Elimina falsi positivi/disabilitati trovati con rpcclient. → vedi `tool/kerbrute`

## Password Policy + Password Spraying

```bash
# Policy via null session RPC
rpcclient -U "" TARGET_IP -N   # → getdompwinfo

# Policy via CrackMapExec (anche anonimo se permesso)
crackmapexec smb DC_IP --pass-pol

# Spraying: poche password comuni × molti utenti (evita lockout)
crackmapexec smb TARGET_IP -u users.txt -p passwords.txt
```
**Regole:** una password alla volta su tutta la lista · rispetta lockout threshold · complessità=1 ⇒ 3 categorie su 4 (maiusc/minusc/cifre/simboli).

## Tool alternativi
- `impacket-smbclient` — smbclient in Python (Impacket)
- `netexec` (nxc) — successore di CrackMapExec, vedi `breaching.md`
