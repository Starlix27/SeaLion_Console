# AD Basics — Fondamenti

> Da THM "Active Directory Basics" (versione completa).

## Oggetti AD (security principal = autenticabile e autorizzabile)

- **Utenti:** persone o **servizi** (IIS, MSSQL — privilegi minimi per il servizio)
- **Computer:** ogni macchina joined ha un account `NOME$` — admin locale sulla sua macchina, password ruotata automaticamente (120 caratteri random)
- **Gruppi di sicurezza:** assegnano permessi su risorse; possono contenere utenti, computer e altri gruppi

| Gruppo | Potere |
|--------|--------|
| Domain Admins | Admin su tutto il dominio, inclusi i DC |
| Enterprise Admins | Admin su **tutti** i domini della forest |
| Server Operators | Amministrano i DC (no gestione gruppi admin) |
| Backup Operators | Accesso a qualsiasi file (ignorano i permessi) |
| Account Operators | Creano/modificano account |

## OU vs Security Groups

- **OU:** applicano **policy** (GPO); un utente sta in **una sola** OU. Contenitori default: Builtin, Computers, Domain Controllers, Users, Managed Service Accounts
- **Gruppi:** assegnano **permessi**; un utente può stare in molti gruppi
- **Delegation:** click destro su OU → *Delegate Control* → es. Tech Support può resettare password della OU Bankers (senza essere Domain Admin)

## Domini, Tree, Forest, Trust

- **Tree:** domini con namespace contiguo (`tbm.thm.loc` figlio di `thm.loc`)
- **Forest:** insieme di tree (anche namespace diversi) — confine di sicurezza
- **Trust one-way:** se AAA si fida di BBB → gli utenti di BBB accedono alle risorse di AAA (direzione trust **opposta** all'accesso). Tree/forest → trust **two-way** di default. Il trust non concede accesso automatico: va autorizzato

## Autenticazione (ripasso)

- **Kerberos** (default): user → KDC (AS-REQ) → **TGT** (cifrato con hash krbtgt) → richiesta **TGS** per il servizio (via SPN) → TGS cifrato con hash del **service owner** → presentato al servizio
- **NetNTLM** (legacy): challenge-response client↔server, il server verifica col DC (account locali: verifica locale via SAM)

## Promozione a Domain Controller (child domain)

```powershell
# Script di promozione: DNS → password admin → credenziali parent → Install-ADDSDomain
Import-Module ADDSDeployment
Install-ADDSDomain -Credential $parentCredentials -NewDomainName "tbm" `
  -NewDomainNetbiosName "TBM" -ParentDomainName "thm.loc" `
  -SafeModeAdministratorPassword $safeModePassword -InstallDns:$true `
  -CreateDnsDelegation:$true -DomainMode "6" -NoRebootOnCompletion:$true -Force:$true

Restart-Computer -Force   # riavvio per completare (attendere ~5 min)
```

## Join di una macchina al dominio

```powershell
# Credenziali domain admin + join
$sec = ConvertTo-SecureString 'password' -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential("TBM\Administrator", $sec)
Add-Computer -DomainName "TBM" -Credential $cred
Restart-Computer -Force
```

## GPO (Group Policy Objects)

- Create in *Group Policy Management* → linkate a una OU (valgono anche per le sub-OU)
- **Security Filtering:** di default si applicano ad *Authenticated Users*, restringibile
- Distribuite via share **SYSVOL** (`C:\Windows\SYSVOL\sysvol\` sul DC); sync fino a 2 ore
- Esempio: *Restricted Groups* (Computer Configuration → Policies → Windows Settings → Security Settings) per aggiungere "Product Admins" agli Administrators locali di tutti i server

```powershell
# Forza subito il sync delle GPO su una macchina
gpupdate /force
```

## Accesso RDP da Linux

```bash
xfreerdp /u:Administrator /p:'password' /d:DOMINIO.LOC /v:TARGET_IP /dynamic-resolution
```
