# PowerView — Enumerazione AD offensiva (PowerShell)

⚠️ **Tool Windows** (script PowerShell, parte di PowerSploit): va deliveryato sul target (`Recon\PowerView.ps1`) e importato in una sessione PowerShell. Evoluzione offensiva di `net user`/`net group`: filtri, proprietà complete, piping.

## Uso (sul target)

```powershell
Import-Module .\PowerView.ps1

Get-DomainUser                  # tutti gli utenti con dettagli
Get-DomainUser -AdminCount      # utenti privilegiati
Get-DomainUser -SPN             # account con SPN (target Kerberoasting)
Get-DomainGroup "*admin*"       # gruppi filtrati
Get-DomainComputer              # computer del dominio
Find-LocalAdminAccess           # dove l'utente corrente è admin locale
```

> Fonte: https://github.com/PowerShellMafia/PowerSploit (Recon)
