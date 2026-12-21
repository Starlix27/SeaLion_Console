# SharpHound — Collector BloodHound per Windows

⚠️ **Tool Windows-only**: non si installa su Linux, va **deliveryato** sul target Windows (upload via SMB/evil-winrm/webshell) ed eseguito lì. Windows Defender lo rileva: valutare esecuzione in-memory o esclusioni.

## Download (sulla macchina attaccante, per il delivery)

```bash
# Binario ufficiale dalla release BloodHound CE
wget https://github.com/SpecterOps/SharpHound/releases/latest/download/SharpHound.zip
```

## Uso (sul target Windows)

```cmd
:: Raccolta completa, escludendo i DC (meno rumoroso)
.\SharpHound.exe --CollectionMethods All --Domain dominio.loc --ExcludeDCs
```
Produce uno ZIP da esfiltrare e importare in BloodHound CE (vedi `tool/bloodhound`).

> Fonte: https://github.com/SpecterOps/SharpHound
