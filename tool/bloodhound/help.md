# BloodHound — Mappatura AD a grafi

Visualizza relazioni AD (gruppi, sessioni, ACL, delegation) come grafo per trovare path di privilege escalation verso Domain Admin. **SharpHound** è il collector Windows; **bloodhound-python** quello Linux.

## Raccolta dati

```bash
# Da Linux con credenziali valide (collector Python)
bloodhound-python -u utente -p 'password' -d dominio.loc -ns DC_IP -c All --zip
```

```powershell
# Su Windows domain-joined (Defender può bloccarlo)
.\SharpHound.exe --CollectionMethods All --Domain dominio.loc --ExcludeDCs
```

## Analisi rapida in SeaLion (senza installare BloodHound)

Con `serve on` apri `/bloodhound` (menu Server), carica lo zip e cerca il tuo utente.

## Analisi (BloodHound CE)

```bash
# Avvio rapido con Docker
curl -L https://ghst.ly/getbhce | docker compose -f - up
```
1. Browser → `http://localhost:8080` (password admin mostrata al primo avvio)
2. Administration → File Ingest → upload dello ZIP
3. Explore / Cypher (query predefinite) / Pathfinding (start→end node)

⚠️ Versioni BloodHound e SharpHound devono corrispondere. OpSec: `--ExcludeDCs`, `DCOnly`, `runas /netonly`.

> Fonti: https://github.com/SpecterOps/BloodHound · https://github.com/dirkjanm/BloodHound.py
