# rpcclient — Enumerazione RPC/SMB (suite Samba)

Client RPC di Samba: con le **null session** su IPC$ permette di enumerare utenti, gruppi, share e password policy senza credenziali.

## Uso

```bash
# Connessione anonima (null session)
rpcclient -U "" TARGET_IP -N
```

Comandi nella shell interattiva:

```
enumdomusers        # utenti del dominio
enumdomgroups       # gruppi del dominio
getdompwinfo        # password policy
queryuser RID       # info su un utente (RID cycling: 500=Admin, utenti da 1000)
help                # lista completa comandi
```

```bash
# RID cycling one-liner (se enumdomusers è ristretto)
for i in $(seq 500 2000); do echo "queryuser $i" | rpcclient -U "" -N TARGET_IP 2>/dev/null | grep -i "User Name"; done
```

> Pacchetto: smbclient (apt) — include rpcclient
