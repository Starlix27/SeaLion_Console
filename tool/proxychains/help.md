# ProxyChains — Forza il traffico TCP di qualunque tool in un proxy

Wrapper che instrada le connessioni di qualsiasi programma attraverso un proxy (SOCKS4/5, HTTP). Compagno naturale dei tunnel SSH `-D` e di Chisel per il pivoting.

## Uso

```bash
# Config: /etc/proxychains.conf — ultima riga, es. tunnel SSH dinamico:
# socks4 127.0.0.1 1080

# Qualunque comando attraverso il proxy
proxychains nxc smb 192.168.13.100 -u Administrator -H NT_HASH
proxychains psexec.py -hashes :NT_HASH dominio/Administrator@192.168.13.100
proxychains nmap -sT -Pn TARGET_IP     # con nmap: solo connect scan (-sT), niente ping
```

> Pacchetto: proxychains4 (apt)
