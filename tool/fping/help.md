# fping — Host discovery ICMP veloce

Come ping, ma accetta subnet e liste di host: passa al target successivo senza aspettare il timeout. Ideale per mappare host vivi all'inizio di un assessment.

## Uso

```bash
# Host vivi in una subnet
fping -agq 10.211.11.0/24
```
`-a` solo host alive · `-g` genera target dalla netmask · `-q` quiet (niente output per-sonda)

```bash
# Da lista di IP
fping -f hosts.txt
```

> Pacchetto: fping (apt)
