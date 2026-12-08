# thefuck

Corregge automaticamente il comando appena sbagliato: digita `fuck` e il tool propone (ed esegue) la versione corretta.

## Uso base

```bash
git brnch        # comando sbagliato
fuck             # → git branch
```

```bash
apt install nmap   # senza sudo → permission denied
fuck               # → sudo apt install nmap
```

## Opzioni utili

| Comando | Descrizione |
|---------|-------------|
| `fuck` | Propone la correzione del comando precedente |
| `fuck --yeah` / `fuck -y` | Esegue la correzione senza conferma |
| `fuck --repeat` / `fuck -r` | Ripete il comando precedente finché non riesce |
| `thefuck --alias` | Stampa l'alias da registrare nella shell |
| `thefuck --alias fuck` | Alias personalizzato |

## Attivazione (richiesta)

thefuck funziona tramite un alias di shell. Aggiungi a `~/.bashrc` o `~/.zshrc`:

```bash
eval "$(thefuck --alias)"
```

poi ricarica con `source ~/.bashrc` (o riavvia il terminale).

## Perché è utile in pentest

Durante le sessioni veloci si sbagliano spesso flag e percorsi (`nmpa`, `gobuster dir -u` dimenticato, `sudo` mancante): `fuck` recupera il comando senza riscriverlo.
