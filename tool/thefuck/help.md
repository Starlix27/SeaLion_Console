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

## Attivazione (automatica)

L'installer aggiunge da solo l'alias `eval "$(thefuck --alias)"` a `~/.bashrc`
e `~/.zshrc` (senza duplicarlo se già presente). Dopo l'installazione basta
aprire un nuovo terminale, oppure ricaricare con `source ~/.bashrc`.

## Perché è utile in pentest

Durante le sessioni veloci si sbagliano spesso flag e percorsi (`nmpa`, `gobuster dir -u` dimenticato, `sudo` mancante): `fuck` recupera il comando senza riscriverlo.
