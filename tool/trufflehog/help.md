# TruffleHog — Caccia a credenziali nei repository

Scansiona la **history completa** dei repo Git (e molto altro: S3, GitLab, file system) cercando segreti via pattern noti e alta entropia. Le credenziali "rimosse" restano nei commit precedenti.

## Uso

```bash
# Scansiona un repo locale (tutta la history)
trufflehog git file:///path/to/repo

# Solo risultati verificati (segreti ancora validi)
trufflehog git file:///path/to/repo --only-verified

# Alternativa manuale veloce
git log -p | grep -i "password\|secret\|token\|key\|credential"
```

> Fonte: https://github.com/trufflesecurity/trufflehog
