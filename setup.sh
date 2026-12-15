#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENTRY="$SCRIPT_DIR/sealion.py"
BIN_DIR="$HOME/.local/bin"
CMD_NAMES=("slconsole" "sealsay")

echo "=== SeaLion Console — Setup ==="
echo ""

# Installa chafa se mancante (rendering GIF su Ctrl+C)
if ! command -v chafa &>/dev/null; then
    echo "[setup] Installazione chafa..."
    if command -v apt &>/dev/null; then
        sudo apt install -y chafa 2>/dev/null || echo "  chafa non installato (opzionale)"
    elif command -v pacman &>/dev/null; then
        sudo pacman -S --noconfirm chafa 2>/dev/null || true
    fi
fi

# Assicura che sealion.py sia eseguibile
chmod +x "$ENTRY"

# Crea la cartella bin se non esiste
mkdir -p "$BIN_DIR"

# Crea i launcher (wrapper sottile, non symlink — funziona anche su NTFS/WSL)
for CMD_NAME in "${CMD_NAMES[@]}"; do
    cat > "$BIN_DIR/$CMD_NAME" <<EOF
#!/usr/bin/env bash
exec python3 "$ENTRY" "\$@"
EOF
    chmod +x "$BIN_DIR/$CMD_NAME"
    echo "Launcher creato: $BIN_DIR/$CMD_NAME"
done
echo ""

# Verifica PATH
if echo "$PATH" | tr ':' '\n' | grep -qx "$BIN_DIR"; then
    echo "  ✓ $BIN_DIR è già nel PATH"
else
    # Aggiunge al .bashrc se non c'è già
    EXPORT_LINE="export PATH=\"\$HOME/.local/bin:\$PATH\""
    if ! grep -qF '.local/bin' "$HOME/.bashrc" 2>/dev/null; then
        echo "" >> "$HOME/.bashrc"
        echo "# SeaLion Console" >> "$HOME/.bashrc"
        echo "$EXPORT_LINE" >> "$HOME/.bashrc"
        echo "  ✓ PATH aggiornato in ~/.bashrc"
        echo "    Esegui: source ~/.bashrc  (oppure apri un nuovo terminale)"
    else
        echo "  ✓ ~/.local/bin già presente in ~/.bashrc"
    fi
    export PATH="$BIN_DIR:$PATH"
fi

echo ""

# Icona + launcher .desktop (appare nella barra delle applicazioni)
ICON_DIR="$HOME/.local/share/icons/hicolor/256x256/apps"
APPS_DIR="$HOME/.local/share/applications"
if [ -f "$SCRIPT_DIR/assets/logo.png" ]; then
    mkdir -p "$ICON_DIR" "$APPS_DIR" "$HOME/.local/share/pixmaps"
    cp "$SCRIPT_DIR/assets/logo.png" "$ICON_DIR/slconsole.png"
    # Fallback pixmaps (alcuni DE non scansionano hicolor senza index.theme)
    cp "$SCRIPT_DIR/assets/logo.png" "$HOME/.local/share/pixmaps/slconsole.png"
    # index.theme minimo, senza il quale gtk-update-icon-cache fallisce
    if [ ! -f "$HOME/.local/share/icons/hicolor/index.theme" ]; then
        cat > "$HOME/.local/share/icons/hicolor/index.theme" <<'ICONEOF'
[Icon Theme]
Name=Hicolor
Comment=Fallback icon theme
Hidden=true
Directories=256x256/apps

[256x256/apps]
Size=256
Type=Fixed
ICONEOF
    fi
    cat > "$APPS_DIR/slconsole.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=SeaLion Console
Comment=SeaLion pentesting console
Exec=$BIN_DIR/slconsole
Icon=slconsole
Terminal=true
Categories=Development;Utility;
StartupNotify=true
EOF
    chmod +x "$APPS_DIR/slconsole.desktop"
    # Aggiorna cache icone se possibile
    command -v gtk-update-icon-cache &>/dev/null && gtk-update-icon-cache -q "$HOME/.local/share/icons/hicolor" 2>/dev/null || true
    command -v update-desktop-database &>/dev/null && update-desktop-database "$APPS_DIR" 2>/dev/null || true
    echo "Icona e launcher 'SeaLion Console' installati nel menu applicazioni"
else
    echo "[setup] assets/logo.png non trovato — launcher .desktop saltato"
fi

echo ""
echo "Installazione completata. Scrivi 'slconsole' o 'sealsay' per avviare."
