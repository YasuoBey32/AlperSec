#!/usr/bin/env bash
# AlperSec kurulum: Kali Linux, Ubuntu/Debian, Termux (Android), macOS
set -e
G='\033[92m'; C='\033[96m'; N='\033[0m'
echo -e "${C}⚡ AlperSec kuruluyor...${N}"
if [ -n "$PREFIX" ] && [[ "$PREFIX" == *com.termux* ]]; then
  pkg update -y && pkg install -y python git iproute2 nmap
  HEDEF="$PREFIX/bin/alpersec"
elif command -v apt >/dev/null 2>&1; then
  sudo apt update && sudo apt install -y python3 git iproute2
  HEDEF="/usr/local/bin/alpersec"
else
  HEDEF="/usr/local/bin/alpersec"
fi
DIZIN="$(cd "$(dirname "$0")" && pwd)"
PY=$(command -v python3 || command -v python)
if [ -w "$(dirname "$HEDEF")" ]; then GECICI="$HEDEF"; else GECICI="$(mktemp 2>/dev/null || echo "$HOME/alpersec.$$")"; fi
cat > "$GECICI" <<EOT
#!/usr/bin/env bash
PYTHONPATH="$DIZIN\${PYTHONPATH:+:\$PYTHONPATH}" exec $PY -m alpersec "\$@"
EOT
chmod +x "$GECICI"
[ "$GECICI" = "$HEDEF" ] || sudo mv "$GECICI" "$HEDEF"
echo -e "${G}✓ Kuruldu! Başlatmak için: alpersec${N}"
