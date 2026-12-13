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
cat > /tmp/alpersec <<EOT
#!/usr/bin/env bash
cd "$DIZIN" && exec $PY -m alpersec "\$@"
EOT
chmod +x /tmp/alpersec
if [ -w "$(dirname "$HEDEF")" ]; then mv /tmp/alpersec "$HEDEF"; else sudo mv /tmp/alpersec "$HEDEF"; fi
echo -e "${G}✓ Kuruldu! Başlatmak için: alpersec${N}"
