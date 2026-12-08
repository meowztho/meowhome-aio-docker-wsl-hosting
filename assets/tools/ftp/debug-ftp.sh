#!/usr/bin/env bash
set -euo pipefail

echo "======================================"
echo "MeowFTP Debug Report"
echo "======================================"
echo ""

project="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$project"
python3 tools/runtime_engine.py --project "$project" >/dev/null
docker compose ps -a ftp
container_id="$(docker compose ps -q ftp)"
if [[ ! "$container_id" =~ ^[0-9a-f]{12,64}$ ]]; then
  echo "Kein eindeutiger laufender FTP-Container in diesem Projekt." >&2
  exit 1
fi
echo "2️⃣  FTP Logs (letzte 30 Zeilen):"
echo "--------------------------------------"
docker logs --tail 30 "$container_id" 2>&1 || echo "Keine Logs verfuegbar"
echo ""

echo "3️⃣  vsftpd.conf:"
echo "--------------------------------------"
docker exec "$container_id" cat /etc/vsftpd/vsftpd.conf 2>/dev/null | head -30 || echo "❌ Nicht lesbar"
echo ""

echo "4️⃣  PAM Config:"
echo "--------------------------------------"
docker exec "$container_id" cat /etc/pam.d/vsftpd_virtual 2>/dev/null || echo "❌ Nicht lesbar"
echo ""

echo "5️⃣  Database Files:"
echo "--------------------------------------"
docker exec "$container_id" ls -la /etc/vsftpd/ 2>/dev/null | grep -E "users|\.db|\.txt" || echo "❌ Nicht verfuegbar"
echo ""

echo "7️⃣  User Configs:"
echo "--------------------------------------"
docker exec "$container_id" ls -la /etc/vsftpd/users.d/ 2>/dev/null || echo "❌ Nicht verfuegbar"
echo ""

echo "8️⃣  Port Bindings:"
echo "--------------------------------------"
docker port "$container_id"

echo "🔟 /var/www Permissions:"
echo "--------------------------------------"
docker exec "$container_id" ls -la /var/www 2>/dev/null | head -10 || echo "❌ Nicht verfuegbar"
echo ""

echo "======================================"
echo "Tipps:"
echo "  - Verwende für die Anmeldung den angezeigten FTP-Port."
echo "  - Live Logs:  docker compose logs -f ftp"
echo "  - Shell:      docker compose exec ftp sh"
echo "======================================"
