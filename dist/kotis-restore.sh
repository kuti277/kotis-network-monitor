#!/bin/bash
# שחזור מגיבוי של kotis-backup.sh:   sudo bash kotis-restore.sh קובץ-הגיבוי.tar.gz.enc
# מריצים אחרי kotis-install.sh בשרת החדש (או באותו שרת). עוצר את השירות, משחזר, ומפעיל מחדש.
set -e
[ "$(id -u)" = 0 ] || { echo "יש להריץ כ-root"; exit 1; }
[ -f "$1" ] || { echo "שימוש: bash kotis-restore.sh קובץ.tar.gz.enc"; exit 1; }
DIR=${KOTIS_DIR:-/opt/kotis}; mkdir -p "$DIR"
if [ -n "$KOTIS_BACKUP_PASS" ]; then PASS="$KOTIS_BACKUP_PASS"; else read -rsp "סיסמת גיבוי: " PASS; echo; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; chmod 700 "$T"
KP="$PASS" openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:KP -in "$1" | tar xz -C "$T" || { echo "סיסמה שגויה או קובץ פגום"; exit 1; }
systemctl stop kotis 2>/dev/null || true
for x in ca kidwatch.db media; do [ -e "$T/$x" ] && { rm -rf "$DIR/$x"; cp -a "$T/$x" "$DIR/$x"; }; done
[ -f "$T/.kotis.env.bak" ] && { cp "$T/.kotis.env.bak" /etc/kotis.env; chmod 600 /etc/kotis.env; }
chmod 700 "$DIR" "$DIR/ca" 2>/dev/null || true
systemctl start kotis 2>/dev/null && echo "השירות הופעל" || echo "הפעילו ידנית"
echo "שוחזר ✓"
