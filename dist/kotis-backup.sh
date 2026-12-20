#!/bin/bash
# גיבוי מוצפן של כל מה שחשוב: מפתח ותעודת ה-CA, מסד הנתונים (חוקים, מכסות, מכשירים), מדיה וקובץ הסיסמאות.
# שימוש:  sudo bash kotis-backup.sh [תיקיית-יעד]     (ברירת מחדל: /root/kotis-backups)
# הקובץ מוצפן ב-AES-256 עם סיסמת גיבוי שתבחרו. בלי הסיסמה הזו אי אפשר לפתוח אותו — שמרו אותה במנהל סיסמאות.
set -e
[ "$(id -u)" = 0 ] || { echo "יש להריץ כ-root"; exit 1; }
DIR=${KOTIS_DIR:-/opt/kotis}; OUT=${1:-/root/kotis-backups}; mkdir -p "$OUT"; chmod 700 "$OUT"
F="$OUT/kotis-backup-$(date +%Y%m%d-%H%M%S).tar.gz.enc"
if [ -n "$KOTIS_BACKUP_PASS" ]; then PASS="$KOTIS_BACKUP_PASS"
else read -rsp "סיסמת גיבוי: " PASS; echo; read -rsp "שוב: " P2; echo; [ "$PASS" = "$P2" ] || { echo "הסיסמאות שונות"; exit 1; }; fi
[ ${#PASS} -ge 10 ] || { echo "סיסמת גיבוי קצרה מדי (לפחות 10 תווים)"; exit 1; }
cd "$DIR"; LIST=""; for x in ca kidwatch.db media; do [ -e "$x" ] && LIST="$LIST $x"; done
[ -f /etc/kotis.env ] && { cp /etc/kotis.env "$DIR/.kotis.env.bak"; LIST="$LIST .kotis.env.bak"; }
tar cz $LIST | KP="$PASS" openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass env:KP -out "$F"
rm -f "$DIR/.kotis.env.bak"; chmod 600 "$F"
echo "נשמר: $F ($(du -h "$F" | cut -f1))"
echo "העתיקו אותו למקום אחר (דיסק חיצוני / ענן פרטי) — הוא מוצפן ובטוח להעלאה. הסיסמה לא נשמרת בשום מקום."
