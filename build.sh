#!/bin/bash
# בונה את dist/kotis-install.sh — קובץ התקנה יחיד שמכיל את כל התוכנה
set -e; cd "$(dirname "$0")"; mkdir -p dist
{
cat <<'HDR'
#!/bin/bash
# ===== קותיס ניטור רשת — קובץ התקנה יחיד =====
# הרצה (כ-root) על Debian / Ubuntu / Raspberry Pi OS:   bash kotis-install.sh
# אפשרויות:  KOTIS_IP=192.168.1.10 (כתובת השרת, אחרת זיהוי אוטומטי)   KOTIS_UPSTREAM=1.1.1.1
set -e
# הרצה בצינור (curl | bash): הסקריפט אינו קובץ, לכן מורידים את עצמו לקובץ זמני ומריצים משם
if [ ! -f "$0" ]; then
  T=$(mktemp); curl -fsSL https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-install.sh -o "$T" && { [ -t 0 ] || cat >/dev/null; exec bash "$T" "$@"; }
  echo "ההורדה נכשלה"; exit 1
fi
[ "$(id -u)" = 0 ] || { echo "יש להריץ כ-root (sudo bash $0)"; exit 1; }
DIR=/opt/kotis
echo "== קותיס ניטור רשת: התקנה ל-$DIR =="
if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null; then
  if command -v apt-get >/dev/null; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 openssl ieee-data >/dev/null
  else echo "התקינו python3 ו-openssl ידנית והריצו שוב"; exit 1; fi
fi
mkdir -p "$DIR"
sed '1,/^__PAYLOAD__$/d' "$0" | base64 -d | tar xz -C "$DIR"
chmod 700 "$DIR"
if [ ! -f /etc/kotis.env ]; then
  umask 077; { echo "KOTIS_CA_PASS=$(openssl rand -hex 24)"; echo "KOTIS_ARGS=--upstream ${KOTIS_UPSTREAM:-1.1.1.1}${KOTIS_IP:+ --server-ip $KOTIS_IP}"; } > /etc/kotis.env
fi
# אם systemd-resolved תופס את פורט 53 — משחררים אותו
if command -v ss >/dev/null && ss -lunp 2>/dev/null | grep -q ':53 .*systemd-resolve'; then
  mkdir -p /etc/systemd/resolved.conf.d; printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/kotis.conf
  systemctl restart systemd-resolved || true; [ -e /run/systemd/resolve/resolv.conf ] && ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
fi
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
cat > /etc/systemd/system/kotis.service <<'UNIT'
[Unit]
Description=קותיס ניטור רשת (Kotis Network Monitor)
After=network-online.target
Wants=network-online.target
[Service]
EnvironmentFile=/etc/kotis.env
WorkingDirectory=/opt/kotis
ExecStart=/usr/bin/python3 /opt/kotis/kidwatch.py --site-name "קותיס ניטור רשת" $KOTIS_ARGS
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload; systemctl enable -q kotis; systemctl restart kotis; sleep 2
  systemctl is-active -q kotis && echo "השירות פועל ויעלה אוטומטית בכל הדלקה ✓" || { echo "השירות לא עלה — בדקו: journalctl -u kotis -n 30"; exit 1; }
else
  echo "אין systemd — הפעלה ידנית:  cd $DIR && KOTIS_CA_PASS=... python3 kidwatch.py"
fi
IP=${KOTIS_IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}
echo
echo "  לוח הבקרה:  http://$IP:8080"
echo "  משתמש: kuti   סיסמה: kuti   (החליפו מיד בלשונית ⚙️ הגדרות)"
echo "  השלב הבא: בנתב, הגדירו את ה-DNS של ה-DHCP לכתובת $IP"
exit 0
__PAYLOAD__
HDR
tar cz kidwatch.py index.html README.md | base64
} > dist/kotis-install.sh
chmod +x dist/kotis-install.sh; echo "built dist/kotis-install.sh ($(wc -c < dist/kotis-install.sh) bytes)"
