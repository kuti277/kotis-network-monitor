#!/bin/bash
# ===== קותיס ניטור רשת — יצירת קונטיינר ב-Proxmox והתקנה =====
# מריצים ב-Shell של שרת ה-Proxmox (לא בתוך קונטיינר), כשהקובץ kotis-install.sh באותה תיקייה:
#   bash kotis-proxmox.sh                               ← כתובת ב-DHCP
#   bash kotis-proxmox.sh 192.168.100.50/24 192.168.100.1   ← כתובת קבועה + שער (מומלץ)
set -e
NAME=network-control; IPCIDR=${1:-dhcp}; GW=$2; BRIDGE=${BRIDGE:-vmbr0}; STORAGE=${STORAGE:-local-lvm}; TSTORE=${TSTORE:-local}
HERE=$(cd "$(dirname "$0")" && pwd)
command -v pct >/dev/null || { echo "הסקריפט הזה רץ רק על שרת Proxmox"; exit 1; }
if [ ! -f "$HERE/kotis-install.sh" ]; then
  echo "מוריד את kotis-install.sh מ-GitHub ..."
  curl -fsSL -o "$HERE/kotis-install.sh" https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-install.sh || { echo "ההורדה נכשלה"; exit 1; }
fi
if pct list | awk '{print $NF}' | grep -qx "$NAME"; then echo "כבר קיים קונטיינר בשם $NAME — לא נוצר חדש"; exit 1; fi
pvesm status | awk '{print $1}' | grep -qx "$STORAGE" || STORAGE=$(pvesm status -content rootdir | awk 'NR==2{print $1}')
ID=$(pvesh get /cluster/nextid)
pveam update >/dev/null || true
TPL=$(pveam list "$TSTORE" | awk '/debian-12-standard/{print $1}' | tail -1)
if [ -z "$TPL" ]; then
  T=$(pveam available --section system | awk '/debian-12-standard/{print $2}' | tail -1)
  echo "מוריד תבנית $T ..."; pveam download "$TSTORE" "$T"; TPL="$TSTORE:vztmpl/$T"
fi
NET="name=eth0,bridge=$BRIDGE,ip=$IPCIDR"; [ -n "$GW" ] && NET="$NET,gw=$GW"
echo "יוצר קונטיינר $ID ($NAME) על $STORAGE ..."
pct create "$ID" "$TPL" --hostname "$NAME" --description "קותיס ניטור רשת" --tags kotis \
  --cores 1 --memory 512 --swap 256 --rootfs "$STORAGE:4" --net0 "$NET" --unprivileged 1 --onboot 1 --startup order=1
pct start "$ID"
echo "ממתין לרשת ..."; for i in $(seq 1 30); do pct exec "$ID" -- sh -c 'ip -4 addr show eth0 | grep -q "inet "' && break; sleep 2; done
pct push "$ID" "$HERE/kotis-install.sh" /root/kotis-install.sh
if [ "$IPCIDR" != dhcp ]; then pct exec "$ID" -- env KOTIS_IP="${IPCIDR%/*}" bash /root/kotis-install.sh
else pct exec "$ID" -- bash /root/kotis-install.sh; fi
echo; echo "הקונטיינר $ID ($NAME) נוצר, מוגדר לעלות אוטומטית (onboot), והתוכנה פועלת בו."
