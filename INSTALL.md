# קותיס ניטור רשת — הוראות התקנה מ-GitHub

כתובת הריפו: https://github.com/kuti277/kotis-network-monitor
ברירת מחדל לכניסה ללוח: משתמש `kuti`, סיסמה `kuti` — **להחליף מיד** בלשונית ⚙️ הגדרות.
הלוח: `http://כתובת-השרת:8080`

> לפני שמריצים סקריפט שהורדתם מהאינטרנט — פותחים ומעיינים בו (`less קובץ`). הסקריפטים כאן קצרים וקריאים.

---

## א. Proxmox (קונטיינר חדש בפקודה אחת)

ב-Shell של שרת ה-Proxmox (לא בתוך קונטיינר). מחליפים בכתובת פנויה ובשער שלכם:

```bash
bash <(wget -qO- https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-proxmox.sh) 192.168.100.50/24 192.168.100.1
```

נוצר קונטיינר `network-control` עם הדלקה אוטומטית (Start at boot), והתוכנה מותקנת ופועלת בו.
שינוי רשת/אחסון: `BRIDGE=vmbr1 STORAGE=local-zfs bash kotis-proxmox.sh ...`
**חשוב:** שמרו את הכתובת הקבועה, והגדירו אותה בנתב כ-DNS (סעיף 8 במדריך ה-PDF).

## ב. Linux / Raspberry Pi / קונטיינר (Debian, Ubuntu)

```bash
curl -fsSL https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-install.sh | sudo bash
```

עם כתובת קבועה ידועה: `curl -fsSL https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-install.sh | sudo KOTIS_IP=192.168.1.10 bash`
מותקן ל-`/opt/kotis`, שירות `kotis` שעולה אוטומטית. בדיקה: `systemctl status kotis`, יומן: `journalctl -u kotis -n 50`.

**עדכון גרסה:** מריצים שוב את אותן שתי פקודות. הן מחליפות רק את קבצי התוכנה — המפתחות, המסד, החוקים והמדיה לא נמחקים.

## ג. Windows 10 / 11

> המחשב חייב להיות דלוק תמיד, בכבל ועם כתובת קבועה. עדיף Proxmox או Raspberry Pi. הסקריפט לא נוסה על מחשב Windows אמיתי.

ב-PowerShell **כמנהל** (Run as administrator), פקודה אחת:

```powershell
irm https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-windows.ps1 | iex
```

מתקין Python ו-Git דרך winget אם חסרים, מוריד את התוכנה ל-`C:\kotis`, פותח חומת אש ויוצר משימה שעולה בכל הדלקה. כתובת ידנית: `$env:KOTIS_IP="192.168.1.10"` לפני הפקודה. עדכון: להריץ שוב.

## ד. גיבוי

**מה שווה לגבות:** `/opt/kotis/kidwatch.db` — שמות מכשירים, שיוך לילדים, חסימות, מכסות, התראות ורשימת מעקב.

**המפתחות אינם חיוניים.** כל שרת יוצר מפתח תעודה משלו, ואם הוא אובד נוצר חדש. המחיר: להתקין מחדש את התעודה במכשירי המשפחה כדי שהודעות חסימה ב-HTTPS יוצגו שוב. חסימות, מכסות והלוח לא מושפעים. (שרתים מסונכרנים חולקים רק את `KOTIS_PEER_KEY`, סיסמה משותפת קצרה.)

- **Proxmox (הכי פשוט):** Datacenter ← Backup ← Add — הקונטיינר `network-control`, שבועי, Snapshot, שמירת 4 אחרונים, ליעד על דיסק אחר. ובקונטיינר: Options ← Protection = Yes.
- **Linux / Windows:** מעתיקים מדי פעם את `kidwatch.db` למקום אחר.
- **גיבוי מוצפן (לא חובה), כולל מפתחות:**

```bash
curl -fsSL -O https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-backup.sh
sudo bash kotis-backup.sh
```
סיסמת הגיבוי אינה נשמרת בשום מקום — שמרו במנהל סיסמאות. הקובץ המוצפן בטוח להעלאה לענן פרטי. שחזור: `sudo bash kotis-install.sh` ואז `sudo bash kotis-restore.sh קובץ.tar.gz.enc`.

**לא מעלים** `ca/`, קבצי `.key` או `kidwatch.db` ל-GitHub, בייחוד לא לריפו ציבורי. התקנה ועדכון גרסה לא מוחקים נתונים.
