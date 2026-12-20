# קותיס ניטור רשת — הוראות התקנה מ-GitHub

כתובת הריפו: https://github.com/kuti277/kotis-network-monitor
ברירת מחדל לכניסה ללוח: משתמש `kuti`, סיסמה `kuti` — **להחליף מיד** בלשונית ⚙️ הגדרות.
הלוח: `http://כתובת-השרת:8080`

> לפני שמריצים סקריפט שהורדתם מהאינטרנט — פותחים ומעיינים בו (`less קובץ`). הסקריפטים כאן קצרים וקריאים.

---

## א. Proxmox (קונטיינר חדש בפקודה אחת)

ב-Shell של שרת ה-Proxmox (לא בתוך קונטיינר). מחליפים בכתובת פנויה ובשער שלכם:

```bash
wget -O kotis-proxmox.sh https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-proxmox.sh
bash kotis-proxmox.sh 192.168.100.50/24 192.168.100.1
```

נוצר קונטיינר `network-control` עם הדלקה אוטומטית (Start at boot), והתוכנה מותקנת ופועלת בו.
שינוי רשת/אחסון: `BRIDGE=vmbr1 STORAGE=local-zfs bash kotis-proxmox.sh ...`
**חשוב:** שמרו את הכתובת הקבועה, והגדירו אותה בנתב כ-DNS (סעיף 8 במדריך ה-PDF).

## ב. Linux / Raspberry Pi / קונטיינר (Debian, Ubuntu)

```bash
curl -fsSL -o kotis-install.sh https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-install.sh
sudo bash kotis-install.sh
```

עם כתובת קבועה ידועה: `sudo KOTIS_IP=192.168.1.10 bash kotis-install.sh`
מותקן ל-`/opt/kotis`, שירות `kotis` שעולה אוטומטית. בדיקה: `systemctl status kotis`, יומן: `journalctl -u kotis -n 50`.

**עדכון גרסה:** מריצים שוב את אותן שתי פקודות. הן מחליפות רק את קבצי התוכנה — המפתחות, המסד, החוקים והמדיה לא נמחקים.

## ג. Windows 10 / 11

> חשוב: מחשב Windows שמשמש שרת DNS חייב להיות דלוק תמיד, מחובר בכבל, עם כתובת IP קבועה. מומלץ יותר Proxmox/Raspberry Pi. הוראות Windows לא נבדקו על מכונת Windows אמיתית.

1. התקינו **Python 3** מ-https://www.python.org/downloads/ (סמנו Add python.exe to PATH).
2. התקינו **Git for Windows** מ-https://git-scm.com/download/win — הוא כולל את `openssl` שהמערכת צריכה ליצירת תעודה.
3. ב-PowerShell **כמנהל (Run as administrator)**:

```powershell
cd C:\
git clone https://github.com/kuti277/kotis-network-monitor kotis
cd kotis
$env:Path += ";C:\Program Files\Git\usr\bin"
$pass = -join ((48..57)+(97..122) | Get-Random -Count 32 | % {[char]$_})
[Environment]::SetEnvironmentVariable("KOTIS_CA_PASS", $pass, "Machine")
$pass   # <- העתיקו ושמרו במנהל סיסמאות! זו סיסמת מפתח התעודה
New-NetFirewallRule -DisplayName "Kotis" -Direction Inbound -Protocol UDP -LocalPort 53 -Action Allow
New-NetFirewallRule -DisplayName "Kotis web" -Direction Inbound -Protocol TCP -LocalPort 80,443,8080,8443 -Action Allow
python kidwatch.py --server-ip 192.168.1.10
```

(מחליפים את `192.168.1.10` בכתובת המחשב.) אם פורט 53 תפוס — כבו שיתוף אינטרנט (ICS) או Hyper-V NAT.

4. הפעלה אוטומטית בכל הדלקה (עדיין כמנהל):

```powershell
$a = New-ScheduledTaskAction -Execute "python.exe" -Argument "kidwatch.py --server-ip 192.168.1.10" -WorkingDirectory "C:\kotis"
$t = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "קותיס ניטור רשת" -Action $a -Trigger $t -User "SYSTEM" -RunLevel Highest
```

כדי שהמשימה תראה את משתנה הסביבה, הפעילו את המחשב מחדש פעם אחת אחרי הגדרת `KOTIS_CA_PASS`.
עדכון: `cd C:\kotis ; git pull` ואז הפעלה מחדש של המשימה. (המפתחות והמסד לא נמצאים ב-git ולא נמחקים.)

---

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
