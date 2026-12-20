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

## ד. המפתחות והסיסמאות — איפה הם, איך שומרים עליהם

| מה | איפה | למה חשוב |
|---|---|---|
| מפתח התעודה `ca.key` + תעודה | `/opt/kotis/ca/` (Windows: `C:\kotis\ca\`) | מי שמחזיק בו **וגם** יודע את הסיסמה יכול להתחזות לאתרים במכשירים שהתקינו את התעודה. הוא מוצפן. |
| סיסמת המפתח `KOTIS_CA_PASS` | `/etc/kotis.env` (Windows: משתנה מערכת) | בלעדיה המפתח לא נפתח. |
| המסד `kidwatch.db` | `/opt/kotis/` | כל החוקים, המכסות, המכשירים וההיסטוריה, וגם גיבוב הסיסמה ללוח. |
| סיסמת הלוח | מוצפנת (גיבוב) בתוך המסד | מחליפים בהגדרות. |
| מפתח סנכרון בין מקומות `KOTIS_PEER_KEY` | `/etc/kotis.env` | זהה בשני השרתים. |

### כללים
1. **לעולם לא מעלים את `ca/`, `*.key`, `kidwatch.db` או `/etc/kotis.env` ל-GitHub** — במיוחד לא לריפו ציבורי. הריפו כבר מוגדר להתעלם מהם (`.gitignore`).
2. ההתקנה והעדכון **לא מוחקים** מפתחות או נתונים; הם נוגעים רק בקבצי התוכנה.
3. אם המפתח אבד: לא אסון. יוצרים תעודה חדשה ומתקינים אותה מחדש במכשירים (החוקים והמכסות נשארים).

### גיבוי מוצפן (מומלץ אחת לשבוע ואחרי כל שינוי גדול)
```bash
curl -fsSL -O https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-backup.sh
curl -fsSL -O https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-restore.sh
sudo bash kotis-backup.sh
```
הסקריפט שואל **סיסמת גיבוי** (לפחות 10 תווים) ויוצר קובץ `kotis-backup-....tar.gz.enc` ב-`/root/kotis-backups`, מוצפן ב-AES-256. בתוכו: המפתחות, הסיסמאות, המסד והמדיה.
- **סיסמת הגיבוי אינה נשמרת בשום מקום.** שמרו אותה במנהל סיסמאות (Bitwarden / 1Password / KeePass) ובעותק מודפס בכספת. בלעדיה הגיבוי אינו ניתן לפתיחה.
- הקובץ המוצפן **בטוח להעלאה** למקום פרטי: דיסק חיצוני, Google Drive / OneDrive פרטי, או ריפו GitHub **פרטי**. לא לריפו ציבורי, גם מוצפן.
- שמרו לפחות שני עותקים במקומות שונים (למשל דיסק חיצוני + ענן פרטי).

### שחזור (שרת חדש, או אחרי תקלה)
```bash
sudo bash kotis-install.sh                    # מתקינים את התוכנה
sudo bash kotis-restore.sh kotis-backup-....tar.gz.enc   # משחזרים מפתחות ונתונים
```

### Proxmox: הגנה נוספת שלא תלויה בכלום
ב-Proxmox: **Datacenter ← Backup ← Add** — בוחרים את הקונטיינר `network-control`, לוח זמנים שבועי ויעד גיבוי (עדיף דיסק או NAS שונה מזה שבו רץ הקונטיינר), מצב Snapshot, שמירת 4 גיבויים אחרונים. כך גם מחיקה בטעות של הקונטיינר ניתנת לשחזור. אפשר להפעיל גם הצפנה בגיבוי של Proxmox.

### מניעת מחיקה בטעות
- Proxmox: בקונטיינר ← Options ← **Protection = Yes** (מונע מחיקה בטעות).
- Linux: אפשר להגן על קובץ המפתח: `sudo chattr +i /opt/kotis/ca/ca.key` (ביטול: `-i`).
