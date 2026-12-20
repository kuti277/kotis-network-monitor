# קותיס ניטור רשת — התקנה ב-Windows בפקודה אחת. מריצים ב-PowerShell **כמנהל**:
#   irm https://raw.githubusercontent.com/kuti277/kotis-network-monitor/main/dist/kotis-windows.ps1 | iex
# אפשרויות (לפני הפקודה):  $env:KOTIS_IP = "192.168.1.10"
# התקנה חוזרת = עדכון גרסה; המסד והמפתחות ב-C:\kotis לא נמחקים.
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host "יש להריץ PowerShell כמנהל (Run as administrator)" -ForegroundColor Red; return }
$Dir = "C:\kotis"; $Repo = "https://github.com/kuti277/kotis-network-monitor/archive/refs/heads/main.zip"
function Refresh-Path { $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") }
function Need($cmd, $id) {
  if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw "winget חסר. התקינו ידנית $id ואז הריצו שוב." }
    Write-Host "מתקין $id ..."; winget install -e --id $id --scope machine --silent --accept-package-agreements --accept-source-agreements | Out-Null; Refresh-Path }
}
Need "python" "Python.Python.3.12"
Need "git" "Git.Git"
$openssl = "C:\Program Files\Git\usr\bin"; if (-not (Test-Path "$openssl\openssl.exe")) { throw "openssl לא נמצא ב-Git for Windows" }
$py = (Get-Command python).Source
if ($py -like "*WindowsApps*") { throw "נמצא קיצור Python של חנות Microsoft. התקינו Python מ-python.org והריצו שוב." }
# הורדת הקוד (בלי git clone): מחליפים רק קבצי תוכנה
$tmp = Join-Path $env:TEMP ("kotis" + [guid]::NewGuid().ToString("N")); New-Item -ItemType Directory $tmp | Out-Null
Invoke-WebRequest $Repo -OutFile "$tmp\r.zip" -UseBasicParsing; Expand-Archive "$tmp\r.zip" $tmp
New-Item -ItemType Directory -Force $Dir | Out-Null
$src = Get-ChildItem $tmp -Directory | Select-Object -First 1
Copy-Item "$($src.FullName)\kidwatch.py","$($src.FullName)\index.html","$($src.FullName)\README.md" $Dir -Force
Remove-Item $tmp -Recurse -Force
# סיסמת מפתח התעודה: נוצרת פעם אחת בלבד
if (-not [Environment]::GetEnvironmentVariable("KOTIS_CA_PASS","Machine")) {
  $pass = -join ((48..57)+(97..122) | Get-Random -Count 32 | ForEach-Object {[char]$_})
  [Environment]::SetEnvironmentVariable("KOTIS_CA_PASS", $pass, "Machine") }
$ip = $env:KOTIS_IP
if (-not $ip) { $ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -match '^(192\.168|10\.|172\.(1[6-9]|2\d|3[01]))' -and $_.PrefixOrigin -ne "WellKnown" } | Select-Object -First 1).IPAddress }
# חומת אש
foreach ($r in @(@("Kotis DNS","UDP","53"),@("Kotis Web","TCP","80,443,8080,8443"))) {
  if (-not (Get-NetFirewallRule -DisplayName $r[0] -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName $r[0] -Direction Inbound -Protocol $r[1] -LocalPort $r[2] -Action Allow | Out-Null } }
# הפעלה אוטומטית בכל הדלקה, כולל נתיב openssl
$cmd = "`$env:Path += ';$openssl'; Set-Location '$Dir'; & '$py' kidwatch.py --site-name 'קותיס ניטור רשת' --server-ip $ip"
$act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -Command `"$cmd`""
$trg = New-ScheduledTaskTrigger -AtStartup
$set = New-ScheduledTaskSettingsSet -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
$name = "KotisNetworkMonitor"
Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $name -Action $act -Trigger $trg -Settings $set -User "SYSTEM" -RunLevel Highest -Description "קותיס ניטור רשת" | Out-Null
Start-ScheduledTask -TaskName $name
Start-Sleep 4
Write-Host ""
Write-Host "  קותיס ניטור רשת הותקן ופועל (יעלה אוטומטית בכל הדלקה)" -ForegroundColor Green
Write-Host "  לוח הבקרה:  http://${ip}:8080"
Write-Host "  משתמש: kuti   סיסמה: kuti   (החליפו מיד בלשונית ⚙️ הגדרות)"
Write-Host "  השלב הבא: בנתב, הגדירו את ה-DNS של ה-DHCP לכתובת $ip — ושמרו על כתובת קבועה למחשב הזה."
