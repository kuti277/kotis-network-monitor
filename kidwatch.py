#!/usr/bin/env python3
"""KidWatch - לוח בקרה ביתי: שרת DNS + רישום גלישה לפי מכשיר + הפניית אתרים.
ללא תלויות חיצוניות (Python 3.8+). הרצה: sudo python3 kidwatch.py
"""
import urllib.request, hashlib, argparse, base64, getpass, html, ipaddress, ssl, sys, subprocess, uuid, json, mimetypes, os, re, secrets, socket, sqlite3, struct, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

A = argparse.ArgumentParser()
A.add_argument("--dns-port", type=int, default=53)
A.add_argument("--web-port", type=int, default=8080)
A.add_argument("--upstream", default="1.1.1.1")
A.add_argument("--db", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "kidwatch.db"))
A.add_argument("--password", default=os.environ.get("KIDWATCH_PASSWORD"))
A.add_argument("--block-port", type=int, default=80)
A.add_argument("--tls-port", type=int, default=443)
A.add_argument("--admin-ips", default="", help="רשימת IP/רשתות שמותר להם להיכנס ללוח, מופרדים בפסיק")
A.add_argument("--admin-tls-port", type=int, default=8443)
A.add_argument("--admin-https-only", action="store_true", help="הפניית הלוח ל-HTTPS בלבד")
A.add_argument("--peer", default=None, help="כתובת הלוח של השרת השני, למשל http://100.64.0.2:8080 (מומלץ דרך Tailscale)")
A.add_argument("--peer-key", default=os.environ.get("KOTIS_PEER_KEY"), help="מפתח משותף לסנכרון (זהה בשני השרתים)")
A.add_argument("--follow", action="store_true", help="העתקת חוקים/מכסות/מעקב מהשרת השני (השרת הראשי)")
A.add_argument("--site-name", default=None)
A.add_argument("--sync-interval", type=int, default=60)
A.add_argument("--server-ip", default=None)
A.add_argument("--leases", default="/var/lib/misc/dnsmasq.leases")
ARGS = A.parse_args()
PASSWORD = ARGS.password or "kuti"   # ברירת מחדל: משתמש kuti / סיסמה kuti — מחליפים בלשונית "הגדרות"
MEDIA = os.path.join(os.path.dirname(os.path.abspath(ARGS.db)), "media"); os.makedirs(MEDIA, exist_ok=True)
BRAND = "קותיס מערכות הגנה מתקדמות"
APP_NAME = "קותיס ניטור רשת"
SELF_NAMES = {"kotis", "kotis.lan", "kotis.home", "kotis.local"}   # http://kotis:8080 מכל מכשיר ברשת
def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.connect(("8.8.8.8", 80)); return s.getsockname()[0]
    except Exception: return "127.0.0.1"
    finally: s.close()
SERVER_IP = ARGS.server_ip or lan_ip()
def _valid_ip(x):
    try: ipaddress.IPv4Address(x); return True
    except Exception: return False
ADMIN_NETS = [ipaddress.ip_network(x.strip(), strict=False) for x in ARGS.admin_ips.split(",") if x.strip()] + [ipaddress.ip_network("127.0.0.0/8")]
FAILS = {}

DBL = threading.Lock()
db = sqlite3.connect(ARGS.db, check_same_thread=False)
db.executescript("""
CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, ip TEXT, host TEXT, name TEXT DEFAULT '', owner TEXT DEFAULT '',
  type TEXT DEFAULT '', model TEXT DEFAULT '', note TEXT DEFAULT '', first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS queries(id INTEGER PRIMARY KEY, ts REAL, ip TEXT, mac TEXT, domain TEXT, qtype INT, action TEXT);
CREATE INDEX IF NOT EXISTS q_mac ON queries(mac, ts); CREATE INDEX IF NOT EXISTS q_ts ON queries(ts);
CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY, mac TEXT, ip TEXT, start REAL, end REAL);
CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY, domain TEXT, target TEXT, mac TEXT DEFAULT '', enabled INT DEFAULT 1, created REAL);
CREATE TABLE IF NOT EXISTS watch(id INTEGER PRIMARY KEY, pattern TEXT, kind TEXT DEFAULT 'domain', label TEXT DEFAULT '', created REAL);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, ts REAL, mac TEXT, owner TEXT, name TEXT, minutes INT, status TEXT DEFAULT 'pending');
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS limits(id INTEGER PRIMARY KEY, scope TEXT, minutes INT DEFAULT 120, minutes_we INT DEFAULT -1, allow TEXT DEFAULT '', title TEXT DEFAULT '', message TEXT DEFAULT '', media TEXT DEFAULT '', extra INT DEFAULT 0, extra_date TEXT DEFAULT '', enabled INT DEFAULT 1);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts REAL, mac TEXT, ip TEXT, domain TEXT, pattern TEXT, kind TEXT);
""")
for _c, _d in [("kind", "TEXT DEFAULT 'redirect'"), ("title", "TEXT DEFAULT ''"), ("message", "TEXT DEFAULT ''"), ("media", "TEXT DEFAULT ''"), ("days", "TEXT DEFAULT ''"), ("start", "TEXT DEFAULT ''"), ("end", "TEXT DEFAULT ''"), ("exempt", "TEXT DEFAULT ''"), ("until", "REAL DEFAULT 0"), ("tag", "TEXT DEFAULT ''")]:
    try: db.execute(f"ALTER TABLE rules ADD COLUMN {_c} {_d}")
    except sqlite3.OperationalError: pass
try: db.execute("ALTER TABLE devices ADD COLUMN onboard INT DEFAULT 0")
except sqlite3.OperationalError: pass
try: db.execute("ALTER TABLE devices ADD COLUMN portal_ts REAL DEFAULT 0")
except sqlite3.OperationalError: pass
_r = db.execute("SELECT v FROM settings WHERE k='server_ip'").fetchone()
if _r and _valid_ip(_r[0]) and not ARGS.server_ip: SERVER_IP = _r[0]
db.commit()
def q(sql, a=(), one=False, commit=False):
    with DBL:
        c = db.execute(sql, a)
        if commit: db.commit()
        r = c.fetchall()
        cols = [d[0] for d in c.description] if c.description else []
    r = [dict(zip(cols, x)) for x in r]
    return (r[0] if r else None) if one else r

# ---------- זיהוי מכשירים ----------
OUI = {}
for p in ("/usr/share/ieee-data/oui.txt", "/usr/share/nmap/nmap-mac-prefixes", "/var/lib/ieee-data/oui.txt"):
    if os.path.exists(p):
        try:
            for line in open(p, errors="ignore"):
                if "(hex)" in line:
                    a, b = line.split("(hex)"); OUI[a.strip().replace("-", ":").lower()] = b.strip()
                elif len(line) > 7 and line[6] in " \t" and all(c in "0123456789ABCDEFabcdef" for c in line[:6]):
                    OUI[":".join(line[i:i+2] for i in (0, 2, 4)).lower()] = line[7:].strip()
        except Exception: pass
        break
def vendor(mac):
    if not re.fullmatch(r"[0-9a-fA-F:]{17}", mac or ""): return ""   # מזהה פנימי (ip:...) אינו MAC
    if int(mac[:2], 16) & 2: return "כתובת MAC אקראית (פרטיות בטלפון)"
    return OUI.get(mac[:8].lower(), "")
GUESS = [("iphone", "טלפון (iPhone)"), ("ipad", "טאבלט (iPad)"), ("macbook", "מחשב נייד (Mac)"), ("galaxy", "טלפון (Samsung)"),
  ("android", "טלפון (Android)"), ("playstation", "קונסולה"), ("ps5", "קונסולה"), ("xbox", "קונסולה"), ("switch", "קונסולה"),
  ("tv", "טלוויזיה"), ("desktop", "מחשב"), ("laptop", "מחשב נייד"), ("pixel", "טלפון (Pixel)"), ("redmi", "טלפון (Xiaomi)"), ("chromecast", "סטרימר")]
def guess_type(host, ven):
    h = (host or "").lower() + " " + (ven or "").lower()
    for k, v in GUESS:
        if k in h: return v
    if "apple" in h: return "מכשיר Apple"
    if "אקראית" in h: return "טלפון/טאבלט (כנראה)"
    return ""
def parse_arp_text(txt):
    out = {}
    for line in txt.splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})", line)
        if m:
            ip, mac = m.groups(); mac = ":".join(x.zfill(2) for x in re.split(r"[:-]", mac)).lower()
            if mac != "ff:ff:ff:ff:ff:ff" and not ip.startswith(("224.", "239.", "255.")): out[ip] = mac
    return out
def read_arp():
    out = {}
    try:
        if os.path.exists("/proc/net/arp"):
            for l in open("/proc/net/arp").read().splitlines()[1:]:
                f = l.split()
                if len(f) >= 4 and f[3] != "00:00:00:00:00:00" and int(f[2], 16) & 2: out[f[0]] = f[3].lower()
        else:  # Windows / macOS
            out = parse_arp_text(subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5).stdout)
    except Exception: pass
    return out
def read_leases():
    out = {}
    try:
        for l in open(ARGS.leases):
            f = l.split()
            if len(f) >= 4 and f[3] != "*": out[f[2].lower()] = f[3]
    except Exception: pass
    return out
IP2MAC = {}
def upsert_device(mac, ip, host=None):
    now = time.time(); ven = vendor(mac)
    d = q("SELECT * FROM devices WHERE mac=?", (mac,), one=True)
    if not d:
        q("INSERT INTO devices(mac,ip,host,type,model,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)",
          (mac, ip, host or "", guess_type(host, ven), ven, now, now), commit=True)
        if setting("alert_newdevice", "1") == "1":
            q("INSERT INTO alerts(ts,mac,ip,domain,pattern,kind) VALUES(?,?,?,?,?,?)", (now, mac, ip, host or "", "מכשיר חדש", "newdevice"), commit=True)
            notify("📶 קותיס: מכשיר חדש ברשת", f"{host or mac} ({ip}) — {ven or 'לא מזוהה'}. היכנסו ללוח כדי לתת לו שם ולשייך.")
    else:
        q("UPDATE devices SET ip=?, last_seen=?, host=COALESCE(NULLIF(?,''),host) WHERE mac=?", (ip, now, host or "", mac), commit=True)
def poller():
    while True:
        try:
            if os.name == "posix":  # ping-sweep קל כדי שה-ARP יתמלא
                pass
            arp = read_arp(); lease = read_leases(); now = time.time()
            IP2MAC.clear(); IP2MAC.update({ip: m for ip, m in arp.items()})
            for ip, mac in arp.items():
                upsert_device(mac, ip, lease.get(mac))
                s = q("SELECT * FROM sessions WHERE mac=? ORDER BY id DESC LIMIT 1", (mac,), one=True)
                if s and now - s["end"] < 300: q("UPDATE sessions SET end=?, ip=? WHERE id=?", (now, ip, s["id"]), commit=True)
                else: q("INSERT INTO sessions(mac,ip,start,end) VALUES(?,?,?,?)", (mac, ip, now, now), commit=True)
            q("DELETE FROM rules WHERE until>0 AND until<?", (now,), commit=True)
            rd = int(setting("retain_days", "90") or "0")
            if rd > 0:
                cut = now - rd * 86400
                q("DELETE FROM queries WHERE ts<?", (cut,), commit=True); q("DELETE FROM alerts WHERE ts<?", (cut,), commit=True)
                q("DELETE FROM sessions WHERE end<?", (cut,), commit=True)
            # זיהוי "מכשיר שהושתק" — מכשיר שנמצא ברשת אך הפסיק לשאול את השרת (ייתכן DNS אחר/VPN)
            if setting("detect_silent", "0") == "1":
                try:
                    thr = int(setting("silent_min", "20") or "20") * 60
                    for d in q("SELECT * FROM devices WHERE last_seen>?", (now - 150,)) or []:
                        m = d["mac"]
                        if not m or bypass_exempt(m, d["owner"]): continue
                        lastq = q("SELECT MAX(ts) t FROM queries WHERE mac=?", (m,), one=True)
                        lq = (lastq or {}).get("t") or 0
                        if not lq: continue  # מעולם לא שאל אותנו — לא רלוונטי
                        if now - lq <= thr: continue  # עדיין שואל — תקין
                        recent = q("SELECT MAX(ts) t FROM alerts WHERE mac=? AND kind='silent'", (m,), one=True)
                        ra = (recent or {}).get("t") or 0
                        if now - ra < 6 * 3600: continue  # כבר התרענו לאחרונה
                        mins = int((now - lq) / 60)
                        q("INSERT INTO alerts(ts,mac,ip,domain,pattern,kind) VALUES(?,?,?,?,?,?)",
                          (now, m, d["ip"] or "", "", f"אין בקשות DNS {mins} דק'", "silent"), commit=True)
                        nm = d["host"] or d["name"] or m
                        notify("🔕 קותיס: מכשיר שקט",
                               f"{nm} מחובר לרשת אך לא שולח בקשות DNS לשרת כבר {mins} דקות. "
                               f"ייתכן שהוא משתמש ב-DNS אחר / VPN / DoH — או פשוט לא גולש כרגע.")
                except Exception as e: print("silent:", e)
        except Exception as e: print("poller:", e)
        time.sleep(30)

# ---------- DNS ----------
def parse_q(p):
    i, labels = 12, []
    while p[i]:
        n = p[i]; labels.append(p[i+1:i+1+n].decode("ascii", "ignore").lower()); i += n + 1
    return ".".join(labels), struct.unpack("!HH", p[i+1:i+5])[0], i + 5
def skip_name(p, i):
    while True:
        n = p[i]
        if n == 0: return i + 1
        if n & 0xC0 == 0xC0: return i + 2
        i += n + 1
def upstream(pkt, timeout=3):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    try: s.sendto(pkt, (ARGS.upstream, 53)); return s.recvfrom(4096)[0]
    finally: s.close()
def resolve_a(name):
    try: socket.inet_aton(name); return [name]
    except OSError: pass
    pkt = struct.pack("!HHHHHH", secrets.randbelow(65535), 0x0100, 1, 0, 0, 0)
    pkt += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    try:
        r = upstream(pkt); an = struct.unpack("!H", r[6:8])[0]; _, _, i = parse_q(r); ips = []
        for _ in range(an):
            i = skip_name(r, i); t, _, _, ln = struct.unpack("!HHIH", r[i:i+10]); i += 10
            if t == 1 and ln == 4: ips.append(socket.inet_ntoa(r[i:i+4]))
            i += ln
        return ips
    except Exception: return []
# --- שמירת גישה לרשת הפנימית (LAN) ברמת שם: חוסם תשובות לכתובות פרטיות למי שלא ברשימה הלבנה ---
_PRIV = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8")]
def is_private_ip(ips):
    try: a = ipaddress.ip_address(ips); return any(a in n for n in _PRIV)
    except ValueError: return False
def resp_has_private(resp):
    """האם תשובת ה-DNS מכילה רשומת A לכתובת פרטית (שירות ברשת הפנימית)."""
    try:
        an = struct.unpack("!H", resp[6:8])[0]; _, _, i = parse_q(resp)
        for _ in range(an):
            i = skip_name(resp, i); t, _, _, ln = struct.unpack("!HHIH", resp[i:i+10]); i += 10
            if t == 1 and ln == 4 and is_private_ip(socket.inet_ntoa(resp[i:i+4])): return True
            i += ln
        return False
    except Exception: return False
def nxdomain(pkt, end):
    """תשובת NXDOMAIN (אין כתובת) לאותה שאילתה."""
    return pkt[:2] + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + pkt[12:end]
def lan_allowed(mac, owner):
    al = [x for x in setting("lan_allow", "").split(",") if x]
    return (mac in al) or (owner and "owner:" + owner in al)
def _mins(t): h, m = t.split(":"); return int(h) * 60 + int(m)
def rule_active(r, t=None):
    """ימים: 0=ראשון … 6=שבת. שעות לפי השעון המקומי של השרת; טווח שחוצה חצות נתמך."""
    t = t or time.localtime(); days = [x for x in (r.get("days") or "").split(",") if x]
    today = (t.tm_wday + 1) % 7; cur = t.tm_hour * 60 + t.tm_min
    if not (r.get("start") and r.get("end")): return (not days) or str(today) in days
    a, b = _mins(r["start"]), _mins(r["end"])
    if a == b: return (not days) or str(today) in days
    if a < b: return a <= cur < b and ((not days) or str(today) in days)
    if cur >= a: return (not days) or str(today) in days
    if cur < b: return (not days) or str((today - 1) % 7) in days  # אחרי חצות שייך ליום שהתחיל
    return False
CAPTIVE = {"captive.apple.com", "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients3.google.com", "www.msftconnecttest.com", "msftconnecttest.com", "detectportal.firefox.com"}
# ---------- מכסת זמן יומית ----------
USAGE = {"t": 0, "d": {}}; LIMC = {}
REMOTE = {"owners": {}, "devices": [], "site": "", "t": 0, "ok": None, "err": "", "ver": 0}
PEER_KEY = ARGS.peer_key
def local_midnight():
    lt = time.localtime(); return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
def usage_minutes():
    """דקות פעילות היום לכל מכשיר: דקה נחשבת פעילה אם בוצעו בה לפחות N פניות אמיתיות (לא רעש רקע). זו הערכה, לא זמן מסך מדויק."""
    if time.time() - USAGE["t"] < 15: return USAGE["d"]
    t0 = local_midnight(); thr = int(setting("usage_threshold", "4"))
    noise = " AND ".join("domain NOT LIKE ?" for _ in NOISE)
    rows = q(f"SELECT mac, CAST(ts/60 AS INT) m FROM queries WHERE ts>=? AND action='ok' AND qtype IN (1,28) AND {noise} GROUP BY mac, m HAVING COUNT(*)>=?",
             (t0, *["%" + n + "%" for n in NOISE], thr))
    d = {}
    for r in rows: d.setdefault(r["mac"], set()).add(r["m"])
    USAGE["t"] = time.time(); USAGE["d"] = d; return d
def limit_state(l):
    c = LIMC.get(l["id"])
    key = (l["minutes"], l["minutes_we"], l["extra"], l["extra_date"], l["scope"], REMOTE["ver"])
    if c and time.time() - c[0] < 15 and c[2] == key: return c[1]
    d = usage_minutes(); sc = l["scope"]
    macs = [x["mac"] for x in q("SELECT mac FROM devices WHERE owner=?", (sc[6:],))] if sc.startswith("owner:") else [sc]
    mins = set()
    for m in macs: mins |= d.get(m, set())
    if sc.startswith("owner:"):  # דקות שהילד גלש בשרת/מקום השני
        t0 = local_midnight(); mins |= {m for m in REMOTE["owners"].get(sc[6:], ()) if m * 60 >= t0}
    we = time.localtime().tm_wday in (4, 5)  # שישי–שבת
    base = l["minutes_we"] if (we and l["minutes_we"] is not None and l["minutes_we"] >= 0) else l["minutes"]
    extra = l["extra"] if l["extra_date"] == time.strftime("%Y-%m-%d") else 0
    st = {"used": len(mins), "limit": base + extra, "base": base, "extra": extra, "exceeded": len(mins) >= base + extra, "devices": len(macs)}
    LIMC[l["id"]] = (time.time(), st, key); return st
def limit_block(mac, owner, domain):
    for l in q("SELECT * FROM limits WHERE enabled=1"):
        sc = l["scope"]
        if sc != mac and not (sc.startswith("owner:") and owner and sc[6:] == owner): continue
        if any(domain == a or domain.endswith("." + a) for a in (l["allow"] or "").split(",") if a): continue
        if limit_state(l)["exceeded"]:
            return {"kind": "block", "limit": 1, "target": "", "title": l["title"] or "הגעת למכסת הזמן היומית", "message": l["message"] or "נגמר הזמן להיום. נתראה מחר!", "media": l["media"]}
def local_owner_minutes():
    d = usage_minutes(); res = {}
    for dev in q("SELECT mac,owner FROM devices WHERE owner!=''"): res.setdefault(dev["owner"], set()).update(d.get(dev["mac"], ()))
    return {o: sorted(v) for o, v in res.items()}
RULE_COLS = ["id", "domain", "target", "mac", "enabled", "created", "kind", "title", "message", "media", "days", "start", "end", "exempt"]
LIMIT_COLS = ["id", "scope", "minutes", "minutes_we", "allow", "title", "message", "media", "extra", "extra_date", "enabled"]
WATCH_COLS = ["id", "pattern", "kind", "label", "created"]
def sync_export():
    now = time.time()
    devs = [{"name": d["name"] or d["host"] or d["mac"], "owner": d["owner"], "type": d["type"], "online": now - (d["last_seen"] or 0) < 120, "last_seen": d["last_seen"]} for d in q("SELECT * FROM devices ORDER BY last_seen DESC")]
    return {"site": ARGS.site_name or socket.gethostname(), "t": now, "usage": local_owner_minutes(), "devices": devs,
            "config": {"rules": q("SELECT * FROM rules"), "limits": q("SELECT * FROM limits"), "watch": q("SELECT * FROM watch")}}
def peer_get(path, raw=False):
    req = urllib.request.Request(ARGS.peer.rstrip("/") + path, headers={"X-Kotis-Key": PEER_KEY or "", "User-Agent": "Kotis-sync"})
    data = urllib.request.urlopen(req, timeout=15).read(); return data if raw else json.loads(data)
def apply_config(cfg):
    def ins(table, cols, rows):
        db.execute(f"DELETE FROM {table}")
        for r in rows: db.execute(f"INSERT INTO {table}({','.join(cols)}) VALUES({','.join('?' * len(cols))})", [r.get(c) for c in cols])
    with DBL:
        ins("rules", RULE_COLS, cfg.get("rules", [])); ins("limits", LIMIT_COLS, cfg.get("limits", [])); ins("watch", WATCH_COLS, cfg.get("watch", [])); db.commit()
    LIMC.clear()
    for it in cfg.get("rules", []) + cfg.get("limits", []):  # קבצי וידאו/שמע חסרים
        f = os.path.basename(it.get("media") or "")
        if f and not os.path.exists(os.path.join(MEDIA, f)):
            try: open(os.path.join(MEDIA, f), "wb").write(peer_get("/api/sync/media/" + f, raw=True))
            except Exception as e: print("sync media:", e)
def sync_loop():
    while True:
        try:
            ex = peer_get("/api/sync/export")
            REMOTE.update(owners={o: set(v) for o, v in ex.get("usage", {}).items()}, devices=ex.get("devices", []), site=ex.get("site", ""), t=time.time(), ok=True, err="", ver=REMOTE["ver"] + 1)
            if ARGS.follow: apply_config(ex.get("config", {}))
        except Exception as e: REMOTE.update(ok=False, err=type(e).__name__ + ": " + str(e)[:120])
        time.sleep(max(5, ARGS.sync_interval))
SAFE_YT = {"strict": "restrict.youtube.com", "moderate": "restrictmoderate.youtube.com"}
def safe_host(name):
    if re.fullmatch(r"(www\.)?google\.(com|co\.[a-z]{2}|[a-z]{2,3})", name): return "forcesafesearch.google.com"
    if name == "www.youtube.com" or name.endswith(".youtube.com") or name in ("youtube.com", "m.youtube.com") or name.endswith("youtubei.googleapis.com"): return SAFE_YT.get(setting("safesearch_yt", "moderate"), "restrictmoderate.youtube.com")
    if name in ("www.bing.com", "bing.com"): return "strict.bing.com"
    if name in ("duckduckgo.com", "www.duckduckgo.com"): return "safe.duckduckgo.com"
    return None
def safesearch_on(mac, owner):
    if setting("safesearch", "0") != "1": return False
    ex = (setting("safesearch_exempt", "")).split(",")
    if mac in ex or (owner and "owner:" + owner in ex): return False
    return True
def find_rule(domain, mac):
    d = q("SELECT owner FROM devices WHERE mac=?", (mac,), one=True); owner = (d or {}).get("owner", "")
    for r in q("SELECT * FROM rules WHERE enabled=1 ORDER BY LENGTH(domain) DESC"):
        if not (r["domain"] == "*" or domain == r["domain"] or domain.endswith("." + r["domain"])): continue
        sc = r["mac"]
        if sc and sc != mac and not (sc.startswith("owner:") and owner and sc[6:] == owner): continue
        ex = (r["exempt"] or "").split(",")
        if mac in ex or (owner and "owner:" + owner in ex): continue
        if (r["until"] or 0) and time.time() > r["until"]: continue
        if rule_active(r): return r
    if domain and setting("detect_bypass", "0") == "2" and is_bypass(domain) and not bypass_exempt(mac, owner):
        return {"kind": "block", "bypass": 1, "target": "", "title": "עקיפה נחסמה 🛡", "message": "השימוש ב-VPN או ב-DNS חלופי חסום ברשת הבית.", "media": ""}
    if domain: return limit_block(mac, owner, domain)
def report(days=7):
    """סיכום לכל ילד/מכשיר על פני N ימים: דקות גלישה, אתרים מובילים, חסימות, התראות."""
    t0 = local_midnight() - (max(1, days) - 1) * 86400; thr = int(setting("usage_threshold", "4"))
    noise = " AND ".join("domain NOT LIKE ?" for _ in NOISE); nz = ["%" + n + "%" for n in NOISE]
    rows = q(f"SELECT mac, CAST(ts/86400 AS INT) d, CAST(ts/60 AS INT) m FROM queries WHERE ts>=? AND action IN ('ok','safesearch') AND qtype IN (1,28) AND {noise} GROUP BY mac, m HAVING COUNT(*)>=?", (t0, *nz, thr))
    permac = {}
    for r in rows: permac.setdefault(r["mac"], {}).setdefault(r["d"], set()).add(r["m"])
    devs = q("SELECT mac,name,host,owner FROM devices")
    groups = {}  # key -> {name, macs[]}
    for d in devs:
        key = ("owner:" + d["owner"]) if d["owner"] else ("mac:" + d["mac"])
        g = groups.setdefault(key, {"name": d["owner"] or d["name"] or d["host"] or d["mac"], "macs": []}); g["macs"].append(d["mac"])
    out = []
    for key, g in groups.items():
        byday = {}
        for m in g["macs"]:
            for dday, mins in permac.get(m, {}).items(): byday.setdefault(dday, set()).update(mins)
        total = sum(len(v) for v in byday.values()); active_days = len(byday) or 1
        ph = ",".join("?" for _ in g["macs"])
        top = q(f"SELECT domain, COUNT(*) c FROM queries WHERE ts>=? AND mac IN ({ph}) AND action IN ('ok','safesearch') AND qtype IN (1,28) AND {noise} GROUP BY domain ORDER BY c DESC LIMIT 8", (t0, *g["macs"], *nz))
        blocked = q(f"SELECT COUNT(*) c FROM queries WHERE ts>=? AND mac IN ({ph}) AND action IN ('block','limit')", (t0, *g["macs"]), one=True)["c"]
        alr = q(f"SELECT COUNT(*) c FROM alerts WHERE ts>=? AND mac IN ({ph})", (t0, *g["macs"]), one=True)["c"]
        if total == 0 and blocked == 0 and alr == 0: continue
        out.append({"name": g["name"], "is_child": key.startswith("owner:"), "minutes": total, "avg": round(total / active_days), "days": days,
                    "blocked": blocked, "alerts": alr, "top": [{"domain": t["domain"], "c": t["c"]} for t in top]})
    out.sort(key=lambda x: -x["minutes"]); return out
def report_text(days=7):
    lines = [f"📊 דוח {days} ימים אחרונים:"]
    for r in report(days):
        h, m = divmod(r["minutes"], 60); lines.append(f"• {r['name']}: {h}ש׳ {m}דק׳ (ממוצע {r['avg']}/יום), נחסמו {r['blocked']}, התראות {r['alerts']}")
    if len(lines) == 1: lines.append("אין פעילות בתקופה.")
    return "\n".join(lines)
def report_scheduler():
    while True:
        try:
            if setting("report_weekly", "0") == "1":
                t = time.localtime(); wday = (t.tm_wday + 1) % 7  # 0=ראשון
                if wday == int(setting("report_day", "0")) and t.tm_hour == int(setting("report_hour", "20")) and setting("report_last") != time.strftime("%Y-%m-%d"):
                    q("INSERT OR REPLACE INTO settings VALUES('report_last',?)", (time.strftime("%Y-%m-%d"),), commit=True)
                    notify("📊 קותיס – דוח שבועי", report_text(7))
        except Exception as e: print("report_scheduler:", e)
        time.sleep(300)
# ---------- התראות לטלפון (ntfy / Telegram) ----------
TG_API = os.environ.get("KOTIS_TG_API", "https://api.telegram.org")
def setting(k, d=""):
    r = q("SELECT v FROM settings WHERE k=?", (k,), one=True); return r["v"] if r else d
def set_setting(k, v): q("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, str(v)), commit=True)
# ---------- חשבון הלוח ----------
AUTH_OK = set()
def pw_hash(pw, salt=None):
    salt = salt or secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 120000).hex()
def admin_user(): return setting("admin_user", "kuti")
def pw_check(pw):
    h = setting("admin_pass")
    if not h: return secrets.compare_digest(pw.encode(), PASSWORD.encode())
    return secrets.compare_digest(pw_hash(pw, h.split("$")[0]), h)
def cred_ok(user, pw):
    key = hashlib.sha256((user + "\0" + pw).encode()).hexdigest()
    if key in AUTH_OK: return True
    ok = secrets.compare_digest(user.encode(), admin_user().encode()) and pw_check(pw)
    if ok: AUTH_OK.add(key)
    return ok
def default_creds(): return not setting("admin_pass") and PASSWORD == "kuti"
def local_ips():
    out = []
    try:
        for x in subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3).stdout.split():
            if "." in x and x not in out: out.append(x)
    except Exception: pass
    a = lan_ip()
    if a not in out: out.append(a)
    return out
# ---------- דף נחיתה (Wi-Fi) ----------
def portal_pending(mac, d=None):
    if setting("portal_on", "0") != "1": return False
    d = d if d is not None else (q("SELECT * FROM devices WHERE mac=?", (mac,), one=True) or {})
    ex = setting("portal_exempt", "").split(",")
    if mac in ex or (d.get("owner") and "owner:" + d["owner"] in ex): return False
    if setting("portal_mode", "new") == "new" and (d.get("first_seen") or time.time()) < float(setting("portal_since", "0") or 0): return False
    ts = d.get("portal_ts") or 0; hrs = float(setting("portal_hours", "24") or 0)
    if not ts: return True
    return hrs > 0 and time.time() - ts > hrs * 3600
def portal_page(err=""):
    e = html.escape; t = e(setting("portal_title", "ברוכים הבאים")); msg = e(setting("portal_text", "")).replace("\n", "<br>")
    m = setting("portal_media"); btn = e(setting("portal_button", "אישור והתחברות לאינטרנט")); link = setting("portal_link"); mh = ""
    if m:
        src = "/__media/" + quote(m)
        if re.search(r"\.(mp4|webm|mov|m4v)$", m, re.I): mh = f'<video src="{src}" controls autoplay muted playsinline loop style="max-width:100%;border-radius:16px"></video>'
        elif re.search(r"\.(mp3|wav|m4a|aac|ogg|oga)$", m, re.I): mh = f'<audio src="{src}" controls autoplay></audio>'
        else: mh = f'<img src="{src}" style="max-width:100%;border-radius:16px">'
        if link and re.match(r"https?://", link): mh = f'<a href="{e(link)}" target="_blank">{mh}</a>'
    code = '<input name="code" placeholder="קוד גישה" autocomplete="off" style="font:inherit;padding:12px;border-radius:12px;border:0;width:70%;text-align:center;margin-bottom:10px"><br>' if setting("portal_code") else ""
    er = f'<p style="background:#e5384f;border-radius:10px;padding:6px">{e(err)}</p>' if err else ""
    return f"""<!DOCTYPE html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{t}</title>
<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;font:18px/1.7 system-ui,Arial;color:#fff;background:linear-gradient(135deg,#1b1464,#6a11cb 55%,#ff4e8a)}}
.c{{max-width:600px;width:92%;text-align:center;background:#ffffff1c;border:1px solid #ffffff44;border-radius:24px;padding:24px;margin:16px 0}}
button{{font:inherit;font-weight:700;border:0;border-radius:14px;padding:14px 26px;color:#4a14a8;background:#fff;cursor:pointer}}</style></head>
<body><div class="c"><h1 style="margin:.2em 0">{t}</h1>{mh}<p>{msg}</p>{er}<form method="post" action="/portal/accept">{code}<button>{btn}</button></form>
<p style="opacity:.6;font-size:12px;margin-bottom:0">{e(APP_NAME)}</p></div></body></html>""".encode()
def post_json(url, obj):
    req = urllib.request.Request(url, data=json.dumps(obj).encode(), headers={"Content-Type": "application/json", "User-Agent": "Kotis"})
    return urllib.request.urlopen(req, timeout=10).read()
def notify(title, body):
    def run():
        res = []
        try:
            topic = setting("ntfy_topic")
            if topic:
                post_json(setting("ntfy_server", "https://ntfy.sh").rstrip("/"), {"topic": topic, "title": title, "message": body, "priority": 4, "tags": ["warning"]}); res.append("ntfy ✓")
        except Exception as e: res.append(f"ntfy ✗ {e}")
        try:
            if setting("tg_token") and setting("tg_chat"):
                post_json(f"{TG_API}/bot{setting('tg_token')}/sendMessage", {"chat_id": setting("tg_chat"), "text": title + "\n" + body}); res.append("telegram ✓")
        except Exception as e: res.append("telegram ✗ " + type(e).__name__)
        NOTIFY_LAST[:] = [", ".join(res) or "לא הוגדר ערוץ"]
    threading.Thread(target=run, daemon=True).start()
NOTIFY_LAST = [""]
BYPASS = (
    # DNS over HTTPS / מפענחים חלופיים
    "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com", "dns.google", "dns.google.com",
    "doh.opendns.com", "dns.quad9.net", "dns.nextdns.io", "dns.adguard.com", "dns.adguard-dns.com", "doh.cleanbrowsing.org",
    "cloudflareclient.com", "engage.cloudflareclient.com",  # Cloudflare WARP
    # VPN
    "nordvpn.com", "expressvpn.com", "protonvpn.com", "proton.me", "surfshark.com", "windscribe.com",
    "tunnelbear.com", "hotspotshield.com", "cyberghostvpn.com", "mullvad.net", "hola.org", "hide.me", "psiphon3.com",
    "vpnunlimitedapp.com", "ipvanish.com", "privateinternetaccess.com", "atlasvpn.com",
    # Tor / פרוקסי
    "torproject.org", "bridges.torproject.org",
)
def is_bypass(name):
    for b in BYPASS:
        if name == b or name.endswith("." + b): return b
    return None
def bypass_exempt(mac, owner):
    ex = setting("bypass_exempt", "").split(",")
    return mac in ex or (owner and "owner:" + owner in ex)
def check_watch(mac, ip, name):
    now = time.time()
    for w in q("SELECT * FROM watch"):
        p = w["pattern"]
        hit = (name == p or name.endswith("." + p)) if w["kind"] == "domain" else (p in name.replace("-", ""))
        if hit and not q("SELECT 1 FROM alerts WHERE mac=? AND pattern=? AND ts>?", (mac, p, now - 300), one=True):
            q("INSERT INTO alerts(ts,mac,ip,domain,pattern,kind) VALUES(?,?,?,?,?,?)", (now, mac, ip, name, p, w["kind"]), commit=True)
            d = q("SELECT name,owner,host FROM devices WHERE mac=?", (mac,), one=True) or {}
            who = d.get("owner") or d.get("name") or d.get("host") or ip
            notify("🔔 קותיס: " + who, (f"נכנס/ה ל-{name} (התאמה: {p})" if setting("notify_detail", "1") == "1" else "נפתח אתר מרשימת המעקב"))
    if setting("detect_bypass", "0") in ("1", "2"):
        b = is_bypass(name); owner = (q("SELECT owner FROM devices WHERE mac=?", (mac,), one=True) or {}).get("owner", "")
        if b and not bypass_exempt(mac, owner) and not q("SELECT 1 FROM alerts WHERE mac=? AND pattern=? AND ts>?", (mac, b, now - 300), one=True):
            q("INSERT INTO alerts(ts,mac,ip,domain,pattern,kind) VALUES(?,?,?,?,?,?)", (now, mac, ip, name, b, "bypass"), commit=True)
            d = q("SELECT name,owner,host FROM devices WHERE mac=?", (mac,), one=True) or {}
            who = d.get("owner") or d.get("name") or d.get("host") or ip
            notify("⚠️ קותיס: ניסיון עקיפה", f"{who} ניסה/תה להשתמש ב-{b} (VPN/DNS חלופי)")
def handle(sock, pkt, addr):
    try:
        name, qt, end = parse_q(pkt); ip = addr[0]; mac = IP2MAC.get(ip)
        if not mac:
            mac = read_arp().get(ip)
            if mac: IP2MAC[ip] = mac; upsert_device(mac, ip)
        mac = mac or ("ip:" + ip); action = "ok"; resp = None
        owner = (q("SELECT owner FROM devices WHERE mac=?", (mac,), one=True) or {}).get("owner", "") if name else ""
        rule = find_rule(name, mac) if name else None
        if name in SELF_NAMES and qt in (1, 28): rule = {"kind": "block", "self": 1, "target": ""}
        elif name and qt in (1, 28) and portal_pending(mac): rule = {"kind": "block", "portal": 1, "target": ""}
        if not rule and name in CAPTIVE and (q("SELECT onboard FROM devices WHERE mac=?", (mac,), one=True) or {}).get("onboard"):
            rule = {"kind": "block", "setup": 1, "target": ""}   # הנחיית התקנת תעודה: חלון "התחברות לרשת"
        if rule and qt in (1, 28):
            if rule["kind"] == "block":
                ips = [SERVER_IP] if qt == 1 else []; action = "ok" if rule.get("self") else "portal" if rule.get("portal") else "setup" if rule.get("setup") else "limit" if rule.get("limit") else "bypass" if rule.get("bypass") else "block"
            else:
                ips = [SERVER_IP] if qt == 1 else []; action = "redirect→" + rule["target"]
            hdr = pkt[:2] + struct.pack("!HHHHH", 0x8180, 1, len(ips), 0, 0)
            resp = hdr + pkt[12:end] + b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5 if rule.get("portal") else 30, 4) + socket.inet_aton(x) for x in ips)
        if resp is None and qt in (1, 28) and name:
            sh = safe_host(name) if safesearch_on(mac, owner) else None
            if sh:
                ips = resolve_a(sh) if qt == 1 else []; action = "safesearch"
                hdr = pkt[:2] + struct.pack("!HHHHH", 0x8180, 1, len(ips), 0, 0)
                resp = hdr + pkt[12:end] + b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(x) for x in ips)
        if resp is None:
            try: resp = upstream(pkt)
            except Exception: action = "error"
            # שמירת רשת פנימית: מכשיר שלא ברשימה הלבנה לא יקבל כתובת של שירות פנימי (לפי שם)
            if resp and name and qt in (1, 28) and action == "ok" and setting("lan_guard", "0") == "1" \
               and not lan_allowed(mac, owner) and resp_has_private(resp):
                resp = nxdomain(pkt, end); action = "lan"
                if setting("lan_alert", "1") == "1" and not q("SELECT 1 FROM alerts WHERE mac=? AND kind='lan' AND ts>?", (mac, time.time() - 300), one=True):
                    d = q("SELECT name,owner,host FROM devices WHERE mac=?", (mac,), one=True) or {}
                    who = d.get("owner") or d.get("name") or d.get("host") or ip
                    q("INSERT INTO alerts(ts,mac,ip,domain,pattern,kind) VALUES(?,?,?,?,?,?)", (time.time(), mac, ip, name, "גישה לרשת פנימית נחסמה", "lan"), commit=True)
                    notify("🔒 קותיס: גישה לרשת הפנימית", f"{who} ניסה/תה לגשת לשירות פנימי ({name}) ואינו/ה ברשימה הלבנה.")
        if resp: sock.sendto(resp, addr)
        if name and qt in (1, 28, 65):
            q("INSERT INTO queries(ts,ip,mac,domain,qtype,action) VALUES(?,?,?,?,?,?)", (time.time(), ip, mac, name, qt, action), commit=True)
            check_watch(mac, ip, name)
    except Exception as e: print("dns:", e)
def dns_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", ARGS.dns_port))
    print(f"DNS מאזין על :{ARGS.dns_port} (upstream {ARGS.upstream})")
    while True:
        pkt, addr = s.recvfrom(4096)
        threading.Thread(target=handle, args=(s, pkt, addr), daemon=True).start()

# ---------- ממשק ווב ----------
HERE = os.path.dirname(os.path.abspath(__file__))
POPULAR = [("wikipedia.org", "ויקיפדיה"), ("he.wikipedia.org", "ויקיפדיה בעברית"), ("khanacademy.org", "Khan Academy לימודים"), ("youtube.com", "YouTube"), ("youtubekids.com", "YouTube Kids"),
           ("google.com", "Google"), ("kids.kiddle.co", "Kiddle חיפוש לילדים"), ("scratch.mit.edu", "Scratch תכנות"), ("duolingo.com", "Duolingo שפות"), ("code.org", "Code.org תכנות"),
           ("tiktok.com", "TikTok"), ("instagram.com", "Instagram"), ("facebook.com", "Facebook"), ("whatsapp.com", "WhatsApp"), ("netflix.com", "Netflix"), ("roblox.com", "Roblox"),
           ("discord.com", "Discord"), ("twitch.tv", "Twitch"), ("snapchat.com", "Snapchat"), ("x.com", "X טוויטר"), ("reddit.com", "Reddit"), ("telegram.org", "Telegram"),
           ("ynet.co.il", "ynet חדשות"), ("walla.co.il", "וואלה"), ("mako.co.il", "mako"), ("kan.org.il", "כאן"), ("edu.gov.il", "משרד החינוך"), ("galim.org.il", "גלים לימודים"), ("brainpop.co.il", "בריינפופ")]
NOISE = ("in-addr.arpa", "ip6.arpa", ".local", "_dns-sd", "connectivitycheck", "captive.apple.com", "msftconnecttest", "ntp.org")
def devices_view():
    now = time.time(); out = []
    for d in q("SELECT * FROM devices ORDER BY last_seen DESC"):
        n = q("SELECT COUNT(*) c FROM sessions WHERE mac=?", (d["mac"],), one=True)["c"]
        last = q("SELECT domain FROM queries WHERE mac=? ORDER BY id DESC LIMIT 1", (d["mac"],), one=True)
        d.update(online=now - d["last_seen"] < 120, sessions=n, last_site=last["domain"] if last else "",
                 vendor=vendor(d["mac"])); out.append(d)
    return out
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def auth(self):
        ip = self.client_address[0]; now = time.time()
        if ARGS.admin_https_only and not isinstance(self.request, ssl.SSLSocket):
            self.send_response(301); self.send_header("Location", f"https://{self.headers.get('Host', SERVER_IP).split(':')[0]}:{ARGS.admin_tls_port}{self.path}"); self.end_headers(); return False
        try: allowed = any(ipaddress.ip_address(ip) in n for n in ADMIN_NETS)
        except ValueError: allowed = False
        if ARGS.admin_ips and not allowed:
            self.send_response(403); self.end_headers(); return False
        f = FAILS.get(ip, [0, 0])
        if f[0] >= 5 and now < f[1]:
            self.send_response(429); self.end_headers(); return False
        if f[0] >= 5: f = [0, 0]
        h = self.headers.get("Authorization", "")
        try: usr, pw = base64.b64decode(h[6:]).decode().split(":", 1); ok = h.startswith("Basic ") and cred_ok(usr, pw)
        except Exception: ok = False
        if ok: FAILS.pop(ip, None)
        else:
            if h: FAILS[ip] = [f[0] + 1, now + 900]  # 5 ניסיונות שגויים = נעילה ל-15 דקות
            self.send_response(401); self.send_header("WWW-Authenticate", 'Basic realm="Kotis"'); self.end_headers()
        return ok
    def send(self, obj, code=200, ctype="application/json"):
        b = obj if isinstance(obj, bytes) else json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code); self.send_header("Content-Type", ctype + "; charset=utf-8"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def body(self): return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0) or b"{}")
    def sync(self, u):
        if not PEER_KEY or not secrets.compare_digest(self.headers.get("X-Kotis-Key", ""), PEER_KEY):
            self.send_response(403); self.end_headers(); return
        if u.path == "/api/sync/export": return self.send(sync_export())
        if u.path.startswith("/api/sync/media/"):
            fp = os.path.join(MEDIA, os.path.basename(u.path))
            if os.path.isfile(fp): return self.send(open(fp, "rb").read(), ctype="application/octet-stream")
        self.send({"error": "not found"}, 404)
    def do_GET(self):
        u = urlparse(self.path)
        if u.path.startswith("/api/sync/"): return self.sync(u)
        if not self.auth(): return
        p = parse_qs(u.query)
        if u.path.startswith("/__media/"): return BH.do_GET(self)
        if u.path == "/": return self.send(open(os.path.join(HERE, "index.html"), "rb").read(), ctype="text/html")
        if u.path == "/api/devices": return self.send(devices_view())
        if u.path == "/api/history":
            mac = p.get("mac", [""])[0]; hide = p.get("all", ["0"])[0] != "1"
            rows = q("SELECT ts,domain,action FROM queries WHERE mac=? ORDER BY id DESC LIMIT 1500", (mac,))
            if hide: rows = [r for r in rows if not any(x in r["domain"] for x in NOISE)]
            return self.send({"queries": rows[:600], "sessions": q("SELECT start,end,ip FROM sessions WHERE mac=? ORDER BY id DESC LIMIT 100", (mac,)),
                              "top": q("SELECT domain, COUNT(*) c FROM queries WHERE mac=? GROUP BY domain ORDER BY c DESC LIMIT 25", (mac,))})
        if u.path == "/api/live":
            f = p.get("mac", [""])[0]; sql = "SELECT q.ts,q.mac,q.domain,q.action,COALESCE(NULLIF(d.name,''),d.host,q.ip) who FROM queries q LEFT JOIN devices d ON d.mac=q.mac"
            if f.startswith("owner:"): return self.send(q(sql + " WHERE d.owner=? ORDER BY q.id DESC LIMIT 100", (f[6:],)))
            if f: return self.send(q(sql + " WHERE q.mac=? ORDER BY q.id DESC LIMIT 100", (f,)))
            return self.send(q(sql + " ORDER BY q.id DESC LIMIT 100"))
        if u.path == "/api/account":
            return self.send({"user": admin_user(), "default": default_creds(), "server_ip": SERVER_IP, "ips": local_ips(), "ip_locked": bool(ARGS.server_ip), "app": APP_NAME, "host": socket.gethostname()})
        if u.path == "/api/suggest":
            s2 = re.sub(r"^https?://", "", p.get("q", [""])[0].strip().lower()).split("/")[0][:60]
            if len(s2) < 2: return self.send([])
            rows = q("SELECT domain, COUNT(*) c FROM queries WHERE domain LIKE ? GROUP BY domain ORDER BY c DESC LIMIT 60", ("%" + s2.replace("%", "") + "%",))
            seen = []; 
            for r in rows:
                if any(x in r["domain"] for x in NOISE): continue
                seen.append({"domain": r["domain"], "n": r["c"], "src": "היסטוריה"})
            for d0, lbl in POPULAR:
                if (s2 in d0 or s2 in lbl.lower()) and not any(x["domain"] == d0 for x in seen): seen.append({"domain": d0, "n": 0, "src": lbl})
            seen.sort(key=lambda x: (not x["domain"].startswith(s2), -x["n"]))
            return self.send(seen[:12])
        if u.path == "/api/portal":
            return self.send({**{k: setting("portal_" + k, dv) for k, dv in (("title", "ברוכים הבאים"), ("text", ""), ("media", ""), ("button", "אישור והתחברות לאינטרנט"), ("link", ""), ("code", ""), ("hours", "24"), ("mode", "new"))},
                              **{"on": setting("portal_on", "0") == "1", "exempt": [x for x in setting("portal_exempt", "").split(",") if x], "server_ip": SERVER_IP,
                                "accepted": q("SELECT mac,name,host,owner,portal_ts FROM devices WHERE portal_ts>0 ORDER BY portal_ts DESC LIMIT 50")}})
        if u.path == "/api/lan":
            return self.send({"on": setting("lan_guard", "0") == "1", "alert": setting("lan_alert", "1") == "1",
                              "allow": [x for x in setting("lan_allow", "").split(",") if x], "server_ip": SERVER_IP})
        if u.path == "/api/rules": return self.send([dict(r, active=rule_active(r)) for r in q("SELECT * FROM rules ORDER BY id DESC")])
        if u.path == "/api/settings":
            return self.send({"ntfy_server": setting("ntfy_server", "https://ntfy.sh"), "ntfy_topic": setting("ntfy_topic"), "tg_chat": setting("tg_chat"),
                              "tg_token_set": bool(setting("tg_token")), "detail": setting("notify_detail", "1") == "1", "last": NOTIFY_LAST[0],
                              "report_weekly": setting("report_weekly", "0") == "1", "report_day": int(setting("report_day", "0")), "report_hour": int(setting("report_hour", "20")),
                              "detect_bypass": setting("detect_bypass", "0"), "bypass_exempt": [x for x in setting("bypass_exempt", "").split(",") if x], "retain_days": int(setting("retain_days", "90")), "alert_newdevice": setting("alert_newdevice", "1") == "1",
                              "detect_silent": setting("detect_silent", "0") == "1", "silent_min": int(setting("silent_min", "20"))})
        if u.path == "/api/peer":
            return self.send({"configured": bool(ARGS.peer), "follow": ARGS.follow, "site": REMOTE["site"], "ok": REMOTE["ok"], "err": REMOTE["err"], "age": time.time() - REMOTE["t"] if REMOTE["t"] else None,
                              "devices": REMOTE["devices"], "me": ARGS.site_name or socket.gethostname()})
        if u.path == "/api/limits":
            out = []
            for l in q("SELECT * FROM limits ORDER BY id"):
                st = limit_state(l); out.append(dict(l, **st))
            return self.send(out)
        if u.path == "/api/report":
            try: days = max(1, min(90, int(p.get("days", ["7"])[0])))
            except ValueError: days = 7
            return self.send({"days": days, "rows": report(days)})
        if u.path == "/api/requests":
            return self.send(q("SELECT * FROM requests WHERE status='pending' ORDER BY id DESC LIMIT 50"))
        if u.path == "/api/quick":
            now = time.time()
            rows = q("SELECT id,mac,tag,until FROM rules WHERE tag IN ('pause','goodnight')")
            active = [{"scope": r["mac"], "tag": r["tag"], "until": r["until"], "left": max(0, int((r["until"] - now) / 60)) if r["until"] else 0} for r in rows]
            return self.send({"active": active})
        if u.path == "/api/safesearch":
            return self.send({"on": setting("safesearch", "0") == "1", "yt": setting("safesearch_yt", "moderate"), "exempt": [x for x in setting("safesearch_exempt", "").split(",") if x]})
        if u.path == "/api/watch": return self.send(q("SELECT * FROM watch ORDER BY id DESC"))
        if u.path == "/api/alerts":
            since = int(p.get("since", ["0"])[0])
            return self.send(q("SELECT a.*, COALESCE(NULLIF(d.name,''),NULLIF(d.owner,''),d.host,a.ip) who, d.owner owner FROM alerts a LEFT JOIN devices d ON d.mac=a.mac WHERE a.id>? ORDER BY a.id DESC LIMIT 200", (since,)))
        if u.path == "/api/stats":
            t0 = time.time() - time.time() % 86400
            c = lambda sql, a=(): q(sql, a, one=True)["c"]
            return self.send({"online": c("SELECT COUNT(*) c FROM devices WHERE last_seen>?", (time.time() - 120,)), "devices": c("SELECT COUNT(*) c FROM devices"),
              "alerts": c("SELECT COUNT(*) c FROM alerts WHERE ts>?", (t0,)), "blocked": c("SELECT COUNT(*) c FROM queries WHERE action IN ('block','limit') AND ts>?", (t0,)),
              "watch": c("SELECT COUNT(*) c FROM watch"), "rules": c("SELECT COUNT(*) c FROM rules WHERE enabled=1"), "server_ip": SERVER_IP})
        self.send({"error": "not found"}, 404)
    def do_POST(self):
        if not self.auth(): return
        u = urlparse(self.path)
        if u.path == "/api/upload":
            n = int(self.headers.get("Content-Length", 0))
            if n > 300 * 1024 * 1024: return self.send({"error": "הקובץ גדול מדי (מעל 300MB)"}, 400)
            ext = os.path.splitext(parse_qs(u.query).get("name", [""])[0])[1].lower()
            if ext not in (".mp4", ".webm", ".ogg", ".mov", ".m4v", ".mp3", ".wav", ".m4a", ".aac", ".oga", ".png", ".jpg", ".jpeg", ".gif"):
                return self.send({"error": "סוג קובץ לא נתמך"}, 400)
            fn = secrets.token_hex(8) + ext; left = n
            with open(os.path.join(MEDIA, fn), "wb") as f:
                while left > 0:
                    ch = self.rfile.read(min(left, 1 << 20))
                    if not ch: break
                    f.write(ch); left -= len(ch)
            return self.send({"file": fn})
        b = self.body()
        if u.path == "/api/device":
            mac = b["mac"].lower()
            if not q("SELECT 1 FROM devices WHERE mac=?", (mac,), one=True):
                q("INSERT INTO devices(mac,first_seen,last_seen) VALUES(?,?,?)", (mac, time.time(), 0), commit=True)
            for k in ("name", "owner", "type", "model", "note"):
                if k in b: q(f"UPDATE devices SET {k}=? WHERE mac=?", (str(b[k])[:120], mac), commit=True)
            if "onboard" in b: q("UPDATE devices SET onboard=? WHERE mac=?", (1 if b["onboard"] else 0, mac), commit=True)
            return self.send({"ok": 1})
        if u.path == "/api/device/delete":
            q("DELETE FROM devices WHERE mac=?", (b["mac"].lower(),), commit=True); return self.send({"ok": 1})
        if u.path == "/api/account":
            global SERVER_IP
            if "password" in b or "user" in b:
                if not pw_check(str(b.get("current", ""))): return self.send({"error": "הסיסמה הנוכחית שגויה"}, 400)
                usr = str(b.get("user") or admin_user()).strip(); npw = str(b.get("password") or "")
                if not re.fullmatch(r"[^\s:]{1,40}", usr): return self.send({"error": "שם משתמש לא תקין (ללא רווחים או נקודתיים)"}, 400)
                if npw and len(npw) < 4: return self.send({"error": "סיסמה קצרה מדי (לפחות 4 תווים)"}, 400)
                set_setting("admin_user", usr)
                if npw: set_setting("admin_pass", pw_hash(npw))
                elif not setting("admin_pass"): set_setting("admin_pass", pw_hash(PASSWORD))
                AUTH_OK.clear()
            if "server_ip" in b:
                if ARGS.server_ip: return self.send({"error": "הכתובת נקבעה בשורת ההפעלה (--server-ip)"}, 400)
                v = str(b["server_ip"]).strip()
                if v == "": q("DELETE FROM settings WHERE k='server_ip'", commit=True); SERVER_IP = lan_ip()
                elif _valid_ip(v): set_setting("server_ip", v); SERVER_IP = v
                else: return self.send({"error": "כתובת IP לא תקינה"}, 400)
            return self.send({"ok": 1, "server_ip": SERVER_IP})
        if u.path == "/api/portal":
            if "on" in b:
                if b["on"] and setting("portal_on", "0") != "1": set_setting("portal_since", time.time())
                set_setting("portal_on", "1" if b["on"] else "0")
            for k, mx in (("title", 120), ("text", 2000), ("button", 60), ("link", 500), ("code", 40)):
                if k in b: set_setting("portal_" + k, str(b[k])[:mx])
            if "media" in b: set_setting("portal_media", os.path.basename(str(b["media"])))
            if "mode" in b and b["mode"] in ("new", "all"): set_setting("portal_mode", b["mode"])
            if "hours" in b:
                try: set_setting("portal_hours", max(0, min(8760, float(b["hours"]))))
                except (TypeError, ValueError): pass
            if "exempt" in b: set_setting("portal_exempt", ",".join(x for x in b["exempt"] if re.fullmatch(r"[0-9a-fA-F:]{17}|owner:.{1,60}|ip:[0-9.]{7,15}", x)))
            if b.get("reset"): q("UPDATE devices SET portal_ts=0", commit=True)
            if b.get("revoke"): q("UPDATE devices SET portal_ts=0 WHERE mac=?", (str(b["revoke"]),), commit=True)
            return self.send({"ok": 1})
        if u.path == "/api/lan":
            if "on" in b: q("INSERT OR REPLACE INTO settings VALUES('lan_guard',?)", ("1" if b["on"] else "0",), commit=True)
            if "alert" in b: q("INSERT OR REPLACE INTO settings VALUES('lan_alert',?)", ("1" if b["alert"] else "0",), commit=True)
            if "allow" in b:
                al = ",".join(x for x in b["allow"] if re.fullmatch(r"[0-9a-fA-F:]{17}|owner:.{1,60}", x))
                q("INSERT OR REPLACE INTO settings VALUES('lan_allow',?)", (al,), commit=True)
            return self.send({"ok": 1})
        if u.path == "/api/rule":
            cl = lambda x: x.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
            doms = [cl(x) for x in re.split(r"[,\s]+", b.get("domain", "")) if x.strip()]; dom = doms[0] if doms else ""; kind = b.get("kind", "redirect"); tgt = b.get("target", "").strip()[:500] if kind == "redirect" else ""
            if tgt and not re.match(r"https?://", tgt, re.I): tgt = "https://" + tgt
            tgt = quote(tgt, safe=":/?&=#%+@!$,;~-._")
            if not dom or (kind == "redirect" and len(tgt) < 9): return self.send({"error": "חסר ערך"}, 400)
            days = ",".join(str(int(x)) for x in b.get("days", []) if str(x) in "0123456")
            st, en = b.get("start", ""), b.get("end", "")
            if not (re.fullmatch(r"\d\d:\d\d", st) and re.fullmatch(r"\d\d:\d\d", en)): st = en = ""
            ex = ",".join(x.lower() for x in b.get("exempt", []) if re.fullmatch(r"[0-9a-fA-F:]{17}|owner:.{1,60}", x))
            sc = b.get("mac", "").lower() if not b.get("mac", "").lower().startswith("owner:") else b["mac"][:70]
            vals = (dom, tgt, sc, kind, b.get("title", "")[:80], b.get("message", "")[:1000], os.path.basename(b.get("media", "")), days, st, en, ex)
            if b.get("id"):
                q("UPDATE rules SET domain=?,target=?,mac=?,kind=?,title=?,message=?,media=?,days=?,start=?,end=?,exempt=? WHERE id=?", vals + (b["id"],), commit=True)
            else:
                for dm in doms: q("INSERT INTO rules(domain,target,mac,kind,title,message,media,days,start,end,exempt,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (dm,) + vals[1:] + (time.time(),), commit=True)
            return self.send({"ok": 1})
        if u.path == "/api/settings":
            for k, f in (("ntfy_server", "ntfy_server"), ("ntfy_topic", "ntfy_topic"), ("tg_chat", "tg_chat")):
                if k in b: q("INSERT OR REPLACE INTO settings VALUES(?,?)", (f, str(b[k]).strip()[:200]), commit=True)
            if b.get("tg_token"): q("INSERT OR REPLACE INTO settings VALUES('tg_token',?)", (b["tg_token"].strip()[:200],), commit=True)
            if "detail" in b: q("INSERT OR REPLACE INTO settings VALUES('notify_detail',?)", ("1" if b["detail"] else "0",), commit=True)
            if "report_weekly" in b: q("INSERT OR REPLACE INTO settings VALUES('report_weekly',?)", ("1" if b["report_weekly"] else "0",), commit=True)
            if "report_day" in b:
                try: q("INSERT OR REPLACE INTO settings VALUES('report_day',?)", (str(max(0, min(6, int(b["report_day"])))),), commit=True)
                except (TypeError, ValueError): pass
            if "report_hour" in b:
                try: q("INSERT OR REPLACE INTO settings VALUES('report_hour',?)", (str(max(0, min(23, int(b["report_hour"])))),), commit=True)
                except (TypeError, ValueError): pass
            if "detect_bypass" in b and str(b["detect_bypass"]) in ("0", "1", "2"): q("INSERT OR REPLACE INTO settings VALUES('detect_bypass',?)", (str(b["detect_bypass"]),), commit=True)
            if "bypass_exempt" in b:
                ex = ",".join(x for x in b["bypass_exempt"] if re.fullmatch(r"[0-9a-fA-F:]{17}|owner:.{1,60}", x))
                q("INSERT OR REPLACE INTO settings VALUES('bypass_exempt',?)", (ex,), commit=True)
            if "retain_days" in b:
                try: q("INSERT OR REPLACE INTO settings VALUES('retain_days',?)", (str(max(0, min(3650, int(b["retain_days"])))),), commit=True)
                except (TypeError, ValueError): pass
            if "alert_newdevice" in b: q("INSERT OR REPLACE INTO settings VALUES('alert_newdevice',?)", ("1" if b["alert_newdevice"] else "0",), commit=True)
            if "detect_silent" in b: q("INSERT OR REPLACE INTO settings VALUES('detect_silent',?)", ("1" if b["detect_silent"] else "0",), commit=True)
            if "silent_min" in b:
                try: q("INSERT OR REPLACE INTO settings VALUES('silent_min',?)", (str(max(5, min(240, int(b["silent_min"])))),), commit=True)
                except (TypeError, ValueError): pass
            return self.send({"ok": 1})
        if u.path == "/api/notify/test":
            notify("🔔 קותיס – בדיקה", "אם קיבלת הודעה זו, ההתראות לטלפון עובדות ✅"); time.sleep(3); return self.send({"result": NOTIFY_LAST[0]})
        if u.path == "/api/limit":
            sc = b.get("scope", "")
            if not re.fullmatch(r"[0-9a-fA-F:]{17}|owner:.{1,60}", sc): return self.send({"error": "בחרו ילד או מכשיר"}, 400)
            try: mn = max(0, min(1440, int(b.get("minutes")))); we = int(b.get("minutes_we", -1)); we = -1 if we < 0 else min(1440, we)
            except (TypeError, ValueError): return self.send({"error": "מספר דקות לא תקין"}, 400)
            allow = ",".join(sorted({x.strip().lower().replace("https://", "").replace("http://", "").split("/")[0] for x in re.split(r"[,\s]+", b.get("allow", "")) if x.strip()}))
            vals = (sc.lower() if not sc.startswith("owner:") else sc, mn, we, allow, b.get("title", "")[:80], b.get("message", "")[:1000], os.path.basename(b.get("media", "")))
            if b.get("id"): q("UPDATE limits SET scope=?,minutes=?,minutes_we=?,allow=?,title=?,message=?,media=? WHERE id=?", vals + (b["id"],), commit=True)
            else: q("INSERT INTO limits(scope,minutes,minutes_we,allow,title,message,media) VALUES(?,?,?,?,?,?,?)", vals, commit=True)
            LIMC.clear(); return self.send({"ok": 1})
        if u.path == "/api/limit/delete": q("DELETE FROM limits WHERE id=?", (b["id"],), commit=True); LIMC.clear(); return self.send({"ok": 1})
        if u.path == "/api/limit/toggle": q("UPDATE limits SET enabled=1-enabled WHERE id=?", (b["id"],), commit=True); LIMC.clear(); return self.send({"ok": 1})
        if u.path == "/api/limit/extra":
            l = q("SELECT extra,extra_date FROM limits WHERE id=?", (b["id"],), one=True); today = time.strftime("%Y-%m-%d")
            if not l: return self.send({"error": "לא נמצא"}, 404)
            cur_ = l["extra"] if l["extra_date"] == today else 0
            q("UPDATE limits SET extra=?, extra_date=? WHERE id=?", (max(0, cur_ + int(b.get("minutes", 15))), today, b["id"]), commit=True); LIMC.clear(); return self.send({"ok": 1})
        if u.path == "/api/quick":
            sc = b.get("scope", "")
            if sc and not re.fullmatch(r"[0-9a-fA-F:]{17}|owner:.{1,60}", sc): return self.send({"error": "היקף לא תקין"}, 400)
            act = b.get("action"); now = time.time()
            if act == "pause":
                try: mins = max(0, min(1440, int(b.get("minutes", 0))))
                except (TypeError, ValueError): mins = 0
                until = now + mins * 60 if mins else 0
                q("DELETE FROM rules WHERE tag='pause' AND mac=?", (sc,))
                q("INSERT INTO rules(domain,target,mac,kind,title,message,tag,until,created) VALUES('*','',?,'block',?,?, 'pause', ?, ?)",
                  (sc, b.get("title", "הגלישה מושהית ⏸"), b.get("message", "ההורים השהו את הגלישה כרגע."), until, now), commit=True)
            elif act == "resume":
                q("DELETE FROM rules WHERE tag='pause' AND mac=?", (sc,), commit=True)
            elif act == "goodnight":
                ex = q("SELECT id FROM rules WHERE tag='goodnight' AND mac=?", (sc,), one=True)
                if ex and not b.get("on"): q("DELETE FROM rules WHERE id=?", (ex["id"],), commit=True)
                elif not ex:
                    st, en = b.get("start", "21:00"), b.get("end", "06:30")
                    if not (re.fullmatch(r"\d\d:\d\d", st) and re.fullmatch(r"\d\d:\d\d", en)): st, en = "21:00", "06:30"
                    q("INSERT INTO rules(domain,target,mac,kind,title,message,tag,start,end,created) VALUES('*','',?,'block','לילה טוב 🌙','הגיע זמן השינה. נתראה מחר!','goodnight',?,?,?)",
                      (sc, st, en, now), commit=True)
            else: return self.send({"error": "פעולה לא מוכרת"}, 400)
            LIMC.clear(); return self.send({"ok": 1})
        if u.path == "/api/request/act":
            r = q("SELECT * FROM requests WHERE id=?", (b["id"],), one=True)
            if not r: return self.send({"error": "לא נמצא"}, 404)
            if b.get("approve"):
                mins = r["minutes"]
                try: mins = max(1, min(240, int(b.get("minutes", r["minutes"]))))
                except (TypeError, ValueError): pass
                today = time.strftime("%Y-%m-%d")
                lim = None
                if r["owner"]: lim = q("SELECT * FROM limits WHERE scope=?", ("owner:" + r["owner"],), one=True)
                if not lim: lim = q("SELECT * FROM limits WHERE scope=?", (r["mac"],), one=True)
                if lim:
                    cur_ = lim["extra"] if lim["extra_date"] == today else 0
                    q("UPDATE limits SET extra=?, extra_date=? WHERE id=?", (cur_ + mins, today, lim["id"]), commit=True); LIMC.clear()
                q("UPDATE requests SET status='approved' WHERE id=?", (b["id"],), commit=True)
                return self.send({"ok": 1, "added": mins, "had_limit": bool(lim)})
            q("UPDATE requests SET status='denied' WHERE id=?", (b["id"],), commit=True); return self.send({"ok": 1})
        if u.path == "/api/report/send":
            try: days = max(1, min(90, int(b.get("days", 7))))
            except (TypeError, ValueError): days = 7
            notify("📊 קותיס – דוח", report_text(days)); time.sleep(2); return self.send({"result": NOTIFY_LAST[0]})
        if u.path == "/api/rule/exempt":
            r = q("SELECT exempt FROM rules WHERE id=?", (b["id"],), one=True)
            if not r: return self.send({"error": "לא נמצא"}, 404)
            ex = {x for x in (r["exempt"] or "").split(",") if x}; (ex.add if b.get("on") else ex.discard)(b["key"].lower() if not b["key"].startswith("owner:") else b["key"])
            q("UPDATE rules SET exempt=? WHERE id=?", (",".join(sorted(ex)), b["id"]), commit=True); return self.send({"ok": 1})
        if u.path == "/api/watch":
            p = b.get("pattern", "").strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
            if not p: return self.send({"error": "חסר ערך"}, 400)
            if not q("SELECT 1 FROM watch WHERE pattern=?", (p,), one=True):
                q("INSERT INTO watch(pattern,kind,label,created) VALUES(?,?,?,?)", (p, b.get("kind", "domain"), b.get("label", "")[:60], time.time()), commit=True)
            return self.send({"ok": 1})
        if u.path == "/api/safesearch":
            if "on" in b: q("INSERT OR REPLACE INTO settings VALUES('safesearch',?)", ("1" if b["on"] else "0",), commit=True)
            if b.get("yt") in ("strict", "moderate"): q("INSERT OR REPLACE INTO settings VALUES('safesearch_yt',?)", (b["yt"],), commit=True)
            if "exempt" in b:
                ex = ",".join(x for x in b["exempt"] if re.fullmatch(r"[0-9a-fA-F:]{17}|owner:.{1,60}", x))
                q("INSERT OR REPLACE INTO settings VALUES('safesearch_exempt',?)", (ex,), commit=True)
            return self.send({"ok": 1})
        if u.path == "/api/watch/delete":
            q("DELETE FROM watch WHERE id=?", (b["id"],), commit=True); return self.send({"ok": 1})
        if u.path == "/api/rule/toggle":
            q("UPDATE rules SET enabled=1-enabled WHERE id=?", (b["id"],), commit=True); return self.send({"ok": 1})
        if u.path == "/api/rule/delete":
            q("DELETE FROM rules WHERE id=?", (b["id"],), commit=True); return self.send({"ok": 1})
        self.send({"error": "not found"}, 404)

def note_page(title, msg):
    e = html.escape
    return f"""<!DOCTYPE html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)}</title>
<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;font:18px/1.7 system-ui,Arial;color:#fff;background:linear-gradient(135deg,#1b1464,#6a11cb 55%,#ff4e8a)}}
.c{{max-width:560px;width:92%;text-align:center;background:#ffffff1c;border:1px solid #ffffff44;border-radius:24px;padding:30px}}</style></head>
<body><div class="c"><div style="font-size:60px">✅</div><h1>{e(title)}</h1><p>{e(msg)}</p></div></body></html>""".encode()
def block_page(rule):
    e = html.escape
    title = e((rule or {}).get("title") or "האתר הזה חסום"); msg = e((rule or {}).get("message") or "הגישה לאתר זה נחסמה על ידי הורייך.").replace("\n", "<br>")
    media = (rule or {}).get("media") or ""; m = ""; ask = ""
    if (rule or {}).get("limit"):
        ask = ('<div style="margin-top:18px"><div style="opacity:.85;margin-bottom:8px">צריך/ה עוד זמן? בקש/י מההורים:</div>'
               '<a href="/api/request?min=15" style="display:inline-block;background:#ffffff33;border:1px solid #ffffff66;color:#fff;text-decoration:none;border-radius:12px;padding:10px 16px;margin:4px">🙋 בקשה ל-15 דקות</a>'
               '<a href="/api/request?min=30" style="display:inline-block;background:#ffffff33;border:1px solid #ffffff66;color:#fff;text-decoration:none;border-radius:12px;padding:10px 16px;margin:4px">🙋 בקשה ל-30 דקות</a></div>')
    if media:
        t = mimetypes.guess_type(media)[0] or ""; src = "/__media/" + e(media)
        if t.startswith("video"): m = f'<video src="{src}" controls autoplay playsinline loop></video>'
        elif t.startswith("audio"): m = f'<audio src="{src}" controls autoplay></audio>'
        else: m = f'<img src="{src}">'
    return f"""<!DOCTYPE html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;font:18px/1.7 system-ui,Arial;color:#fff;background:linear-gradient(135deg,#1b1464,#6a11cb 55%,#ff4e8a)}}
.c{{max-width:680px;width:92%;text-align:center;background:#ffffff1c;border:1px solid #ffffff44;border-radius:24px;padding:30px;backdrop-filter:blur(8px)}}
h1{{margin:6px 0 10px;font-size:34px}}video,img{{max-width:100%;border-radius:16px;margin-top:14px;max-height:55vh}}audio{{width:100%;margin-top:14px}}small{{opacity:.75;display:block;margin-top:22px}}</style></head>
<body><div class="c"><div style="font-size:64px">🛡️</div><h1>{title}</h1><p>{msg}</p>{m}{ask}<small>{e(BRAND)}</small></div>
<script>document.querySelectorAll('video,audio').forEach(m=>{{m.play().catch(()=>{{}})}})</script></body></html>""".encode()
# ---------- HTTPS: רשות אישורים ביתית (CA) ----------
CA_DIR = os.path.join(os.path.dirname(os.path.abspath(ARGS.db)), "ca"); CA_KEY = CA_DIR + "/ca.key"; CA_CRT = CA_DIR + "/ca.crt"; CA_DER = CA_DIR + "/ca.der"
CA_PASS = os.environ.get("KOTIS_CA_PASS")
def sh(*a):
    env = dict(os.environ)
    if CA_PASS: env["KOTIS_CA_PASS"] = CA_PASS
    subprocess.run(a, check=True, capture_output=True, env=env)
def ca_encrypted(): return os.path.exists(CA_KEY) and "ENCRYPTED" in open(CA_KEY).read()
def ensure_ca():
    global CA_PASS
    os.makedirs(CA_DIR + "/leaf", exist_ok=True)
    if CA_PASS is None and sys.stdin.isatty() and (not os.path.exists(CA_KEY) or ca_encrypted()):
        CA_PASS = getpass.getpass("סיסמה להצפנת מפתח התעודה (מומלץ; Enter = ללא הצפנה): ")
    if ca_encrypted() and not CA_PASS: raise RuntimeError("מפתח ה-CA מוצפן: הגדירו KOTIS_CA_PASS או הריצו בטרמינל")
    if not os.path.exists(CA_CRT):
        sh("openssl", "req", "-x509", "-newkey", "rsa:3072", *(["-passout", "env:KOTIS_CA_PASS"] if CA_PASS else ["-nodes"]), "-keyout", CA_KEY, "-out", CA_CRT, "-days", "1095",
           "-subj", "/CN=Kotis Home Protection CA/O=Kotis", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        os.chmod(CA_KEY, 0o600)
    if not os.path.exists(CA_DER): sh("openssl", "x509", "-in", CA_CRT, "-outform", "der", "-out", CA_DER)
LEAF = {}; LEAFL = threading.Lock()
def leaf_ctx(name):
    if not re.fullmatch(r"[a-z0-9._-]{1,200}", name): return None
    with LEAFL:
        if name in LEAF: return LEAF[name]
        b = f"{CA_DIR}/leaf/{name}"
        if not os.path.exists(b + ".crt") or time.time() - os.path.getmtime(b + ".crt") > 60 * 86400:
            try: ipaddress.ip_address(name); san = "IP:" + name
            except ValueError: san = "DNS:" + name
            ext = f"subjectAltName={san}\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
            open(b + ".ext", "w").write(ext)
            sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", b + ".key", "-out", b + ".csr", "-subj", "/CN=" + name)
            sh("openssl", "x509", "-req", "-in", b + ".csr", "-CA", CA_CRT, "-CAkey", CA_KEY, "-CAcreateserial", *(["-passin", "env:KOTIS_CA_PASS"] if CA_PASS else []), "-out", b + ".crt", "-days", "90", "-extfile", b + ".ext")
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(b + ".crt", b + ".key"); LEAF[name] = c
        return c
def any_rule(name):
    for r in q("SELECT domain FROM rules WHERE enabled=1"):
        if name == r["domain"] or name.endswith("." + r["domain"]): return True
def mobileconfig():
    b64 = base64.b64encode(open(CA_DER, "rb").read()).decode()
    return f"""<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>
<key>PayloadContent</key><array><dict><key>PayloadCertificateFileName</key><string>ca.crt</string><key>PayloadContent</key><data>{b64}</data><key>PayloadDescription</key><string>Kotis Home Protection CA</string><key>PayloadDisplayName</key><string>Kotis Home Protection CA</string><key>PayloadIdentifier</key><string>com.kotis.ca.cert</string><key>PayloadType</key><string>com.apple.security.root</string><key>PayloadUUID</key><string>{uuid.uuid4()}</string><key>PayloadVersion</key><integer>1</integer></dict></array>
<key>PayloadDisplayName</key><string>Kotis Protection</string><key>PayloadIdentifier</key><string>com.kotis.profile</string><key>PayloadType</key><string>Configuration</string><key>PayloadUUID</key><string>{uuid.uuid4()}</string><key>PayloadVersion</key><integer>1</integer></dict></plist>""".encode()
class TLSServer(ThreadingHTTPServer):
    daemon_threads = True
    def finish_request(self, request, client_address):
        try: request = self.ctx.wrap_socket(request, server_side=True)
        except Exception:
            try: request.close()
            except Exception: pass
            return
        super().finish_request(request, client_address)
def start_tls():
    ensure_ca()
    ctx = leaf_ctx("kotis-default.local")
    def cb(sslobj, name, _c):
        if not name: return None
        name = name.lower()
        if not any_rule(name): return ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE
        c = leaf_ctx(name)
        if c is None: return ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE
        sslobj.context = c
    ctx.sni_callback = cb
    srv = TLSServer(("0.0.0.0", ARGS.tls_port), BH); srv.ctx = ctx
    threading.Thread(target=srv.serve_forever, daemon=True).start(); print(f"HTTPS לדף חסימה על :{ARGS.tls_port}")
    adm = TLSServer(("0.0.0.0", ARGS.admin_tls_port), H); adm.ctx = leaf_ctx(SERVER_IP)
    threading.Thread(target=adm.serve_forever, daemon=True).start(); print(f"לוח בקרה מאובטח: https://{SERVER_IP}:{ARGS.admin_tls_port}")
def setup_page(ua):
    ua = (ua or "").lower(); e = html.escape
    ios = "iphone" in ua or "ipad" in ua; android = "android" in ua
    steps = ("<ol><li>לחצו על הכפתור הכתום להורדת הפרופיל (אם החלון הזה לא מוריד – פתחו את הקישור ב-Safari).</li><li>הגדרות ← פרופיל הורד ← התקן.</li><li>הגדרות ← כללי ← אודות ← הגדרות אמון בתעודות ← הפעילו את \"Kotis Home Protection CA\".</li></ol>" if ios else
             "<ol><li>לחצו להורדת התעודה (אם החלון הזה לא מוריד – פתחו את הקישור בדפדפן Chrome).</li><li>הגדרות ← אבטחה ← הצפנה ואישורים ← התקנת אישור ← אישור CA.</li><li>בחרו את הקובץ שהורד.</li></ol>" if android else
             "<ol><li>הורידו את התעודה ופתחו אותה.</li><li>Windows: התקן ← 'רשויות אישורים בסיס מהימנות'. Mac: הוספה ל-Keychain והגדרה Always Trust.</li></ol>")
    ref = f"http://{SERVER_IP}"; link = "/ca.mobileconfig" if ios else "/ca.crt"
    return f"""<!DOCTYPE html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>התקנת הגנה</title>
<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;font:17px/1.7 system-ui,Arial;color:#fff;background:linear-gradient(135deg,#1b1464,#6a11cb 55%,#ff4e8a)}}.c{{max-width:560px;width:92%;background:#ffffff1c;border:1px solid #ffffff44;border-radius:24px;padding:26px}}
a.b{{display:block;text-align:center;background:linear-gradient(90deg,#ff8a00,#ffb020);color:#fff;text-decoration:none;font-weight:700;border-radius:14px;padding:14px;margin:14px 0}}li{{margin:6px 0}}small{{opacity:.8}}</style></head>
<body><div class="c"><div style="font-size:50px;text-align:center">🛡️</div><h2 style="text-align:center;margin:0">{e(BRAND)}</h2><p>כדי לאפשר הגנה מלאה בגלישה, יש להתקין פעם אחת את תעודת הבית.</p>
<a class="b" href="{link}">⬇ הורדת {'הפרופיל' if ios else 'התעודה'}</a>{steps}<small>אם הדף נפתח בחלון "התחברות לרשת", העתיקו לדפדפן: {e(ref)}/setup</small></div></body></html>""".encode()
class BH(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        u = urlparse(self.path)
        if u.path.startswith("/__media/"):
            fp = os.path.join(MEDIA, os.path.basename(u.path)); 
            if not os.path.isfile(fp): self.send_response(404); self.end_headers(); return
            size = os.path.getsize(fp); a, b2 = 0, size - 1; code = 200
            m = re.match(r"bytes=(\d*)-(\d*)", self.headers.get("Range", ""))
            if m and (m.group(1) or m.group(2)):
                if m.group(1): a = int(m.group(1))
                if m.group(2): b2 = int(m.group(2)) if m.group(1) else size - 1
                if not m.group(1): a = size - int(m.group(2))
                b2 = min(b2, size - 1); code = 206
            self.send_response(code); self.send_header("Content-Type", mimetypes.guess_type(fp)[0] or "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes"); self.send_header("Content-Length", str(b2 - a + 1))
            if code == 206: self.send_header("Content-Range", f"bytes {a}-{b2}/{size}")
            self.end_headers()
            with open(fp, "rb") as f:
                f.seek(a); left = b2 - a + 1
                while left > 0:
                    ch = f.read(min(left, 1 << 20))
                    if not ch: break
                    try: self.wfile.write(ch)
                    except Exception: return
                    left -= len(ch)
            return
        if u.path in ("/ca.crt", "/ca.der", "/ca.mobileconfig") and os.path.exists(CA_CRT):
            body, ct = {"/ca.crt": (open(CA_CRT, "rb").read(), "application/x-x509-ca-cert"), "/ca.der": (open(CA_DER, "rb").read(), "application/x-x509-ca-cert"),
                        "/ca.mobileconfig": (mobileconfig(), "application/x-apple-aspen-config")}[u.path]
            self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
        host = self.headers.get("Host", "").split(":")[0].lower(); ip = self.client_address[0]
        if u.path == "/api/request":
            try: mins = max(5, min(120, int(parse_qs(u.query).get("min", ["15"])[0])))
            except ValueError: mins = 15
            mac = IP2MAC.get(ip) or read_arp().get(ip) or ("ip:" + ip)
            d = q("SELECT name,owner,host FROM devices WHERE mac=?", (mac,), one=True) or {}
            who = d.get("owner") or d.get("name") or d.get("host") or ip; now = time.time()
            if not q("SELECT 1 FROM requests WHERE mac=? AND status='pending' AND ts>?", (mac, now - 120), one=True):
                q("INSERT INTO requests(ts,mac,owner,name,minutes,status) VALUES(?,?,?,?,?,'pending')", (now, mac, d.get("owner", ""), d.get("name") or d.get("host") or "", mins, ), commit=True)
                notify("🙋 קותיס: בקשת זמן", f"{who} מבקש/ת עוד {mins} דקות גלישה. אשרו/דחו בלוח.")
            body = note_page("הבקשה נשלחה", f"ביקשת עוד {mins} דקות. ההורים יקבלו התראה ויאשרו או ידחו.")
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(body); return
        pmac = IP2MAC.get(ip) or read_arp().get(ip) or ("ip:" + ip)
        if u.path == "/portal/accept":
            want = setting("portal_code"); got = ""
            if self.command == "POST":
                try: got = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode()).get("code", [""])[0].strip()
                except Exception: got = ""
            if setting("portal_on", "0") == "1" and want and not secrets.compare_digest(got.encode(), want.encode()): body = portal_page("קוד הגישה שגוי")
            else:
                if not q("SELECT 1 FROM devices WHERE mac=?", (pmac,), one=True): q("INSERT INTO devices(mac,ip,first_seen,last_seen) VALUES(?,?,?,?)", (pmac, ip, time.time(), time.time()), commit=True)
                q("UPDATE devices SET portal_ts=? WHERE mac=?", (time.time(), pmac), commit=True)
                body = note_page("מחוברים!", "ההתחברות אושרה. אפשר לסגור את החלון ולגלוש (ייתכן שיידרשו כמה שניות).")
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(body); return
        if u.path == "/portal/preview" or (host not in SELF_NAMES and host != SERVER_IP and portal_pending(pmac)) or (host in CAPTIVE and portal_pending(pmac)):
            body = portal_page()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(body); return
        if u.path == "/setup" or host in CAPTIVE:
            body = setup_page(self.headers.get("User-Agent"))
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(body); return
        mac = IP2MAC.get(ip) or read_arp().get(ip) or ("ip:" + ip)
        rule = find_rule(host, mac)
        if rule and rule["kind"] == "redirect" and re.match(r"https?://", rule["target"]):
            self.send_response(302); self.send_header("Location", rule["target"]); self.send_header("Content-Length", "0"); self.end_headers(); return
        body = block_page(rule if rule and rule["kind"] == "block" else None)
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_POST = do_GET
if __name__ == "__main__":
    try: threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", ARGS.block_port), BH).serve_forever, daemon=True).start(); print(f"דף חסימה על :{ARGS.block_port} (IP {SERVER_IP})")
    except OSError as ex: print("אזהרה: דף החסימה לא עלה:", ex)
    try: start_tls()
    except Exception as ex: print("אזהרה: HTTPS לא עלה (נדרש openssl, ויציאה", ARGS.tls_port, "פנויה):", ex)
    threading.Thread(target=poller, daemon=True).start()
    threading.Thread(target=report_scheduler, daemon=True).start()
    if ARGS.peer:
        if not PEER_KEY: sys.exit("חסר --peer-key (או KOTIS_PEER_KEY)")
        threading.Thread(target=sync_loop, daemon=True).start()
    threading.Thread(target=dns_server, daemon=True).start()
    print(f"\nלוח בקרה: http://<כתובת-המחשב>:{ARGS.web_port}   משתמש: {admin_user()}   סיסמה: {"(שונתה בהגדרות)" if setting("admin_pass") else PASSWORD}\n")
    ThreadingHTTPServer(("0.0.0.0", ARGS.web_port), H).serve_forever()
