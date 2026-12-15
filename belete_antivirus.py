#!/usr/bin/env python3
"""
Belete Antivirus v3.6  (Advanced)
=================================
ሞተር (Engine):
  * Signature scan     - SHA-256 hash ከ MalwareBazaar የቫይረስ ዝርዝር ጋር (በየጊዜው ይዘምናል)
  * Pattern scan       - በፋይል ውስጥ አደገኛ ኮዶችን ይፈልጋል
  * Heuristics         - የተደበቁ ፕሮግራሞች (photo.jpg.exe፣ ፎቶ መስሎ የሚቀርብ .exe)፣
                         የታመቁ/የተመሰጠሩ ፕሮግራሞች (entropy)
  * YARA rules (Pro)   - yara-python ከተጫነ፣ ~/.belete_antivirus/rules/*.yar
  * ፈጣን ፍተሻ           - በብዙ threads በአንድ ጊዜ ይፈትሻል፣ ያልተቀየሩ ፋይሎችን አይደግምም (cache)
ጥበቃ:
  * Real-time ጥበቃ     - አዲስ ፋይል ሲገባ ወዲያውኑ
  * Ransomware ጠባቂ (Pro) - ብዙ ፋይሎች በድንገት ሲቀየሩ ወይም የወጥመድ ፋይሎች ሲነኩ ያስጠነቅቃል
  * USB ጥበቃ (Pro)     - ፍላሽ ሲሰካ ይፈትሻል፣ shortcut virus ያጸዳል
  * የተያዘለት ፍተሻ (Pro) - በየቀኑ ወይም በየሳምንቱ
ሌሎች:
  * ደህንነቱ የተጠበቀ ማቆያ - ፋይሎች ተመስጥረው ይቀመጣሉ፤ መመለስ ወይም ማጥፋት ይቻላል
  * የፍተሻ ታሪክ፣ የማይፈተሹ folders (exclusions)፣ ከ Windows ጋር አብሮ መነሳት

ጅምር:
  python belete_antivirus.py                   -> መስኮቱን (GUI) ይከፍታል
  python belete_antivirus.py scan <folder>     -> ያለ መስኮት ይፈትሻል
  python belete_antivirus.py update            -> signatures ያዘምናል (Pro)
  python belete_antivirus.py watch [folder]    -> real-time ጥበቃ በ terminal
  python belete_antivirus.py usb [E:]          -> ፍላሽ ይፈትሻል (Pro)
  python belete_antivirus.py license <KEY>     -> Pro ያገብራል
  python belete_antivirus.py buy 1y [ስልክ]       -> በ Chapa ይከፍላል፣ Pro በራሱ ይነቃል
  python belete_antivirus.py version           -> አዲስ ስሪት መኖሩን ያያል
  python belete_antivirus.py quarantine        -> በማቆያ ያሉትን ይዘረዝራል
  python belete_antivirus.py restore <ID>      -> ከማቆያ ይመልሳል
  python belete_antivirus.py startup on|off    -> ከኮምፒውተሩ ጋር አብሮ መነሳት
  python belete_antivirus.py test <folder>     -> EICAR የሙከራ ፋይል ይፈጥራል

ማሳሰቢያ: Windows Defenderን አያጥፉ፤ ሁለቱም አብረው ይሰራሉ።
"""

import csv
import hashlib
import io
import json
import math
import os
import queue
import re
import shutil
import tempfile
import sys
import threading
import time
import urllib.request
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

VERSION = "3.8"
IS_WIN = sys.platform.startswith("win")

# ---------------------------------------------------------------------
#  የሽያጭ መረጃ
# ---------------------------------------------------------------------
PAY_PHONE = "+251916080047"
PAY_PHONE_LOCAL = "0916080047"
TELEGRAM = "@beleshone"
TELEGRAM_URL = "https://t.me/beleshone"
PRICES = [  # (plan, ጊዜ, ዋጋ በብር, ማብራሪያ) - ከሰርቨሩ PLANS ጋር አንድ መሆን አለበት
    ("1m", "1 ወር", 99, "ለመሞከር"),
    ("6m", "6 ወር", 299, "በወር 50 ብር"),
    ("1y", "1 ዓመት", 499, "ምርጥ ዋጋ · በወር 42 ብር"),
]

# የእርስዎ ሰርቨር አድራሻ (belete_server.py የሚሰራበት)። ባዶ ከሆነ Chapa ክፍያ፣ የስሪት ማሳወቂያ
# እና የሰርቨር update አይሰሩም። `python belete_keygen.py setserver <URL> <ፋይሎች>` ይሞላዋል።
BELETE_SERVER = "https://belete-server.onrender.com"
TRIAL_NOTE = "የ 7 ቀን ነፃ ሙከራ በቴሌግራም ይጠይቁ።"

# ---------------------------------------------------------------------
#  ፋይሎች እና ቅንብሮች
# ---------------------------------------------------------------------
APP_DIR = os.path.join(os.path.expanduser("~"), ".belete_antivirus")
CONFIG_FILE = os.path.join(APP_DIR, "config.json")
SIG_FILE = os.path.join(APP_DIR, "signatures.tsv")
QUARANTINE_DIR = os.path.join(APP_DIR, "quarantine")
QUARANTINE_INDEX = os.path.join(QUARANTINE_DIR, "index.json")
HISTORY_FILE = os.path.join(APP_DIR, "history.json")
CACHE_FILE = os.path.join(APP_DIR, "scan_cache.json")
RULES_DIR = os.path.join(APP_DIR, "rules")

UPDATE_URL = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
MIN_UPDATE_GAP = 10 * 60
HOME = os.path.expanduser("~")

DEFAULT_CONFIG = {
    "auth_key": "",
    "auto_update_hours": 6,
    "last_update": 0,
    "watch_folders": [os.path.join(HOME, "Downloads"), os.path.join(HOME, "Desktop")],
    "exclusions": [],
    "auto_quarantine": True,
    "license": "",
    "schedule": {"enabled": False, "freq": "weekly", "weekday": 6, "hour": 13, "last_run": 0},
    "ransomware_guard": True,
}

_cfg_lock = threading.Lock()


def load_config():
    os.makedirs(APP_DIR, exist_ok=True)
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            sched = dict(cfg["schedule"])
            sched.update(data.get("schedule", {}))
            cfg.update(data)
            cfg["schedule"] = sched
        except (OSError, ValueError):
            pass
    return cfg


def save_config(cfg):
    with _cfg_lock:
        os.makedirs(APP_DIR, exist_ok=True)
        tmp = CONFIG_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
        os.replace(tmp, CONFIG_FILE)


def _read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


# =====================================================================
#  Ed25519 (ዲጂታል ፊርማ) - ያለ ተጨማሪ package፣ በ RFC 8032 መሰረት
# =====================================================================
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _inv(x):
    return pow(x, _P - 2, _P)


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _I % _P
    if (x * x - x2) % _P:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _add(p1, p2):
    a = (p1[1] - p1[0]) * (p2[1] - p2[0]) % _P
    b = (p1[1] + p1[0]) * (p2[1] + p2[0]) % _P
    c = 2 * p1[3] * p2[3] * _D % _P
    d = 2 * p1[2] * p2[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _equal(p1, p2):
    return (p1[0] * p2[2] - p2[0] * p1[2]) % _P == 0 and \
           (p1[1] * p2[2] - p2[1] * p1[2]) % _P == 0


def _compress(pt):
    zi = _inv(pt[2])
    x, y = pt[0] * zi % _P, pt[1] * zi % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def _hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little") % _L


def ed25519_verify(public, msg, sig):
    if len(sig) != 64:
        return False
    a = _decompress(public)
    r = _decompress(sig[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    h = _hint(sig[:32] + public + msg)
    return _equal(_mul(s, _G), _add(r, _mul(h, a)))


# =====================================================================
#  License (ነፃ / Pro)
# =====================================================================
# `python belete_keygen.py init --patch belete_antivirus.py` ይህን ራሱ ይሞላዋል።
LICENSE_PUBLIC_KEY_HEX = "15192eff85c561912903d807beb7f0ce3eb7e48834c5bf5f0311d45db21a8dd5"

LICENSE_DOMAIN = b"BELETE-LICENSE-v1"
LICENSE_EPOCH = datetime(2026, 1, 1)
LIFETIME = 0xFFFF
PLAN_NAMES = {1: "Pro"}
_license_cache = {}


def _b32decode_key(key):
    import base64
    s = re.sub(r"[^A-Z2-7]", "", key.upper().replace("BLT", "", 1))
    s += "=" * (-len(s) % 8)
    return base64.b32decode(s)


def check_license(key):
    """ይመልሳል: dict(valid, plan, expires, serial, msg)"""
    out = {"valid": False, "plan": "ነፃ", "expires": None, "serial": None, "msg": ""}
    key = (key or "").strip()
    if not key:
        out["msg"] = "License አልገባም"
        return out
    if not LICENSE_PUBLIC_KEY_HEX:
        out["msg"] = "የ license public key በፕሮግራሙ ውስጥ አልተሞላም"
        return out
    try:
        raw = _b32decode_key(key)
    except Exception:
        out["msg"] = "የ license key ቅርጸቱ ትክክል አይደለም"
        return out
    if len(raw) != 72:
        out["msg"] = "የ license key ርዝመቱ ትክክል አይደለም (ሙሉውን ኮፒ ማድረግዎን ያረጋግጡ)"
        return out
    payload, sig = raw[:8], raw[8:]
    if payload not in _license_cache:
        _license_cache[payload] = ed25519_verify(
            bytes.fromhex(LICENSE_PUBLIC_KEY_HEX), LICENSE_DOMAIN + payload, sig)
    if not _license_cache[payload]:
        out["msg"] = "የውሸት ወይም የተበላሸ license key"
        return out
    version, plan = payload[0], payload[1]
    days = int.from_bytes(payload[2:4], "big")
    out["serial"] = int.from_bytes(payload[4:8], "big")
    if version != 1 or plan not in PLAN_NAMES:
        out["msg"] = "ያልታወቀ የ license አይነት"
        return out
    if days != LIFETIME:
        exp = LICENSE_EPOCH + timedelta(days=days)
        out["expires"] = exp.strftime("%Y-%m-%d")
        if datetime.now() > exp + timedelta(days=1):
            out["msg"] = f"License ጊዜው አልፏል ({out['expires']})። እባክዎ ያድሱ።"
            return out
    out.update(valid=True, plan=PLAN_NAMES[plan],
               msg=f"{PLAN_NAMES[plan]} ነቅቷል" +
                   (f"፣ እስከ {out['expires']}" if out["expires"] else "፣ ለዘላለም"))
    return out


def is_pro(cfg):
    return check_license(cfg.get("license", ""))["valid"]


PRO_MSG = "[🔒] ይህ የ Pro ባህሪ ነው። ለማግኘት '⭐ Pro' የሚለውን ገጽ ይክፈቱ።"


# =====================================================================
#  ሰርቨር (ክፍያ፣ ስሪት፣ update)
# =====================================================================
def server_call(path, data=None, headers=None, timeout=20, raw=False):
    if not BELETE_SERVER:
        raise RuntimeError("የሰርቨር አድራሻ (BELETE_SERVER) አልተሞላም")
    body = json.dumps(data).encode() if data is not None else None
    h = {"User-Agent": f"BeleteAntivirus/{VERSION}", "Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(BELETE_SERVER.rstrip("/") + path, data=body, headers=h,
                                 method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            content = r.read()
            if raw:
                return content, dict(r.headers)
            return json.loads(content.decode())
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode()).get("error", "")
        except Exception:
            msg = ""
        raise RuntimeError(msg or f"HTTP {e.code}")


def version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:4])


def check_new_version():
    """አዲስ ስሪት ካለ (version, url, notes) ይመልሳል፣ ካልሆነ None።"""
    info = server_call("/api/version").get("windows", {})
    if info.get("version") and version_tuple(info["version"]) > version_tuple(VERSION):
        return info["version"], info.get("url", ""), info.get("notes", "")
    return None


def start_checkout(plan, phone=""):
    res = server_call("/api/checkout", {"plan": plan, "phone": phone, "platform": "windows"})
    return res["tx_ref"], res["checkout_url"]


def poll_license(tx_ref):
    """ይመልሳል: ("paid", key) / ("pending", None) / ("failed", None)"""
    res = server_call(f"/api/license/{tx_ref}")
    return res.get("status", "pending"), res.get("license")


def download_update(url, dest, progress=None):
    """አዲሱን Setup ፋይል ያወርዳል። ትክክለኛ Windows ፕሮግራም (MZ) መሆኑን ያረጋግጣል።"""
    req = urllib.request.Request(url, headers={"User-Agent": f"BeleteAntivirus/{VERSION}"})
    part = dest + ".part"
    got = 0
    with urllib.request.urlopen(req, timeout=60) as r:
        total = int(r.headers.get("Content-Length") or 0)
        with open(part, "wb") as f:
            while True:
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                f.write(chunk)
                got += len(chunk)
                if progress:
                    progress(got, total)
    with open(part, "rb") as f:
        head = f.read(2)
    if head != b"MZ" or got < 500_000:
        try:
            os.remove(part)
        except OSError:
            pass
        raise ValueError("የወረደው ፋይል ትክክል አይደለም")
    os.replace(part, dest)
    return dest


def fmt_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1024.0


def junk_targets():
    """ለማጽዳት ደህንነታቸው የተጠበቀ ቦታዎች: (ቁልፍ, ስም, [folders], ከስንት ሰዓት በላይ የቆዩ)"""
    env = os.environ.get
    la, ra = env("LOCALAPPDATA", ""), env("APPDATA", "")
    import glob
    def g(*pats):
        out = []
        for pat in pats:
            if pat:
                out += [p for p in glob.glob(pat) if os.path.isdir(p)]
        return out
    tmp = [p for p in {env("TEMP", ""), env("TMP", "")} if p and os.path.isdir(p)]
    return [
        ("temp", "ጊዜያዊ ፋይሎች (Temp)", tmp, 24),
        ("wintemp", "የ Windows ጊዜያዊ ፋይሎች", g(os.path.join(env("SystemRoot", "C:\\Windows"), "Temp")), 24),
        ("browser", "የ browser cache (Chrome, Edge, Brave, Opera)", g(
            la and os.path.join(la, "Google", "Chrome", "User Data", "*", "Cache"),
            la and os.path.join(la, "Microsoft", "Edge", "User Data", "*", "Cache"),
            la and os.path.join(la, "BraveSoftware", "Brave-Browser", "User Data", "*", "Cache"),
            la and os.path.join(la, "Opera Software", "Opera Stable", "Cache"),
            la and os.path.join(la, "Opera Software", "Opera Stable", "*", "Cache")), 0),
        ("wer", "የስህተት ሪፖርቶች (Error reports)", g(
            la and os.path.join(la, "Microsoft", "Windows", "WER", "ReportArchive"),
            la and os.path.join(la, "Microsoft", "Windows", "WER", "ReportQueue"),
            os.path.join(env("ProgramData", "C:\\ProgramData"), "Microsoft", "Windows", "WER", "ReportArchive")), 0),
        ("thumbs", "የምስል ቅድመ-እይታ cache (Thumbnails)", g(
            la and os.path.join(la, "Microsoft", "Windows", "Explorer")), 0),
    ]


def junk_files(folders, min_age_h, key=""):
    now = time.time()
    for root_dir in folders:
        for dp, dn, fn in os.walk(root_dir):
            for n in fn:
                if key == "thumbs" and not (n.startswith("thumbcache_") or n.startswith("iconcache_")):
                    continue
                p = os.path.join(dp, n)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if min_age_h and now - st.st_mtime < min_age_h * 3600:
                    continue
                if "BeleteAntivirus-Setup" in n:
                    continue
                yield p, st.st_size


def recycle_bin_size():
    if not IS_WIN:
        return 0
    try:
        import ctypes
        class Q(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_ulong), ("i64Size", ctypes.c_longlong), ("i64NumItems", ctypes.c_longlong)]
        q = Q()
        q.cbSize = ctypes.sizeof(Q)
        ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(q))
        return int(q.i64Size)
    except Exception:
        return 0


def empty_recycle_bin():
    if IS_WIN:
        try:
            import ctypes
            ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x7)
        except Exception:
            pass


def claim_code(cfg):
    """ደንበኛው በ telebirr ሲከፍል ከደረሰኙ ጋር የሚልከው አጭር ኮድ (ለምሳሌ 7A3F-91C2)።"""
    c = client_id(cfg)[:8].upper()
    return f"{c[:4]}-{c[4:]}"


def chapa_available():
    try:
        return bool(server_call("/api/payment", timeout=10).get("chapa"))
    except Exception:
        return False


def wait_for_claim(cfg, on_paid, until, stop_event=None):
    """
    telebirr ከፍሎ "ከፍያለሁ" ያለ ደንበኛ: ባለቤቱ ኮዱን በ admin ገጽ ላይ ሲያገብር
    license ራሱ ይወርዳል። መጀመሪያ 30 ደቂቃ በየ 15 ሰከንዱ፣ ከዚያ በየ ደቂቃው ይጠይቃል።
    """
    fast_until = time.time() + 30 * 60
    while time.time() < until and not (stop_event and stop_event.is_set()):
        try:
            res = server_call(f"/api/claim/{client_id(cfg)}", timeout=15)
        except Exception:
            res = {}
        key = res.get("license")
        if res.get("status") == "paid" and key and check_license(key)["valid"]:
            cfg["license"] = key
            cfg.pop("claim_until", None)
            save_config(cfg)
            on_paid(check_license(key))
            return True
        time.sleep(15 if time.time() < fast_until else 60)
    return False


def wait_for_payment(tx_ref, cfg, on_paid, log, stop_event=None, minutes=30):
    """ክፍያው እስኪያልቅ በየ 4 ሰከንዱ ይጠይቃል፤ ሲከፈል key-ውን በራሱ ያገብራል።"""
    end = time.time() + minutes * 60
    while time.time() < end and not (stop_event and stop_event.is_set()):
        try:
            status, key = poll_license(tx_ref)
        except Exception:
            status, key = "pending", None
        if status == "paid" and key:
            res = check_license(key)
            if res["valid"]:
                cfg["license"] = key
                cfg["pending_tx"] = [t for t in cfg.get("pending_tx", []) if t["tx"] != tx_ref]
                save_config(cfg)
                on_paid(res)
                return True
        if status == "failed":
            log("[-] ክፍያው አልተሳካም ወይም ተሰርዟል።")
            cfg["pending_tx"] = [t for t in cfg.get("pending_tx", []) if t["tx"] != tx_ref]
            save_config(cfg)
            return False
        time.sleep(4)
    return False


# =====================================================================
#  Signature database
# =====================================================================
BUILTIN_HASHES = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File",
}
# ⚠ ማሳሰቢያ: የቫይረስ ምልክቶች በፕሮግራሙ ውስጥ ተመስጥረው (encoded) ይቀመጣሉ።
# በቀጥታ ቢጻፉ፣ Windows Defender እና ሌሎች antivirus ፕሮግራሞች Belete ራሱን
# እንደ ቫይረስ አይተው ያጠፉታል (v3.2 ላይ የተከሰተው ይህ ነው)።
_K = 0x5A


def _d(hexstr):
    return bytes(b ^ _K for b in bytes.fromhex(hexstr))


EICAR_STRING = _d("026f157b0a7f1a1b0a016e060a00026f6e720a04736d1919736d277e1f13191b0877090e1b141e1b081e771b140e130c13080f09770e1f090e771c13161f7b7e12711270")
SUSPICIOUS_PATTERNS = {
    EICAR_STRING: "EICAR-Test-File (pattern)",
    _d("2c29293b3e3733347a3e3f363f2e3f7a29323b3e352d29"): "Ransomware-Behavior (shadow copy delete)",
    _d("2c29293b3e373334743f223f7a3e3f363f2e3f7a29323b3e352d29"): "Ransomware-Behavior (shadow copy delete)",
    _d("2d383b3e3733347a3e3f363f2e3f7a393b2e3b36353d"): "Ransomware-Behavior (backup delete)",
    _d("38393e3f3e332e7a75293f2e7a213e3f3c3b2f362e277a283f39352c3f28233f343b38363f3e7a3435"): "Ransomware-Behavior (recovery off)",
    _d("03352f287a3c33363f297a323b2c3f7a383f3f347a3f343928232a2e3f3e"): "Ransomware-Note",
    _d("03150f087a1c13161f097a1b081f7a1f141908030a0e1f1e"): "Ransomware-Note",
    _d("2a352d3f2829323f36367a773f34397a"): "Suspicious-PowerShell (encoded)",
    _d("2a352d3f2829323f36367a771f3439353e3f3e193537373b343e"): "Suspicious-PowerShell (encoded)",
    _d("2a352d3f2829323f3636743f223f7a7734352a7a772d7a32333e3e3f347a773f3439"): "Suspicious-PowerShell (hidden encoded)",
}
PATTERN_VERSION = 5  # patterns ሲቀየሩ cache እንዲታደስ

EXECUTABLE_EXT = {".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf",
                  ".pif", ".com", ".msi", ".hta", ".lnk", ".ps1"}
DOCUMENT_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg",
                ".png", ".gif", ".txt", ".mp3", ".mp4", ".avi", ".mkv", ".zip", ".rar"}
NON_PROGRAM_EXT = DOCUMENT_EXT | {".csv", ".rtf", ".wav", ".bmp", ".webp"}
MAX_READ = 20 * 1024 * 1024
MAX_HASH = 300 * 1024 * 1024  # ከዚህ የሚበልጡ (ፊልም፣ ISO...) hash አይደረጉም፤ ፍተሻውን ያፋጥናል
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


class SignatureDB:
    def __init__(self):
        self.lock = threading.Lock()
        self.hashes = dict(BUILTIN_HASHES)
        self.load()

    def load(self):
        if not os.path.exists(SIG_FILE):
            return
        with open(SIG_FILE, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t", 1)
                if HEX64.match(parts[0]):
                    self.hashes[parts[0].lower()] = parts[1] if len(parts) > 1 else "Malware"

    def count(self):
        return len(self.hashes)

    def lookup(self, h):
        return self.hashes.get(h)

    def add_many(self, items):
        new = []
        with self.lock:
            for h, name in items:
                h = h.lower()
                if h not in self.hashes:
                    self.hashes[h] = name
                    new.append((h, name))
            if new:
                os.makedirs(APP_DIR, exist_ok=True)
                with open(SIG_FILE, "a", encoding="utf-8") as f:
                    for h, name in new:
                        f.write(f"{h}\t{name}\n")
        return len(new)

    @staticmethod
    def parse_feed(text):
        items = []
        lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        for row in csv.reader(lines, skipinitialspace=True):
            row = [c.strip().strip('"') for c in row]
            h = next((c for c in row if HEX64.match(c)), None)
            if not h:
                continue
            name = row[8] if len(row) > 8 and row[8] and row[8] != "n/a" else "MalwareBazaar"
            items.append((h, name))
        return items

    def import_file(self, path):
        """CSV/TXT hash ዝርዝር ወይም .zip ያስገባል (ያለ ኢንተርኔት update)።"""
        if path.lower().endswith(".zip"):
            import zipfile
            total = 0
            with zipfile.ZipFile(path) as z:
                for n in z.namelist():
                    total += self.add_many(self.parse_feed(
                        z.read(n).decode("utf-8", errors="ignore")))
            return total
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return self.add_many(self.parse_feed(f.read()))


FREE_UPDATE_HOURS = 20  # ነፃ: በቀን አንድ ጊዜ · Pro: በየ 6 ሰዓቱ


def client_id(cfg):
    """የዚህ ጭነት መለያ (ማንነትን አይገልጽም)፤ ሰርቨሩ የነፃ update ገደብን ለመቁጠር ይጠቀምበታል።"""
    if not cfg.get("client_id"):
        import uuid
        cfg["client_id"] = uuid.uuid4().hex
        save_config(cfg)
    return cfg["client_id"]


def update_from_server(db, cfg, log=print):
    total_new, since = 0, int(cfg.get("sig_since", 0))
    for _ in range(40):  # እያንዳንዱ ዙር እስከ 50,000 hashes
        content, headers = server_call(f"/api/signatures?since={since}",
                                       headers={"X-License": cfg.get("license", ""),
                                                "X-Client": client_id(cfg)},
                                       timeout=120, raw=True)
        items = []
        for line in content.decode("utf-8", errors="ignore").splitlines():
            h, _, name = line.partition("\t")
            if HEX64.match(h):
                items.append((h, name or "Malware"))
        total_new += db.add_many(items)
        since = int(headers.get("X-Next", since))
        if headers.get("X-More") != "1":
            break
    cfg["sig_since"] = since
    cfg["last_update"] = time.time()
    save_config(cfg)
    log(f"[+] Update ተሳክቷል: {total_new} አዲስ signatures (ጠቅላላ {db.count():,})።")
    return True


def update_signatures(db, cfg, log=print, force=False):
    pro = is_pro(cfg)
    if not pro:
        if not BELETE_SERVER:
            log(PRO_MSG)
            return False
        wait = cfg.get("last_update", 0) + FREE_UPDATE_HOURS * 3600 - time.time()
        if wait > 0:
            log(f"[i] ነፃ ስሪት የቫይረስ ዝርዝሩን በቀን አንድ ጊዜ ያዘምናል (ቀጣዩ በ {wait / 3600:.0f} ሰዓት ውስጥ)። "
                "Pro በየ 6 ሰዓቱ ያዘምናል።")
            return False
    if BELETE_SERVER:
        log("[*] ከ Belete ሰርቨር update በማውረድ ላይ...")
        try:
            return update_from_server(db, cfg, log)
        except Exception as e:
            log(f"[-] ከሰርቨሩ update አልተሳካም: {e}")
            if not cfg.get("auth_key"):
                return False
    key = (cfg.get("auth_key") or "").strip()
    if not key:
        log("[-] Update አልተቻለም: Auth-Key አልገባም። ከ https://auth.abuse.ch በነፃ ያግኙ፣ "
            "ከዚያ ቅንብሮች ውስጥ ያስገቡት።")
        return False
    if not force and time.time() - cfg.get("last_update", 0) < MIN_UPDATE_GAP:
        log("[i] ቅርብ ጊዜ ተዘምኗል፤ ትንሽ ቆይተው ይሞክሩ።")
        return False
    log("[*] አዳዲስ የቫይረስ signatures በማውረድ ላይ...")
    try:
        req = urllib.request.Request(UPDATE_URL.format(key=key),
                                     headers={"User-Agent": f"BeleteAntivirus/{VERSION}"})
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
        if raw[:2] == b"PK":
            import zipfile
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                raw = z.read(z.namelist()[0])
        added = db.add_many(SignatureDB.parse_feed(raw.decode("utf-8", errors="ignore")))
    except Exception as e:
        log(f"[-] Update አልተሳካም: {e}")
        return False
    cfg["last_update"] = time.time()
    save_config(cfg)
    log(f"[+] Update ተሳክቷል: {added} አዲስ signatures (ጠቅላላ {db.count():,})።")
    return True


class AutoUpdater(threading.Thread):
    def __init__(self, db, cfg, log):
        super().__init__(daemon=True)
        self.db, self.cfg, self.log = db, cfg, log
        self.stop_event = threading.Event()

    def run(self):
        while not self.stop_event.is_set():
            pro = is_pro(self.cfg)
            hours = max(1, float(self.cfg.get("auto_update_hours", 6))) if pro else FREE_UPDATE_HOURS
            if (BELETE_SERVER or (pro and self.cfg.get("auth_key"))) and \
                    time.time() - self.cfg.get("last_update", 0) >= hours * 3600:
                update_signatures(self.db, self.cfg, self.log, force=True)
            self.stop_event.wait(300)


# =====================================================================
#  YARA (አማራጭ፣ Pro)
# =====================================================================
class YaraEngine:
    def __init__(self):
        self.rules = None
        self.status = "አልተጫነም"
        self.reload()

    def reload(self):
        self.rules = None
        try:
            import yara  # pip install yara-python
        except ImportError:
            self.status = "yara-python አልተጫነም"
            return
        files = {}
        if os.path.isdir(RULES_DIR):
            for n in os.listdir(RULES_DIR):
                if n.lower().endswith((".yar", ".yara")):
                    files[n] = os.path.join(RULES_DIR, n)
        if not files:
            self.status = f"rules የሉም ({RULES_DIR})"
            return
        try:
            self.rules = yara.compile(filepaths=files)
            self.status = f"{len(files)} rule ፋይሎች ተጭነዋል"
        except Exception as e:
            self.status = f"rules ስህተት: {e}"

    def match(self, path):
        if not self.rules:
            return None
        try:
            m = self.rules.match(path, timeout=10)
            return f"YARA: {m[0].rule}" if m else None
        except Exception:
            return None


# =====================================================================
#  Scanner engine
# =====================================================================
class Detection:
    __slots__ = ("name", "severity")

    def __init__(self, name, severity="threat"):
        self.name, self.severity = name, severity  # threat | suspicious

    def __repr__(self):
        return f"{self.severity}:{self.name}"


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def shannon_entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


_SIGNED_CACHE = {}


def is_signed(path):
    """Windows: ፋይሉ በታማኝ ኩባንያ ዲጂታል ፊርማ (Authenticode) የተፈረመ መሆኑን ያረጋግጣል።"""
    if not IS_WIN:
        return False
    key = os.path.abspath(path).lower()
    if key in _SIGNED_CACHE:
        return _SIGNED_CACHE[key]
    ok = False
    try:
        import ctypes
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                        ("Data4", ctypes.c_ubyte * 8)]

        class FILE_INFO(ctypes.Structure):
            _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                        ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.c_void_p)]

        class TRUST_DATA(ctypes.Structure):
            _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                        ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                        ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                        ("pFile", ctypes.POINTER(FILE_INFO)), ("dwStateAction", wintypes.DWORD),
                        ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                        ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                        ("pSignatureSettings", ctypes.c_void_p)]
        action = GUID(0x00AAC56B, 0xCD44, 0x11D0,
                      (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
        fi = FILE_INFO(ctypes.sizeof(FILE_INFO), path, None, None)
        td = TRUST_DATA()
        td.cbStruct = ctypes.sizeof(TRUST_DATA)
        td.dwUIChoice = 2          # WTD_UI_NONE
        td.fdwRevocationChecks = 0
        td.dwUnionChoice = 1       # WTD_CHOICE_FILE
        td.pFile = ctypes.pointer(fi)
        td.dwStateAction = 1       # VERIFY
        td.dwProvFlags = 0x1000 | 0x10  # ኢንተርኔት አይጠቀምም
        wvt = ctypes.windll.wintrust.WinVerifyTrust
        wvt.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
        wvt.restype = ctypes.c_long
        ok = wvt(None, ctypes.byref(action), ctypes.byref(td)) == 0
        td.dwStateAction = 2       # CLOSE
        wvt(None, ctypes.byref(action), ctypes.byref(td))
    except Exception:
        ok = False
    if len(_SIGNED_CACHE) > 20000:
        _SIGNED_CACHE.clear()
    _SIGNED_CACHE[key] = ok
    return ok


def _risky_roots():
    env = os.environ.get
    roots = [os.path.join(HOME, "Downloads"), os.path.join(HOME, "Desktop"), env("TEMP", ""), env("TMP", ""),
             env("PUBLIC", "")]
    if env("APPDATA"):
        roots.append(os.path.join(env("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
    return [os.path.abspath(r).lower() + os.sep for r in roots if r]


_RISKY = None


def in_risky_location(path):
    """ቫይረሶች በብዛት የሚገኙባቸው ቦታዎች: Downloads, Desktop, Temp, Startup, ፍላሽ/ሌላ ዲስክ።"""
    global _RISKY
    if _RISKY is None:
        _RISKY = _risky_roots()
    ap = os.path.abspath(path).lower()
    if IS_WIN:
        sysdrive = (os.environ.get("SystemDrive", "C:") or "C:").lower()
        if not ap.startswith(sysdrive):
            return True
    return any(ap.startswith(r) for r in _RISKY)


PACKED_EXT = {".exe", ".scr", ".com", ".pif"}


def heuristics(path, head, data):
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    parts = name.split(".")
    # 1) photo.jpg.exe አይነት
    if len(parts) >= 3 and "." + parts[-1] in EXECUTABLE_EXT and "." + parts[-2] in DOCUMENT_EXT:
        return Detection(f"Heuristic: Double-Extension (.{parts[-2]}.{parts[-1]})")
    # 2) Unicode RLO ፊደል (ስሙን የሚገለብጥ ማታለያ)
    if "‮" in name:
        return Detection("Heuristic: RLO-Filename-Spoof")
    is_pe = head[:2] == b"MZ"
    # 3) ፎቶ ወይም ሰነድ መስሎ የሚቀርብ ፕሮግራም
    if is_pe and ext in NON_PROGRAM_EXT:
        return Detection(f"Heuristic: Disguised-Executable ({ext})")
    # 4) የታመቀ/የተመሰጠረ ፕሮግራም (ብዙ ቫይረሶች ራሳቸውን እንዲህ ይደብቃሉ)።
    #    የሐሰት ማስጠንቀቂያ እንዳይበዛ: .exe አይነቶች ብቻ፣ አደገኛ ቦታ ላይ ብቻ፣ ያልተፈረሙ ብቻ።
    if (is_pe and ext in PACKED_EXT and data is not None and len(data) > 4096
            and in_risky_location(path)):
        if shannon_entropy(data[:1 << 20]) > 7.5 and not is_signed(path):
            return Detection("Heuristic: Packed/Encrypted-Executable", "suspicious")
    return None


# ፈጣን ፍተሻ የሚመለከታቸው አደገኛ ሊሆኑ የሚችሉ የፋይል አይነቶች ብቻ
RISKY_EXT = EXECUTABLE_EXT | {".dll", ".sys", ".apk", ".jar", ".zip", ".rar", ".7z", ".iso", ".img",
                              ".docm", ".xlsm", ".pptm", ".reg", ".inf", ".cpl", ".msc", ".pdf"}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv", "site-packages", ".gradle"}


class Scanner:
    def __init__(self, db, cfg, yara_engine=None):
        self.db, self.cfg, self.yara = db, cfg, yara_engine
        self.cache = _read_json(CACHE_FILE, {})
        self.cache_lock = threading.Lock()
        self._dirty = 0

    def _cache_tag(self):
        return f"{self.db.count()}:{PATTERN_VERSION}"

    def excluded(self, path):
        ap = os.path.abspath(path).lower()
        if ap.startswith(os.path.abspath(APP_DIR).lower()):
            return True
        if ap == os.path.abspath(__file__).lower():
            return True
        if getattr(sys, "frozen", False) and ap.startswith(os.path.dirname(sys.executable).lower() + os.sep):
            return True  # Belete ራሱ
        for ex in self.cfg.get("exclusions", []):
            if ap.startswith(os.path.abspath(ex).lower()):
                return True
        return False

    def scan_file(self, path, use_cache=True):
        st = os.stat(path)
        tag = self._cache_tag()
        key = os.path.abspath(path)
        if use_cache:
            c = self.cache.get(key)
            if c and c[0] == st.st_mtime and c[1] == st.st_size and c[2] == tag:
                return None
        if st.st_size == 0 or st.st_size > MAX_HASH:
            with self.cache_lock:
                self.cache[key] = [st.st_mtime, st.st_size, tag]
                self._dirty += 1
            return None
        file_hash = sha256_of(path)
        found = self.db.lookup(file_hash)
        if found:
            return Detection(found)
        data = None
        with open(path, "rb") as f:
            head = f.read(4096)
            if st.st_size <= MAX_READ:
                data = head + f.read()
        if data is not None:
            for pattern, name in SUSPICIOUS_PATTERNS.items():
                if pattern in data:
                    return Detection(name, "suspicious" if "Note" in name else "threat")
        det = heuristics(path, head, data)
        if det:
            return det
        if self.yara and is_pro(self.cfg):
            y = self.yara.match(path)
            if y:
                return Detection(y)
        with self.cache_lock:
            self.cache[key] = [st.st_mtime, st.st_size, tag]
            self._dirty += 1
        return None

    def save_cache(self):
        with self.cache_lock:
            if self._dirty:
                if len(self.cache) > 300000:  # በጣም እንዳያድግ
                    self.cache = dict(list(self.cache.items())[-200000:])
                _write_json(CACHE_FILE, self.cache)
                self._dirty = 0

    def handle(self, path, log, auto_quarantine=True, use_cache=True):
        """ይመልሳል: Detection ወይም None (ንጹህ) ወይም False (ማንበብ አልተቻለም)"""
        try:
            det = self.scan_file(path, use_cache)
        except (PermissionError, OSError):
            return False
        if det:
            if det.severity == "threat":
                log(f"  [!] ቫይረስ: {path}\n      አይነት: {det.name}")
                if auto_quarantine:
                    try:
                        qid = quarantine_file(path, det.name)
                        log(f"      ወደ ማቆያ ተዛውሯል (ID {qid}) ✓")
                    except OSError as e:
                        log(f"      ማዛወር አልተቻለም: {e}")
            else:
                log(f"  [?] አጠራጣሪ: {path}\n      ምክንያት: {det.name} (አልተነካም፤ እርስዎ ይወስኑ)")
        return det

    def collect(self, folders, risky_only=False):
        files = []
        for folder in folders:
            if os.path.isfile(folder):
                files.append(folder)
                continue
            for root, dirs, names in os.walk(folder):
                if self.excluded(root):
                    dirs[:] = []
                    continue
                dirs[:] = [d for d in dirs if not d.startswith("$")
                           and not (risky_only and d in SKIP_DIRS)]
                for n in names:
                    if risky_only:
                        ext = os.path.splitext(n)[1].lower()
                        if ext not in RISKY_EXT and n.lower() != "autorun.inf":
                            continue
                    p = os.path.join(root, n)
                    if not os.path.islink(p) and not self.excluded(p):
                        files.append(p)
        return files

    def scan(self, folders, log=print, progress=None, stop_event=None, kind="ብጁ",
             auto_quarantine=None, use_cache=True, workers=None, risky_only=False):
        if workers is None:
            workers = max(4, min(12, (os.cpu_count() or 4) * 2))
        if auto_quarantine is None:
            auto_quarantine = self.cfg.get("auto_quarantine", True)
        start = time.time()
        log(f"[*] {kind} ፍተሻ ተጀመረ: {', '.join(folders)}")
        files = self.collect(folders, risky_only)
        total = len(files)
        log(f"    {total:,} ፋይሎች ተገኝተዋል።")
        threats, suspicious, errors, done = [], [], 0, 0
        lock = threading.Lock()

        def work(p):
            if stop_event and stop_event.is_set():
                return p, None, True
            return p, self.handle(p, log, auto_quarantine, use_cache), False

        stopped = False
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for p, det, skipped in ex.map(work, files):
                with lock:
                    done += 1
                    if skipped:
                        stopped = True
                    elif det is False:
                        errors += 1
                    elif det:
                        (threats if det.severity == "threat" else suspicious).append(
                            (p, det.name))
                if progress and (done % 25 == 0 or done == total):
                    progress(done, total, p)
        self.save_cache()
        secs = time.time() - start
        report = {"date": datetime.now().strftime("%Y-%m-%d %H:%M"), "ts": time.time(), "kind": kind,
                  "target": ", ".join(folders), "scanned": done - errors, "threats": len(threats),
                  "suspicious": len(suspicious), "errors": errors, "seconds": round(secs, 1),
                  "stopped": stopped,
                  "items": [{"path": p, "name": n, "type": "threat"} for p, n in threats] +
                           [{"path": p, "name": n, "type": "suspicious"} for p, n in suspicious]}
        add_history(report)
        log(f"[=] {'ቆሟል' if stopped else 'ተጠናቋል'}: {done - errors:,} ፋይሎች · "
            f"{len(threats)} ቫይረሶች · {len(suspicious)} አጠራጣሪ · {secs:.1f} ሰከንድ")
        log("    ውጤት: ንጹህ ነው ✓" if not threats else "    ውጤት: ቫይረስ ተገኝቶ ተወግዷል ✗")
        return report


# =====================================================================
#  ደህንነቱ የተጠበቀ ማቆያ (ፋይሎች ተመስጥረው ይቀመጣሉ፣ ሊከፈቱ አይችሉም)
# =====================================================================
_Q_LOCK = threading.Lock()
_XOR = bytes(range(37, 37 + 64))


def _xor_copy(src, dst):
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        while True:
            chunk = fi.read(1 << 20)
            if not chunk:
                break
            n = len(chunk)
            k = (_XOR * (n // 64 + 1))[:n]
            fo.write((int.from_bytes(chunk, "big") ^ int.from_bytes(k, "big")).to_bytes(n, "big"))


def quarantine_list():
    return _read_json(QUARANTINE_INDEX, [])


def quarantine_file(path, threat):
    with _Q_LOCK:
        os.makedirs(QUARANTINE_DIR, exist_ok=True)
        items = quarantine_list()
        qid = max([i["id"] for i in items], default=0) + 1
        stored = os.path.join(QUARANTINE_DIR, f"{qid}.bq")
        try:
            digest = sha256_of(path)
        except OSError:
            digest = ""
        _xor_copy(path, stored)
        try:
            os.remove(path)
        except OSError:
            os.remove(stored)
            raise
        items.append({"id": qid, "name": os.path.basename(path), "original": os.path.abspath(path),
                      "threat": threat, "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
                      "sha256": digest})
        _write_json(QUARANTINE_INDEX, items)
        return qid


def quarantine_restore(qid, add_exclusion_cfg=None):
    with _Q_LOCK:
        items = quarantine_list()
        item = next((i for i in items if i["id"] == qid), None)
        if not item:
            raise KeyError(f"ID {qid} በማቆያ ውስጥ የለም")
        dst = item["original"]
        if os.path.exists(dst):
            base, ext = os.path.splitext(dst)
            dst = f"{base} (restored){ext}"
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        _xor_copy(os.path.join(QUARANTINE_DIR, f"{qid}.bq"), dst)
        os.remove(os.path.join(QUARANTINE_DIR, f"{qid}.bq"))
        _write_json(QUARANTINE_INDEX, [i for i in items if i["id"] != qid])
        if add_exclusion_cfg is not None:
            add_exclusion_cfg.setdefault("exclusions", []).append(dst)
            save_config(add_exclusion_cfg)
        return dst


def quarantine_delete(qid):
    with _Q_LOCK:
        items = quarantine_list()
        try:
            os.remove(os.path.join(QUARANTINE_DIR, f"{qid}.bq"))
        except OSError:
            pass
        _write_json(QUARANTINE_INDEX, [i for i in items if i["id"] != qid])


# =====================================================================
#  የፍተሻ ታሪክ
# =====================================================================
_H_LOCK = threading.Lock()


def add_history(report):
    with _H_LOCK:
        h = _read_json(HISTORY_FILE, [])
        h.append(report)
        _write_json(HISTORY_FILE, h[-300:])


def get_history():
    return _read_json(HISTORY_FILE, [])


# =====================================================================
#  Real-time ጥበቃ + Ransomware ጠባቂ
# =====================================================================
CANARY_NAME = "~$belete_guard_do_not_delete.docx"
CANARY_DATA = b"PK\x03\x04Belete-Antivirus-canary-file. This file protects you. " * 40


def _place_canary(folder):
    p = os.path.join(folder, CANARY_NAME)
    try:
        if not os.path.exists(p):
            with open(p, "wb") as f:
                f.write(CANARY_DATA)
            if IS_WIN:
                import ctypes
                ctypes.windll.kernel32.SetFileAttributesW(p, 0x2)  # hidden
        return p
    except OSError:
        return None


def _canary_ok(p):
    try:
        with open(p, "rb") as f:
            return f.read() == CANARY_DATA
    except OSError:
        return False


class RealtimeMonitor(threading.Thread):
    """
    Folders-ን በየ 2 ሰከንድ ይመለከታል። አዲስ/የተቀየረ ፋይል መጻፉ ሲያልቅ ይፈትሸዋል።
    Ransomware ጠባቂ (Pro): (1) የወጥመድ ፋይሎች ሲቀየሩ፣ (2) በ 20 ሰከንድ ውስጥ
    ብዙ ነባር ፋይሎች ሲቀየሩ ያስጠነቅቃል።
    """
    def __init__(self, folders, scanner, log, alert=None, interval=2.0,
                 ransomware_guard=False, burst=15, window=20):
        super().__init__(daemon=True)
        self.folders = [f for f in folders if os.path.isdir(f)]
        self.scanner, self.log, self.interval = scanner, log, interval
        self.alert = alert or (lambda title, msg: log(f"[!!!] {title}: {msg}"))
        self.guard = ransomware_guard
        self.burst, self.window = burst, window
        self.stop_event = threading.Event()
        self.known, self.pending = {}, {}
        self.modified_times = deque()
        self.canaries = []
        self.last_alert = 0

    def _snapshot(self):
        snap = {}
        for folder in self.folders:
            for root, dirs, files in os.walk(folder):
                if self.scanner.excluded(root):
                    dirs[:] = []
                    continue
                for name in files:
                    if name == CANARY_NAME:
                        continue
                    p = os.path.join(root, name)
                    try:
                        st = os.stat(p)
                        snap[p] = (st.st_mtime, st.st_size)
                    except OSError:
                        pass
        return snap

    def _ransom_alarm(self, reason):
        if time.time() - self.last_alert < 60:
            return
        self.last_alert = time.time()
        self.alert("⚠ የ Ransomware ጥቃት ሊሆን ይችላል!",
                   f"{reason}\n\nወዲያውኑ: ኢንተርኔት ያቋርጡ፣ ያልታወቁ ፕሮግራሞችን ይዝጉ፣ "
                   f"ኮምፒውተሩን አጥፍተው ባለሙያ ያማክሩ።")

    def run(self):
        if not self.folders:
            self.log("[-] Real-time: የሚጠበቅ folder አልተገኘም።")
            return
        if self.guard:
            self.canaries = [c for c in (_place_canary(f) for f in self.folders) if c]
        self.known = self._snapshot()
        self.log(f"[+] Real-time ጥበቃ በርቷል: {', '.join(self.folders)}"
                 + (" · Ransomware ጠባቂ በርቷል" if self.guard else ""))
        while not self.stop_event.wait(self.interval):
            snap = self._snapshot()
            now = time.time()
            for p, sig in snap.items():
                old = self.known.get(p)
                if old == sig:
                    continue
                if self.pending.get(p) == sig:
                    del self.pending[p]
                    self.known[p] = sig
                    self.log(f"[>] {'የተቀየረ' if old else 'አዲስ'} ፋይል: {os.path.basename(p)}")
                    if self.scanner.handle(p, self.log, self.scanner.cfg.get(
                            "auto_quarantine", True), use_cache=False) is None:
                        self.log("      ንጹህ ✓")
                else:
                    if old and p not in self.pending:
                        self.modified_times.append(now)
                    self.pending[p] = sig
            for p in list(self.known):
                if p not in snap:
                    del self.known[p]
            if self.guard:
                while self.modified_times and now - self.modified_times[0] > self.window:
                    self.modified_times.popleft()
                if len(self.modified_times) >= self.burst:
                    self._ransom_alarm(f"በ {self.window} ሰከንድ ውስጥ "
                                       f"{len(self.modified_times)} ፋይሎች በድንገት ተቀይረዋል።")
                for c in self.canaries:
                    if not _canary_ok(c):
                        self._ransom_alarm(f"የወጥመድ ፋይል ተነክቷል: {c}")
                        _place_canary(os.path.dirname(c))
        self.log("[i] Real-time ጥበቃ ጠፍቷል።")

    def stop(self):
        self.stop_event.set()


# =====================================================================
#  USB ፍላሽ ጥበቃ (Pro)
# =====================================================================
FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM = 0x2, 0x4
SHORTCUT_VIRUS_EXT = {".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".exe", ".scr"}


def list_removable_drives():
    drives = []
    if IS_WIN:
        import ctypes
        k32 = ctypes.windll.kernel32
        mask = k32.GetLogicalDrives()
        for i in range(26):
            if mask & (1 << i):
                root = f"{chr(65 + i)}:\\"
                if k32.GetDriveTypeW(root) == 2:
                    drives.append(root)
    else:
        user = os.environ.get("USER", "")
        for base in (f"/media/{user}", f"/run/media/{user}", "/Volumes"):
            if os.path.isdir(base):
                for d in os.listdir(base):
                    p = os.path.join(base, d)
                    if os.path.ismount(p) and d != "Macintosh HD":
                        drives.append(p)
    return drives


def _attrs(path):
    if not IS_WIN:
        return 0
    import ctypes
    a = ctypes.windll.kernel32.GetFileAttributesW(path)
    return 0 if a == 0xFFFFFFFF else a


def _unhide(path):
    if IS_WIN:
        import ctypes
        a = _attrs(path)
        ctypes.windll.kernel32.SetFileAttributesW(
            path, a & ~(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) or 0x80)


def fix_shortcut_virus(root, log):
    fixed = 0
    try:
        entries = os.listdir(root)
    except OSError as e:
        log(f"  [-] ፍላሹን ማንበብ አልተቻለም: {e}")
        return 0
    hidden_names = set()
    for name in entries:
        p = os.path.join(root, name)
        ext = os.path.splitext(name)[1].lower()
        is_script = ext in SHORTCUT_VIRUS_EXT
        hidden = bool(_attrs(p) & FILE_ATTRIBUTE_HIDDEN) or (name.startswith(".") and is_script)
        if name.lower() == "autorun.inf" or (hidden and is_script):
            log(f"  [!] Shortcut virus ፋይል: {name}")
            _unhide(p)
            try:
                quarantine_file(p, "USB Shortcut-Virus")
            except OSError:
                pass
            fixed += 1
        elif hidden and name.lower() not in ("system volume information", "$recycle.bin"):
            hidden_names.add(os.path.splitext(name)[0].lower())
            if IS_WIN:
                _unhide(p)
                log(f"  [+] የተደበቀ ተገልጧል: {name}")
                fixed += 1
    if hidden_names:
        for name in entries:
            if os.path.splitext(name)[1].lower() == ".lnk":
                p = os.path.join(root, name)
                if os.path.exists(p):
                    log(f"  [!] አጠራጣሪ shortcut: {name}")
                    try:
                        quarantine_file(p, "USB Shortcut-Virus (.lnk)")
                    except OSError:
                        pass
                    fixed += 1
    return fixed


def scan_usb(root, scanner, log, progress=None):
    log(f"[🔌] ፍላሽ: {root}")
    n = fix_shortcut_virus(root, log)
    if n:
        log(f"  [+] {n} የ shortcut virus ችግሮች ተስተካክለዋል።")
    return scanner.scan([root], log, progress, kind="USB", auto_quarantine=True,
                        use_cache=False)


class USBMonitor(threading.Thread):
    def __init__(self, scanner, log, interval=3.0):
        super().__init__(daemon=True)
        self.scanner, self.log, self.interval = scanner, log, interval
        self.stop_event = threading.Event()

    def run(self):
        seen = set(list_removable_drives())
        self.log("[+] USB ጥበቃ በርቷል።" + (f" የተሰኩ: {', '.join(seen)}" if seen else ""))
        while not self.stop_event.wait(self.interval):
            now = set(list_removable_drives())
            for d in sorted(now - seen):
                threading.Thread(target=scan_usb, args=(d, self.scanner, self.log),
                                 daemon=True).start()
            seen = now
        self.log("[i] USB ጥበቃ ጠፍቷል።")

    def stop(self):
        self.stop_event.set()


# =====================================================================
#  የተያዘለት ፍተሻ (Pro)
# =====================================================================
WEEKDAYS = ["ሰኞ", "ማክሰኞ", "ረቡዕ", "ሐሙስ", "ዓርብ", "ቅዳሜ", "እሁድ"]


def schedule_due(sched, now=None):
    now = now or datetime.now()
    if not sched.get("enabled"):
        return False
    if now.hour < int(sched.get("hour", 13)):
        return False
    if sched.get("freq") == "weekly" and now.weekday() != int(sched.get("weekday", 6)):
        return False
    last = datetime.fromtimestamp(sched.get("last_run", 0))
    return last.date() < now.date()


class Scheduler(threading.Thread):
    def __init__(self, cfg, run_scan, log):
        super().__init__(daemon=True)
        self.cfg, self.run_scan, self.log = cfg, run_scan, log
        self.stop_event = threading.Event()

    def run(self):
        while not self.stop_event.wait(60):
            sched = self.cfg.get("schedule", {})
            if schedule_due(sched) and is_pro(self.cfg):
                sched["last_run"] = time.time()
                save_config(self.cfg)
                self.log("[⏰] የተያዘለት ፍተሻ ተጀመረ።")
                self.run_scan()


# =====================================================================
#  ከኮምፒውተሩ ጋር አብሮ መነሳት
# =====================================================================
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_NAME = "BeleteAntivirus"
LINUX_AUTOSTART = os.path.join(HOME, ".config", "autostart", "belete-antivirus.desktop")


def _launch_command():
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --minimized'
    exe = sys.executable
    if IS_WIN and exe.lower().endswith("python.exe"):
        exe = exe[:-10] + "pythonw.exe"
    return f'"{exe}" "{os.path.abspath(__file__)}" --minimized'


def startup_enabled():
    if IS_WIN:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
                winreg.QueryValueEx(k, APP_NAME)
                return True
        except OSError:
            return False
    return os.path.exists(LINUX_AUTOSTART)


def set_startup(enable):
    if IS_WIN:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if enable:
                winreg.SetValueEx(k, APP_NAME, 0, winreg.REG_SZ, _launch_command())
            else:
                try:
                    winreg.DeleteValue(k, APP_NAME)
                except OSError:
                    pass
    elif sys.platform.startswith("linux"):
        if enable:
            os.makedirs(os.path.dirname(LINUX_AUTOSTART), exist_ok=True)
            with open(LINUX_AUTOSTART, "w") as f:
                f.write(f"[Desktop Entry]\nType=Application\nName=Belete Antivirus\n"
                        f"Exec={_launch_command()}\n")
        elif os.path.exists(LINUX_AUTOSTART):
            os.remove(LINUX_AUTOSTART)
    else:
        raise OSError("ይህ ስርዓት ገና አይደገፍም")


def resource(name):
    """ከ .exe (PyInstaller) ወይም ከ script folder ውስጥ ፋይል ያገኛል።"""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


SINGLE_PORT = 47613


def claim_single_instance(wait=0.0):
    """
    ፕሮግራሙ ሁለት ጊዜ እንዳይከፈት። አስቀድሞ ከተከፈተ መስኮቱን እንዲያሳይ ነግሮ None ይመልሳል።
    ካልተከፈተ የሚያዳምጥ socket ይመልሳል። wait>0 ሲሆን (ቋንቋ ሲቀየር) የቀድሞው እስኪዘጋ ይጠብቃል።
    """
    import socket
    deadline = time.time() + wait
    while True:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if IS_WIN and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        try:
            srv.bind(("127.0.0.1", SINGLE_PORT))
            srv.listen(2)
            return srv
        except OSError:
            srv.close()
            if time.time() < deadline:
                time.sleep(0.25)
                continue
        try:
            with socket.create_connection(("127.0.0.1", SINGLE_PORT), timeout=2) as c:
                c.sendall(b"show")
        except OSError:
            pass
        return None


def _open_path(path):
    if IS_WIN:
        os.startfile(path)  # noqa
    elif sys.platform == "darwin":
        os.system(f'open "{path}"')
    else:
        os.system(f'xdg-open "{path}"')


# =====================================================================
#  GUI
# =====================================================================
GREEN, GREEN_DARK, RED, AMBER = "#1f6f43", "#0f2a1c", "#b3261e", "#b26a00"
BG, CARD, MUTED = "#f4f7f5", "#ffffff", "#4a5a51"


TR_EN = {  # አማርኛ -> English (ለቋንቋ መቀየሪያ)
'ሰኞ': 'Monday', 'ነፃ': 'Free', 'ሙሉ': 'Full', 'በ ': 'in ', 'ቀን': 'day', 'ብጁ': 'Custom', ')።': ').',
'ውጣ': 'Exit', 'ዝግጁ': 'Ready', 'ጥበቃ': 'protection', ' ብር': ' birr', 'ሐሙስ': 'Thursday', 'ፋይል': 'File',
'ወደ ': 'to ', 'ቅዳሜ': 'Saturday', 'አብራ': 'Turn on', 'አዲስ': 'New', 'እሁድ': 'Sunday', 'ፈጣን': 'Quick',
'ቆሟል': 'stopped', 'ዓርብ': 'Friday', 'ረቡዕ': 'Wednesday', ' ኮፒ': ' copy', '6 ወር': '6 months',
'ጠፍቷል': 'Off', 'አይነት': 'Type', 'ማጥፋት': 'Delete', 'ቫይረስ': 'Threat', 'በየቀኑ': 'Daily', '1 ወር': '1 month',
'ማክሰኞ': 'Tuesday', '🏠 ዋና': '🏠 Home', '⟳ አድስ': '⟳ Refresh', 'ተሳክቷል': 'succeeded', '↩ መልስ': '↩ Restore',
'1 ዓመት': '1 year', 'ለመሞከር': 'Try it out', 'የተቀየረ': 'Changed', ' ሰከንድ': ' s', 'ቫይረሶች': 'Threats',
'➕ ጨምር': '➕ Add', '⏹ አቁም': '⏹ Stop', 'ተጠናቋል': 'finished', '📜 ታሪክ': '📜 History', ' ነቅቷል': ' active',
'አስቀምጥ': 'Save', 'የተፈተሹ': 'Scanned', ') ነው።': ').', '🔒 ማቆያ': '🔒 Quarantine', '💳 ክፈል': '💳 Pay',
'ጠፍቷል።': 'off.', '🔍 ፍተሻ': '🔍 Scan', '🔌 ፍላሽ': '🔌 USB', '✖ አጥፋ': '✖ Delete', '⚡ ፈጣን': '⚡ Quick',
'ዒላማ: ': 'Target: ', ' ይላኩ።': ' send.', 'አጠራጣሪ': 'Suspicious', '🔑 አግብር': '🔑 Activate', ' ፋይል: ': ' file: ',
'ተመልሷል:': 'Restored:', 'ጠፍቷል ✗': 'Off ✗', 'ጠቅላላ: ': 'Total: ', ' ቫይረሶች': ' threats', 'ጊዜ (ሰ)': 'Time (s)',
'በርቷል ✓': 'On ✓', '፣ እስከ ': ', until ', 'ነፃ ስሪት': 'Free', 'በየሳምንቱ': 'Weekly', 'አልተጫነም': 'not installed',
'⚙ ቅንብሮች': '⚙ Settings', ' የተሰኩ: ': ' Connected: ', ' ፋይሎች  ': ' files  ', '➖ አስወግድ': '➖ Remove',
'ተጠናቋል ✓': 'Finished ✓', '፣ ለዘላለም': ', lifetime', 'ፋይል መመለስ': 'Restore file', 'የክፍያ ገጽ:': 'Payment page:',
'አልተጠናቀቀም': 'not completed', 'አዲስ ስሪት ': 'New version ', ' ፋይሎች · ': ' files · ', 'ተስተካክሏል።': 'Done.',
'✈ ቴሌግራም ': '✈ Telegram ', '💻 ሙሉ ፍተሻ': '💻 Full scan', ' ቫይረሶች · ': ' threats · ', 'የነበረበት ቦታ': 'Original location',
'⚡ ፈጣን ፍተሻ': '⚡ Quick scan', 'በወር 50 ብር': '50 birr a month', '🔌 USB ጥበቃ': '🔌 USB protection',
'[🔌] ፍላሽ: ': '[🔌] USB drive: ', ' ተጀምሯል · ': ' started · ', '📄 ፋይል ምረጥ': '📄 Choose file',
' አጠራጣሪ · ': ' suspicious · ', '🎉 አዲስ ስሪት ': '🎉 New version ', '🔄 አሁን አዘምን': '🔄 Update now',
'ገና አልተዘመነም': 'not updated yet', ' ሰከንድ ውስጥ ': ' seconds ', 'PRO · እስከ ': 'PRO · until ',
'✖ ሁሉንም አጥፋ': '✖ Delete all', 'አዲስ ስሪት አለ': 'New version available', 'ሰዓት (0-23):': 'Hour (0-23):',
'      ንጹህ ✓': '      clean ✓', 'rules የሉም (': 'no rules (', 'በቀን 1 ጊዜ · ': 'Daily · ',
'\n\nአሁን ላውርድ?': '\n\nDownload it now?', 'የመጨረሻ ፍተሻ: ': 'Last scan: ', '።\nእናመሰግናለን!': '.\nThank you!',
' ፍተሻ ተጀመረ: ': ' scan started: ', '[+] ተመልሷል: ': '[+] Restored: ', '። እናመሰግናለን!': '. Thank you!',
'rules ስህተት: ': 'rules error: ', '📁 Folder ምረጥ': '📁 Choose folder', '⏰ የተያዘለት ፍተሻ': '⏰ Scheduled scan',
'📊 የቫይረስ ዝርዝር': '📊 Threat database', '🔒 Pro ያስፈልጋል': '🔒 Requires Pro', '  [!] ቫይረስ: ': '  [!] Threat: ',
'🐞 የስህተት መዝገብ': '🐞 Error log', ') እየተጠቀሙ ነው።': ').', ')። እባክዎ ያድሱ።': '). Please renew.',
'Auth-Key ያስገቡ': 'Enter Auth-Key', ' በማቆያ ውስጥ የለም': ' is not in quarantine', '  [?] አጠራጣሪ: ': '  [?] Suspicious: ',
'🔄 አዲስ ስሪት ፈልግ': '🔄 Check for updates', ' ፋይሎች ተገኝተዋል።': ' files found.', 'የቅርብ ጊዜ ክስተቶች': 'Recent activity',
'\n      አይነት: ': '\n      Type: ', 'License አልገባም': 'No license entered', 'በየ 6 ሰዓቱ ✓ · ': 'Every 6 hours ✓ · ',
'✅ ክፍያው ተሳክቷል! ': '✅ Payment successful! ', 'የቅርብ ጊዜው ስሪት (': 'the latest version (',
'\n      ምክንያት: ': '\n      Reason: ', '✅ ክፍያዎ ተሳክቷል!\n': '✅ Your payment was successful!\n',
' (ምንም ጉዳት የለውም)': ' (harmless)', 'Auth-Key ተቀምጧል።': 'Auth-Key saved.', 'ምንም ፍላሽ አልተሰካም።': 'No USB drive connected.',
'ምንም ፍላሽ አልተገኘም።': 'No USB drive found.', '🛡 ኮምፒውተርዎ ተጠብቋል': '🛡 Your computer is protected',
'⚡ Real-time ጥበቃ': '⚡ Real-time protection', '🔄 አውቶማቲክ update': '🔄 Automatic updates',
'🛡 Ransomware ጠባቂ': '🛡 Ransomware guard', 'የሙከራ ፋይል ተፈጥሯል: ': 'Test file created: ',
' rule ፋይሎች ተጭነዋል': ' rule files loaded', ' ፋይሎች በቋሚነት ይጥፉ?': ' files permanently?',
'የተያዘለት ፍተሻ (Pro)': 'Scheduled scan (Pro)', 'የሚፈተሸውን ፋይል ይምረጡ': 'Choose a file to scan',
'ምንም ችግር አልተገኘም ✓': 'No problems found ✓', 'ለማቆም Ctrl+C ይጫኑ።': 'Press Ctrl+C to stop.',
'✓ የቅርብ ጊዜውን ስሪት (': '✓ You are using the latest version (', 'የወጥመድ ፋይል ተነክቷል: ': 'A trap file was touched: ',
'[i] USB ጥበቃ ጠፍቷል።': '[i] USB protection off.', 'ይህ ስርዓት ገና አይደገፍም': 'This system is not supported yet',
'ዝማኔ መፈለግ አልተቻለም: ': 'Could not check for updates: ', '[-] መመለስ አልተቻለም: ': '[-] Could not restore: ',
'    ውጤት: ንጹህ ነው ✓': '    Result: clean ✓', 'ፋይሎችን በመቁጠር ላይ...': 'Counting files...',
' ወጥቷል! (አሁን ያለዎት ': ' is out! (you have ', '[+] USB ጥበቃ በርቷል።': '[+] USB protection on.',
'ሌላ ፍተሻ በሂደት ላይ ነው።': 'Another scan is running.', '[+] Update ተሳክቷል: ': '[+] Update succeeded: ',
' ፋይሎች በቋሚነት ጠፍተዋል።': ' files permanently deleted.', 'License ጊዜው አልፏል (': 'License expired (',
'ምርጥ ዋጋ · በወር 42 ብር': 'Best value · 42 birr a month', '  ·  ለማውረድ እዚህ ይጫኑ': '  ·  click here to download',
'yara-python አልተጫነም': 'yara-python not installed', '[i] አብሮ መነሳቱ ጠፍቷል።': '[i] Start with Windows turned off.',
'💻 ሙሉ (Home folder)': '💻 Full (Home folder)', 'ምንም ስህተት አልተመዘገበም ✓': 'No errors recorded ✓',
'      ማዛወር አልተቻለም: ': '      Could not move: ', 'ክፍያውን መጀመር አልተቻለም: ': 'Could not start the payment: ',
' ከፍለው ደረሰኙን በቴሌግራም ': ', then send the receipt on Telegram to ', '[-] Update አልተሳካም: ': '[-] Update failed: ',
'ኮምፒውተሩ ሲከፈት አብሮ ይነሳ': 'Start with Windows', '  [+] የተደበቀ ተገልጧል: ': '  [+] Unhidden: ',
'[+] Auth-Key ተቀምጧል።': '[+] Auth-Key saved.', ' ፋይሎች በድንገት ተቀይረዋል።': ' files changed suddenly.',
'የሚፈተሸውን folder ይምረጡ': 'Choose a folder to scan', 'Real-time ጥበቃ ጠፍቷል።': 'Real-time protection is off.',
'[⏰] የተያዘለት ፍተሻ ተጀመረ።': '[⏰] Scheduled scan started.', 'ያልታወቀ የ license አይነት': 'Unknown license type',
' (አልተነካም፤ እርስዎ ይወስኑ)': ' (left in place; your decision)', 'የክፍያ ገጽ በማዘጋጀት ላይ...': 'Preparing payment page...',
'Ransomware ጠባቂ (Pro)': 'Ransomware guard (Pro)', 'Belete Antivirus ክፈት': 'Open Belete Antivirus',
')። ፕሮግራሙ መስራቱን ይቀጥላል።': '). The program keeps running.', '[-] የውስጥ ስህተት ተመዝግቧል (': '[-] Internal error logged (',
' አዲስ signatures (ጠቅላላ ': ' new signatures (total ', '  [!] አጠራጣሪ shortcut: ': '  [!] Suspicious shortcut: ',
' · Ransomware ጠባቂ በርቷል': ' · Ransomware guard on', '[i] ስልክ ቁጥሩ ኮፒ ተደርጓል: ': '[i] Phone number copied: ',
'ስልክ ቁጥር (አማራጭ፣ ለደረሰኝ):': 'Phone number (optional, for the receipt):', '[i] Real-time ጥበቃ ጠፍቷል።': '[i] Real-time protection off.',
'Real-time የሚጠበቁ folders': 'Folders watched in real time', '      ወደ ማቆያ ተዛውሯል (ID ': '      Moved to quarantine (ID ',
'[+] Real-time ጥበቃ በርቷል: ': '[+] Real-time protection on: ', '⬇ ያለ ኢንተርኔት update (ፋይል)': '⬇ Offline update (file)',
'አዲስ ፋይል ሲገባ ወዲያውኑ ይፈተሻል።': 'New files are scanned the moment they arrive.', 'ሌላ አማራጭ: በቀጥታ በ telebirr': 'Other option: pay directly with telebirr',
'⚠ ኮምፒውተርዎ ሙሉ በሙሉ አልተጠበቀም': '⚠ Your computer is not fully protected', '  [-] ፍላሹን ማንበብ አልተቻለም: ': '  [-] Could not read the USB drive: ',
'ቫይረስ ሲገኝ በራሱ ወደ ማቆያ አዛውር': 'Move threats to quarantine automatically', 'Belete Antivirus · ተጠብቋል': 'Belete Antivirus · Protected',
'[+] ኮምፒውተሩ ሲከፈት አብሮ ይነሳል።': '[+] Will start with Windows.', ' signatures ተጨምረዋል (ጠቅላላ ': ' signatures added (total ',
'[-] ከሰርቨሩ update አልተሳካም: ': '[-] Update from server failed: ', 'የ 7 ቀን ነፃ ሙከራ በቴሌግራም ይጠይቁ።': 'Ask on Telegram for a free 7-day trial.',
' የቫይረስ signatures · በማቆያ: ': ' threat signatures · in quarantine: ', '  [!] Shortcut virus ፋይል: ': '  [!] Shortcut virus file: ',
'የውሸት ወይም የተበላሸ license key': 'Fake or damaged license key', '[-] ክፍያው አልተሳካም ወይም ተሰርዟል።': '[-] The payment failed or was cancelled.',
'    ውጤት: ቫይረስ ተገኝቶ ተወግዷል ✗': '    Result: threats found and removed ✗', '[-] Startup ማስተካከል አልተቻለም: ': '[-] Could not change startup: ',
'Signature ፋይል (CSV/TXT/ZIP)': 'Signature file (CSV/TXT/ZIP)', 'የማይፈተሹ folders (exclusions)': 'Excluded folders',
'⚠ የ Ransomware ጥቃት ሊሆን ይችላል!': '⚠ Possible ransomware attack!', 'የ license key ቅርጸቱ ትክክል አይደለም': 'Invalid license key format',
' ይላኩ፤ የሚደርስዎትን key ከታች ይለጥፉ። ': '; paste the key you receive below. ',
' ሰዓት ውስጥ)። Pro በየ 6 ሰዓቱ ያዘምናል።': ' hours). Pro updates every 6 hours.',
' signatures ከፋይል ተጨምረዋል (ጠቅላላ ': ' signatures added from file (total ', '[i] ቅርብ ጊዜ ተዘምኗል፤ ትንሽ ቆይተው ይሞክሩ።': '[i] Updated recently; try again a little later.',
'የ Chapa ክፍያ ገጽ በ browser ተከፍቷል (': 'The Chapa payment page opened in your browser (',
' የ shortcut virus ችግሮች ተስተካክለዋል።': ' shortcut-virus problems fixed.', 'የሰርቨር አድራሻ (BELETE_SERVER) አልተሞላም': 'Server address (BELETE_SERVER) is not set',
'ገና ምንም ፍተሻ አልተደረገም። ፈጣን ፍተሻ ይሞክሩ።': 'No scan yet. Try a quick scan.', '[-] Real-time: የሚጠበቅ folder አልተገኘም።': '[-] Real-time: no folder to watch.',
'[*] ከ Belete ሰርቨር update በማውረድ ላይ...': '[*] Downloading update from the Belete server...', 'ለምሳሌ የ programming ወይም የጨዋታ folders።': 'For example, programming or game folders.',
'የኦንላይን ክፍያ ገና አልተዘጋጀም።\nበ telebirr ወደ ': 'Online payment is not set up yet.\nSend with telebirr to ',
'[*] አዳዲስ የቫይረስ signatures በማውረድ ላይ...': '[*] Downloading new threat signatures...', 'የ license public key በፕሮግራሙ ውስጥ አልተሞላም': 'The license public key is not set in the program',
'ነፃ Auth-Key ከ https://auth.abuse.ch ያግኙ:': 'Get a free Auth-Key from https://auth.abuse.ch:',
'ጥልቅ ፍተሻ (cache ሳይጠቀም ሁሉንም ፋይሎች እንደገና ይፈትሻል)': 'Deep scan (rescan every file, ignoring the cache)',
'የተያዙ ፋይሎች ተመስጥረው ተቀምጠዋል፤ ሊከፈቱም ሆነ ሊሰሩ አይችሉም።': 'Quarantined files are stored encrypted; they cannot be opened or run.',
'[i] ነፃ ስሪት የቫይረስ ዝርዝሩን በቀን አንድ ጊዜ ያዘምናል (ቀጣዩ በ ': '[i] The free version updates the threat list once a day (next in ',
"[🔒] ይህ የ Pro ባህሪ ነው። ለማግኘት '⭐ Pro' የሚለውን ገጽ ይክፈቱ።": "[🔒] This is a Pro feature. Open the '⭐ Pro' page to get it.",
'ጥበቃው ከበስተጀርባ ይቀጥላል።\nለመክፈት ከሰዓቱ አጠገብ ያለውን 🛡 ምልክት ይጫኑ።': 'Protection keeps running in the background.\nClick the 🛡 icon by the clock to open it.',
'የ license key ርዝመቱ ትክክል አይደለም (ሙሉውን ኮፒ ማድረግዎን ያረጋግጡ)': 'License key length is wrong (make sure you copied all of it)',
"[i] አውቶማቲክ update እንዲሰራ በ '⚙ ቅንብሮች' ውስጥ Auth-Key ያስገቡ።": "[i] Enter an Auth-Key in '⚙ Settings' to enable automatic updates.",
"ጥበቃው ከበስተጀርባ እንዲቀጥል ፕሮግራሙን ልቀንሰው?\n('No' ከመረጡ ሙሉ በሙሉ ይዘጋል)": "Minimize so protection keeps running in the background?\n(Choose 'No' to exit completely)",
')። በ telebirr፣ CBE Birr ወይም ካርድ ይክፈሉ፤ ሲጨርሱ Pro እዚህ በራሱ ይነቃል።': '). Pay with telebirr, CBE Birr or a card; Pro turns on here automatically when you finish.',
"tkinter አልተገኘም። Python ከ python.org ሲጭኑ 'tcl/tk' መመረጡን ያረጋግጡ።": "tkinter not found. When installing Python from python.org, make sure 'tcl/tk' is selected.",
'\n\nወዲያውኑ: ኢንተርኔት ያቋርጡ፣ ያልታወቁ ፕሮግራሞችን ይዝጉ፣ ኮምፒውተሩን አጥፍተው ባለሙያ ያማክሩ።': '\n\nRight now: disconnect from the internet, close unknown programs, shut down the computer and get expert help.',
'እርግጠኛ ነዎት? ፋይሉ ቫይረስ ከሆነ ኮምፒውተርዎን ሊጎዳ ይችላል።\nየተመለሰው ፋይል ወደፊት አይፈተሽም።': 'Are you sure? If the file is malicious it can harm your computer.\nThe restored file will not be scanned again.',
'[-] Update አልተቻለም: Auth-Key አልገባም። ከ https://auth.abuse.ch በነፃ ያግኙ፣ ከዚያ ቅንብሮች ውስጥ ያስገቡት።': '[-] Update not possible: no Auth-Key. Get one free from https://auth.abuse.ch and enter it in Settings.',
'ክፍያው በ Chapa ነው (telebirr፣ CBE Birr፣ M-Pesa፣ ባንክ፣ ካርድ)። ከከፈሉ በኋላ ምንም ኮፒ ማድረግ አያስፈልግም፤ Pro በራሱ ይነቃል።': 'Payment is through Chapa (telebirr, CBE Birr, M-Pesa, bank, card). No copying needed afterwards; Pro turns on by itself.',
'Ransomware ጠባቂ · USB ፍላሽ ጥበቃ · በየ 6 ሰዓቱ አውቶማቲክ update · የተያዘለት ፍተሻ · አንድ license በኮምፒውተርም በስልክም ይሰራል': 'Ransomware guard · USB protection · updates every 6 hours · scheduled scans · one license for computer and phone',
    'ዋና': 'Home', 'ማቆያ': 'Quarantine', 'ታሪክ': 'History', 'ፍተሻ': 'Scan', 'ቅንብሮች': 'Settings',
    'USB ጥበቃ': 'USB protection', 'የቫይረስ ዝርዝር': 'Threat database', 'የተያዘለት ፍተሻ': 'Scheduled scan',
    '🛡 ጥበቃውን አብራ': '🛡 Turn protection on', '⭐ PRO · እስከ ': '⭐ PRO · until ',
    'Real-time ጥበቃ': 'Real-time protection', 'ኮምፒውተርዎ ተጠብቋል': 'Your computer is protected',
    'አውቶማቲክ update': 'Automatic updates', 'Ransomware ጠባቂ': 'Ransomware guard',
    'Real-time ጥበቃ በርቷል · ': 'Real-time protection on · ', 'ነፃ ስሪት · ወደ Pro ይቀይሩ ›': 'Free · Upgrade to Pro ›',
    'ፈጣን ፍተሻ አደገኛ ቦታዎችን ብቻ ይመለከታል፤ ሙሉ ፍተሻ ሁሉንም ፋይሎች ይፈትሻል።': 'A quick scan checks only risky places; a full scan checks every file.',
    'ኮዱ': 'Code',
    'ስልክ ቁጥሩ': 'Phone number',
    '✅ ከፍያለሁ': "✅ I've paid",
    '📋 ኮዱን ኮፒ': '📋 Copy code',
    'የእርስዎ ኮድ:': 'Your code:',
    ' ኮፒ ተደርጓል: ': ' copied: ',
    '1. የመረጡትን ዋጋ በ telebirr ወደ ': '1. Send the price you chose with telebirr to ',
    '📲 በ telebirr ይክፈሉ · Pro በራሱ ይነቃል': '📲 Pay with telebirr · Pro turns on by itself',
    ' ይላኩ።\n2. ደረሰኙን (screenshot) እና ከታች ያለውን ኮድ በቴሌግራም ': '.\n2. Send the receipt (screenshot) and the code below on Telegram to ',
    ' ይላኩ።\n3. "✅ ከፍያለሁ" ይጫኑ። ክፍያው ሲረጋገጥ Pro እዚህ በራሱ ይነቃል። ': '.\n3. Click "✅ I\'ve paid". Once the payment is confirmed, Pro turns on here by itself. ',
    '⏳ ክፍያዎን በመጠበቅ ላይ... ሲረጋገጥ Pro በራሱ ይነቃል (ፕሮግራሙን መዝጋት ይችላሉ)።': '⏳ Waiting for your payment... Pro turns on by itself once confirmed (you can close the program).',
    'ለጊዜው በ telebirr ይክፈሉ፤ ከታች ያሉትን 3 ደረጃዎች ይከተሉ። Pro በራሱ ይነቃል።': 'For now, pay with telebirr: follow the 3 steps below. Pro turns on by itself.',
    'ኮምፒውተርዎን በየሰከንዱ እንጠብቃለን': 'Protecting your computer every second',
    'የቫይረስ ዝርዝር በመጫን ላይ...': 'Loading the virus database...',
    'የቫይረስ ፊርማዎች ተጭነዋል': 'virus signatures loaded',
    'የመከላከያ ክፍሎችን በማዘጋጀት ላይ...': 'Preparing protection components...',
    'የእውነተኛ ጊዜ ጥበቃ በማስጀመር ላይ...': 'Starting real-time protection...',
    'ዝግጁ ✓ ኮምፒውተርዎ ተጠብቋል': 'Ready ✓ Your computer is protected',
    'ስጋት ተገኝቶ ተወግዷል': 'Threats found and removed',
    'ቫይረሶች ተገኝተው ወደ ማቆያ ተዛውረዋል': 'threats found and moved to quarantine',
    'ፍተሻው ተጠናቋል': 'Scan complete',
    'አጠራጣሪ ፋይሎች ተገኝተዋል፤ እርስዎ ይወስኑ': 'suspicious files found; you decide',
    'ኮምፒውተርዎ ንጹህ ነው': 'Your computer is clean',
    'ምንም ስጋት አልተገኘም': 'No threats found',
    'ፍተሻው ቆሟል': 'Scan stopped',
    'ፋይሎች ተፈትሸዋል': 'files scanned',
    'ጊዜ': 'time',
    '🔒 ማቆያን ክፈት': '🔒 Open quarantine',
    '📜 ዝርዝሩን እይ': '📜 View details',
    'እሺ': 'OK',
    'ዝማኔዎች': 'Updates',
    'የፕሮግራሙና የቫይረስ ዝርዝሩ ዝማኔዎች': 'Program and virus database updates',
    '💬 እገዛ': '💬 Help',
    '⚡ ስማርት ፍተሻ': '⚡ Smart Scan',
    '🔄 አዘምን': '🔄 Update',
    'ቆሻሻ ፋይል ማጽጃ': 'Junk Cleaner',
    'የፕሮግራም ዝማኔ': 'App update',
    'Belete Antivirus ፕሮግራም': 'Belete Antivirus app',
    '⬇ አሁን አዘምን': '⬇ Update now',
    '🔄 ዝማኔ ፈልግ': '🔄 Check for updates',
    'የቫይረስ ዝርዝር (Database)': 'Virus database',
    '🔄 ዝርዝሩን አሁን አዘምን': '🔄 Update database now',
    'አዲስ ስሪት ሲወጣ ራሱ አውርዶ ይጫን (ፍተሻ በሌለበት ጊዜ)': 'Install new versions automatically (when no scan is running)',
    'ገና': 'never',
    'አሁን': 'just now',
    'ደቂቃ በፊት': 'min ago',
    'ሰዓት በፊት': 'h ago',
    'ቀን በፊት': 'days ago',
    'ከ ': '',
    'አዲስ ስሪት': 'New version',
    'አሁን ያለዎት': 'Current',
    'አዲሱ': 'New',
    '✓ የቅርብ ጊዜው ስሪት': '✓ Latest version',
    'ለመጨረሻ ጊዜ የተፈለገው': 'Last checked',
    '⚠ ዝርዝሩ ያረጀ ነው፤ ያዘምኑ': '⚠ Database is out of date — update it',
    '✓ ወቅታዊ ነው': '✓ Up to date',
    'Pro: በየ 6 ሰዓቱ ይዘምናል': 'Pro: updates every 6 hours',
    'ነፃ: በቀን 1 ጊዜ ይዘምናል · Pro በየ 6 ሰዓቱ': 'Free: updates once a day · Pro every 6 hours',
    'የቫይረስ ፊርማዎች': 'virus signatures',
    'የተዘመነው': 'updated',
    'ዝማኔ መፈለግ አልተቻለም': 'Could not check for updates',
    'ወጥቷል! (አሁን ያለዎት': 'is out! (you have',
    'አሁን ላዘምን? (ራሱ አውርዶ ይጭናል፣ ከዚያ እንደገና ይከፈታል)': 'Update now? (downloads and installs itself, then reopens)',
    ' ላዘምን? ፕሮግራሙ ለአጭር ጊዜ ተዘግቶ ይከፈታል።': '? The app will close briefly and reopen.',
    'ወደ ስሪት': 'Update to version',
    '⬇ በማውረድ ላይ...': '⬇ Downloading...',
    '⚙ በመጫን ላይ... ፕሮግራሙ ራሱ እንደገና ይከፈታል': '⚙ Installing... the app will reopen by itself',
    'መጫን አልተቻለም': 'Install failed',
    'ራሱ ማውረድ አልተቻለም': 'Automatic download failed',
    'ከድረ-ገጹ በ browser ላውርድ?': 'Download it from the website in your browser?',
    'ወጥቷል': 'is out',
    'Real-time ጥበቃ ጠፍቷል': 'Real-time protection is off',
    'የቫይረስ ዝርዝሩ ያረጀ ነው': 'Virus database is out of date',
    'አዘምን': 'Update',
    'ከ7 ቀን በላይ ፍተሻ አልተደረገም': 'No scan in over 7 days',
    'ፈትሽ': 'Scan',
    'ፋይሎች በማቆያ ውስጥ አሉ': 'files in quarantine',
    'እይ': 'View',
    'Pro በ': 'Pro ends in',
    'ቀን ውስጥ ያልቃል': 'days',
    'አድስ': 'Renew',
    '🔔 ማሳወቂያዎች': '🔔 Notifications',
    '✓ ሁሉም ነገር ደህና ነው። ምንም ማሳወቂያ የለም።': '✓ All good. No notifications.',
    'Belete · ቆሻሻ ፋይል ማጽጃ': 'Belete · Junk Cleaner',
    'በመፈለግ ላይ...': 'Analyzing...',
    'ጊዜያዊ ፋይሎች (Temp)': 'Temporary files',
    'የ Windows ጊዜያዊ ፋይሎች': 'Windows temporary files',
    'የ browser cache (Chrome, Edge, Brave, Opera)': 'Browser cache (Chrome, Edge, Brave, Opera)',
    'የስህተት ሪፖርቶች (Error reports)': 'Error reports',
    'የምስል ቅድመ-እይታ cache (Thumbnails)': 'Thumbnail cache',
    'ሪሳይክል ቢን (Recycle Bin)': 'Recycle Bin',
    'ፋይሎችዎ (ሰነድ፣ ፎቶ፣ ቪዲዮ) አይነኩም። ጊዜያዊ እና የ cache ፋይሎች ብቻ ይጸዳሉ።': 'Your documents, photos and videos are never touched. Only temporary and cache files are removed.',
    '🧹 አሁን አጽዳ': '🧹 Clean now',
    'ዝጋ': 'Close',
    'በማጽዳት ላይ...': 'Cleaning...',
    'ማጽዳት ይቻላል': 'can be cleaned',
    'ተጸድቷል! ኮምፒውተርዎ ቀሏል': 'cleaned! Your PC is lighter',
    'ቆሻሻ ፋይል ማጽጃ:': 'Junk cleaner:',
    'ተጸድቷል።': 'cleaned.',
    'ያረጀ': 'outdated',
    'የጸዳው': 'Cleaned',
    'ቦታ ያስለቅቁ ›': 'Free up space ›',
    'ወቅታዊ': 'up to date',
    'አለ · አዘምን': 'available · update',
    'ፋይሎች': 'files',
    '⬇ አዲስ ስሪት': '⬇ New version',
    '🟢 ተጠብቀዋል': '🟢 Protected',
    '🔴 ጥበቃ ጠፍቷል': '🔴 Protection off',
    'Belete Antivirus · አዲስ ስሪት': 'Belete Antivirus · New version',
    'Belete Antivirus · ጥበቃ ጠፍቷል': 'Belete Antivirus · Protection off',
    '⬇ ዝማኔ እየጠበቀ ነው': '⬇ UPDATE WAITING',
    'ተጠብቀዋል · አዲስ ስሪት አለ': 'Protected · update available',
    'ወጥቷል። ለተሻለ ጥበቃ አሁን ያዘምኑ (1 ደቂቃ አይፈጅም)።': 'is out. Update now for better protection (takes under a minute).',
    '⚠ ትኩረት ያስፈልጋል': '⚠ ATTENTION NEEDED',
    'አዳዲስ ቫይረሶችን ለመለየት ዝርዝሩን ያዘምኑ': 'Update the database to catch the newest threats',
    '● ሁሉም ጥበቃዎች በርተዋል': '● ALL PROTECTION ON',
    '⚠ አደጋ ላይ ነዎት': '⚠ AT RISK',
    'ኮምፒውተርዎ አልተጠበቀም': 'Your computer is not protected',
    'Real-time ጥበቃ ጠፍቷል። ቫይረሶች ሳይታዩ ሊገቡ ይችላሉ።': 'Real-time protection is off. Threats can slip in unnoticed.',
    '⬇ አዲሱን ስሪት ጫን': '⬇ Install the new version',
}


ERROR_LOG = os.path.join(APP_DIR, "error.log")


def log_error(where, exc_type=None, exc=None, tb=None):
    """ያልተጠበቀ ስህተት ሲፈጠር ወደ error.log ይጽፋል (ፕሮግራሙ ዝም ብሎ እንዳይጠፋ)።"""
    import traceback
    try:
        os.makedirs(APP_DIR, exist_ok=True)
        if exc_type is None:
            exc_type, exc, tb = sys.exc_info()
        with open(ERROR_LOG, "a", encoding="utf-8") as f:
            f.write(f"\n===== {datetime.now():%Y-%m-%d %H:%M:%S} · v{VERSION} · {where} =====\n")
            f.write("".join(traceback.format_exception(exc_type, exc, tb)))
    except Exception:
        pass


def install_crash_handlers():
    # በ .exe (windowed) ውስጥ stdout/stderr የሉም፤ print() ፕሮግራሙን እንዳያቋርጥ
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    try:  # ከባድ ብልሽት (crash) እንኳን ቢከሰት መዝገብ እንዲኖር
        import faulthandler
        os.makedirs(APP_DIR, exist_ok=True)
        install_crash_handlers.fh = open(os.path.join(APP_DIR, "crash.log"), "a")
        faulthandler.enable(install_crash_handlers.fh)
    except Exception:
        pass
    sys.excepthook = lambda t, e, tb: log_error("main", t, e, tb)
    threading.excepthook = lambda a: log_error(
        f"thread {getattr(a.thread, 'name', '?')}", a.exc_type, a.exc_value, a.exc_traceback)


def run_gui():
    install_crash_handlers()
    import tkinter as tk
    import webbrowser
    from tkinter import filedialog, messagebox, scrolledtext, ttk

    relaunch = "--relaunch" in sys.argv
    single = claim_single_instance(wait=15.0 if relaunch else 0.0)
    if single is None:
        return  # አስቀድሞ ተከፍቷል፤ ያለው መስኮት ይታያል
    cfg = load_config()
    events = queue.Queue()

    def listen_single():
        while True:
            try:
                conn, _ = single.accept()
                with conn:
                    if conn.recv(16) == b"show":
                        events.put(("show",))
            except OSError:
                return
    threading.Thread(target=listen_single, daemon=True).start()
    LANG = cfg.get("lang", "am") if cfg.get("lang") in ("am", "en") else "am"
    _ETH = re.compile(r"[ሀ-፿]")
    _TRS = sorted(TR_EN.items(), key=lambda kv: -len(kv[0]))

    def tr(s):
        """እንግሊዝኛ ሲመረጥ የአማርኛ ጽሁፎችን ይተረጉማል።"""
        if LANG != "en" or not isinstance(s, str) or not _ETH.search(s):
            return s
        for a, b in _TRS:
            if a in s:
                s = s.replace(a, b)
        return s

    if LANG == "en":  # ሁሉም የመስኮት ጽሁፎች በራሳቸው እንዲተረጎሙ
        _bw_init = tk.BaseWidget.__init__

        def _init(self, *args, **kwargs):  # የ tkinter ስሪት ቢቀየርም እንዲሰራ
            args = [dict(a, text=tr(a["text"])) if isinstance(a, dict) and "text" in a else a
                    for a in args]
            for k, v in list(kwargs.items()):
                if isinstance(v, dict) and "text" in v:
                    kwargs[k] = dict(v, text=tr(v["text"]))
            _bw_init(self, *args, **kwargs)
        tk.BaseWidget.__init__ = _init
        _conf = tk.Misc.configure

        def _configure(self, cnf=None, **kw):
            if "text" in kw:
                kw["text"] = tr(kw["text"])
            return _conf(self, cnf, **kw)
        tk.Misc.configure = tk.Misc.config = _configure
        _head = ttk.Treeview.heading

        def _heading(self, column, option=None, **kw):
            if "text" in kw:
                kw["text"] = tr(kw["text"])
            return _head(self, column, option, **kw)
        ttk.Treeview.heading = _heading
        _ins = tk.Text.insert
        tk.Text.insert = lambda self, index, chars, *a: _ins(self, index, tr(chars), *a)
        for _n in ("showinfo", "showwarning", "showerror", "askyesno"):
            _f = getattr(messagebox, _n, None)
            if _f is None:
                continue
            setattr(messagebox, _n, (lambda f: lambda title=None, message=None, **o:
                                     f(tr(title), tr(message), **o))(_f))
        for _n in ("askdirectory", "askopenfilename"):
            _f = getattr(filedialog, _n, None)
            if _f is None:
                continue
            setattr(filedialog, _n, (lambda f: lambda **o: f(**{k: tr(v) for k, v in o.items()}))(_f))

    log = lambda msg: events.put(("log", f"{datetime.now():%H:%M:%S}  {tr(msg)}"))
    state = {"rt": None, "usb": None, "scan_stop": None, "scanning": False,
             "lic": check_license(cfg.get("license", ""))}

    root = tk.Tk()
    root.withdraw()  # መጀመሪያ የመክፈቻ ገጹ (splash) ይታያል

    def tk_error(exc_type, exc, tb):
        log_error("ui", exc_type, exc, tb)
        try:
            log(f"[-] የውስጥ ስህተት ተመዝግቧል ({exc_type.__name__}: {exc})። "
                f"ፕሮግራሙ መስራቱን ይቀጥላል።")
        except Exception:
            pass
    root.report_callback_exception = tk_error
    root.title(f"Belete Antivirus {VERSION}")
    root.geometry("980x680")
    root.minsize(820, 560)
    try:  # የ app ምልክት (icon)
        if IS_WIN and os.path.exists(resource("belete.ico")):
            root.iconbitmap(default=resource("belete.ico"))
        elif os.path.exists(resource("belete.png")):
            root.iconphoto(True, tk.PhotoImage(file=resource("belete.png")))
    except Exception:
        pass
    if IS_WIN:
        try:  # taskbar ላይ የራሱ icon እንዲታይ
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Belete.Antivirus")
        except Exception:
            pass
    LINE, SIDEBAR, SIDE_ACT, MINT = "#dfe7e2", "#0b2217", "#163f2b", "#7ee0a6"
    BG2 = "#f3f6f4"
    root.configure(bg=BG2)
    root.geometry("1140x740")
    root.minsize(960, 640)

    family = ("Segoe UI" if LANG == "en" else "Ebrima") if IS_WIN else "Noto Sans Ethiopic"
    F = lambda size=10, weight="normal": (family, size, weight)
    EMOJI = ("Segoe UI Emoji", 18) if IS_WIN else ("Noto Color Emoji", 18)

    style = ttk.Style()
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure(".", font=F(10), background=BG2)
    style.configure("TFrame", background=BG2)
    style.configure("Card.TFrame", background=CARD, relief="solid", borderwidth=1)
    style.configure("TLabel", background=BG2)
    style.configure("Card.TLabel", background=CARD)
    style.configure("Muted.TLabel", background=CARD, foreground=MUTED)
    style.configure("TCheckbutton", background=BG2)
    style.configure("Accent.TButton", font=F(11, "bold"), foreground="white", background=GREEN,
                    padding=(16, 10), borderwidth=0)
    style.map("Accent.TButton", background=[("active", GREEN_DARK), ("disabled", "#9bb5a6")])
    style.configure("TButton", padding=(12, 7), background="#ffffff", bordercolor=LINE)
    style.map("TButton", background=[("active", "#e8f5ec")])
    style.configure("Treeview", font=F(10), rowheight=30, fieldbackground="#ffffff")
    style.configure("Treeview.Heading", font=F(10, "bold"), background="#e8f2ec")
    style.configure("green.Horizontal.TProgressbar", background=GREEN, troughcolor="#dfe7e2",
                    borderwidth=0, thickness=10)

    def pro():
        return state["lic"]["valid"]

    def in_thread(fn, *a):
        threading.Thread(target=fn, args=a, daemon=True).start()

    def alert(title, msg):
        events.put(("alert", title, msg))

    def bez(p0, p1, p2, p3, n=14):
        return [tuple((1 - t) ** 3 * a + 3 * (1 - t) ** 2 * t * b + 3 * (1 - t) * t * t * c + t ** 3 * d
                      for a, b, c, d in zip(p0, p1, p2, p3)) for t in [i / n for i in range(1, n + 1)]]
    SH_R = [(12, 2.5), (20.5, 5.5), (20.5, 11.5)] + bez((20.5, 11.5), (20.5, 16.5), (16.9, 20.7), (12, 21.8))
    SH = SH_R + bez((12, 21.8), (7.1, 20.7), (3.5, 16.5), (3.5, 11.5)) + [(3.5, 5.5)]

    def draw_shield(cv, ox, oy, s, ok, tag="sh"):
        cv.delete(tag)
        pts = lambda P: [v for x, y in P for v in (ox + x * s, oy + y * s)]
        c1, c2 = ("#2fa463", "#4cc483") if ok else ("#d93b40", "#ef6a6e")
        cv.create_polygon(pts(SH), fill=c1, outline="", tags=tag)
        cv.create_polygon(pts(SH_R), fill=c2, outline="", tags=tag)
        if ok:
            cv.create_line(pts([(8.3, 12.2), (11, 14.9), (16, 9.6)]), fill="white", width=max(2, s * 2.4),
                           capstyle="round", joinstyle="round", tags=tag)
        else:
            cv.create_line(pts([(12, 7.5), (12, 13.2)]), fill="white", width=max(2, s * 2.4),
                           capstyle="round", tags=tag)
            cv.create_oval(ox + (12 - 1.3) * s, oy + (16.6 - 1.3) * s, ox + (12 + 1.3) * s,
                           oy + (16.6 + 1.3) * s, fill="white", outline="", tags=tag)

    # ================= የመክፈቻ ገጽ (Splash) — እንደ ታዋቂ antivirus ዎች =================
    splash = {"win": None, "pct": 0.0}

    def splash_open():
        if "--minimized" in sys.argv:
            return
        W, H = 600, 360
        sw = tk.Toplevel(root)
        sw.overrideredirect(True)
        try:
            sw.attributes("-topmost", True)
        except tk.TclError:
            pass
        x = (root.winfo_screenwidth() - W) // 2
        y = (root.winfo_screenheight() - H) // 2
        sw.geometry(f"{W}x{H}+{x}+{y}")
        cv = tk.Canvas(sw, width=W, height=H, highlightthickness=0, bd=0, bg="#0b2217")
        cv.pack(fill="both", expand=True)
        top, bot = (11, 34, 23), (24, 92, 56)
        for i in range(H):  # ቀስ በቀስ የሚለወጥ አረንጓዴ ዳራ
            t = i / H
            c = "#%02x%02x%02x" % tuple(int(a + (b - a) * t) for a, b in zip(top, bot))
            cv.create_line(0, i, W, i, fill=c)
        for r, a in ((230, "#123d29"), (170, "#16482f"), (110, "#1a5436")):  # ከጋሻው ጀርባ ያሉ ክቦች
            cv.create_oval(150 - r, 175 - r, 150 + r, 175 + r, outline=a, width=2)
        draw_shield(cv, 70, 85, 6.8, True, "ssh")
        cv.create_text(300, 120, text="Belete", anchor="w", fill="white", font=(family, 40, "bold"))
        cv.create_text(304, 172, text="A N T I V I R U S", anchor="w", fill=MINT, font=(family, 14, "bold"))
        cv.create_text(304, 204, text=tr("ኮምፒውተርዎን በየሰከንዱ እንጠብቃለን"), anchor="w",
                       fill="#c3dccd", font=(family, 11))
        cv.create_text(40, 300, text="", anchor="w", fill="#cfe8d8", font=(family, 10), tags="st")
        cv.create_rectangle(40, 318, W - 40, 322, fill="#0d2c1d", outline="")
        cv.create_rectangle(40, 318, 40, 322, fill=MINT, outline="", tags="bar")
        cv.create_text(W - 40, 300, text="", anchor="e", fill="#cfe8d8", font=(family, 10, "bold"), tags="pc")
        cv.create_text(40, 344, text=f"v{VERSION}", anchor="w", fill="#7f9c8b", font=(family, 9))
        cv.create_text(W - 40, 344, text="© Belete Antivirus · Ethiopia", anchor="e", fill="#7f9c8b",
                       font=(family, 9))
        cv.create_rectangle(0, 0, W - 1, H - 1, outline="#2c6b48")
        splash.update(win=sw, cv=cv, W=W)
        sw.update()

    def splash_step(pct, text):
        sw = splash["win"]
        if not sw:
            return
        cv, W = splash["cv"], splash["W"]
        cv.itemconfig("st", text=tr(text))
        start, t0 = splash["pct"], time.time()
        while True:  # ለስላሳ እንቅስቃሴ
            k = min(1.0, (time.time() - t0) / 0.35)
            cur = start + (pct - start) * (1 - (1 - k) ** 3)
            cv.coords("bar", 40, 318, 40 + (W - 80) * cur / 100, 322)
            cv.itemconfig("pc", text=f"{int(cur)}%")
            sw.update()
            if k >= 1:
                break
            time.sleep(0.012)
        splash["pct"] = pct

    def splash_close():
        sw = splash["win"]
        if sw:
            splash["win"] = None
            try:
                sw.destroy()
            except tk.TclError:
                pass

    splash_open()
    splash_step(12, "የቫይረስ ዝርዝር በመጫን ላይ...")
    db = SignatureDB()
    splash_step(45, f"{db.count():,} የቫይረስ ፊርማዎች ተጭነዋል")
    yara_engine = YaraEngine()
    scanner = Scanner(db, cfg, yara_engine)
    splash_step(62, "የመከላከያ ክፍሎችን በማዘጋጀት ላይ...")

    def hover(widgets, enter, leave):
        for w in widgets:
            w.bind("<Enter>", lambda _e: enter(), add="+")
            w.bind("<Leave>", lambda _e: leave(), add="+")

    def flat_button(parent, text, cmd, primary=True, big=False):
        bg, fg, hov = (GREEN, "white", GREEN_DARK) if primary else ("#e8f2ec", GREEN, "#d6ecdf")
        b = tk.Button(parent, text=text, command=cmd, bg=bg, fg=fg, activebackground=hov,
                      activeforeground=fg, relief="flat", bd=0, cursor="hand2",
                      font=F(13 if big else 11, "bold"), padx=26 if big else 16, pady=11 if big else 7)
        hover([b], lambda: b.config(bg=hov), lambda: b.config(bg=bg))
        return b

    # ---------- መዋቅር: የጎን menu + ይዘት ----------
    outer = tk.Frame(root, bg=BG2)
    outer.pack(fill="both", expand=True)
    side = tk.Frame(outer, bg=SIDEBAR, width=236)
    side.pack(side="left", fill="y")
    side.pack_propagate(False)
    content = tk.Frame(outer, bg=BG2)
    content.pack(side="left", fill="both", expand=True)

    brand = tk.Frame(side, bg=SIDEBAR)
    brand.pack(fill="x", padx=18, pady=(22, 26))
    logo_img = None
    try:  # አዲሱ ሎጎ (PNG)
        from PIL import Image, ImageTk
        logo_img = ImageTk.PhotoImage(Image.open(resource("belete.png")).convert("RGBA").resize(
            (44, 44), Image.LANCZOS))
        state["logo_img"] = logo_img
        tk.Label(brand, image=logo_img, bg=SIDEBAR).pack(side="left")
    except Exception:
        bcv = tk.Canvas(brand, width=40, height=40, bg=SIDEBAR, highlightthickness=0)
        bcv.pack(side="left")
        draw_shield(bcv, 0, 0, 40 / 24, True)
    btxt = tk.Frame(brand, bg=SIDEBAR)
    btxt.pack(side="left", padx=10)
    tk.Label(btxt, text="Belete", font=("Segoe UI" if IS_WIN else family, 16, "bold"), fg="white",
             bg=SIDEBAR).pack(anchor="w")
    tk.Label(btxt, text="Antivirus", font=("Segoe UI" if IS_WIN else family, 10), fg=MINT,
             bg=SIDEBAR).pack(anchor="w")

    topbar = tk.Frame(content, bg=BG2)
    topbar.pack(fill="x", padx=28, pady=(14, 0))
    top_status = tk.Label(topbar, font=F(10, "bold"), bg="#e3f4ea", fg=GREEN, padx=12, pady=5)
    top_status.pack(side="left")
    bell_cv = tk.Canvas(topbar, width=40, height=36, bg=BG2, highlightthickness=0, cursor="hand2")
    bell_cv.pack(side="right")
    upd_pill = tk.Label(topbar, font=F(10, "bold"), bg="#fff1d6", fg="#8a5300", padx=12, pady=5,
                        cursor="hand2")
    help_lbl = tk.Label(topbar, text="💬 እገዛ", font=F(10), bg=BG2, fg=MUTED, cursor="hand2", padx=10)
    help_lbl.pack(side="right")
    help_lbl.bind("<Button-1>", lambda _e: webbrowser.open(TELEGRAM_URL))

    def draw_bell(n):
        bell_cv.delete("all")
        bell_cv.create_text(18, 19, text="🔔", font=("Segoe UI Emoji", 15) if IS_WIN else ("Noto Color Emoji", 13))
        if n:
            bell_cv.create_oval(22, 3, 38, 19, fill="#e5484d", outline=BG2, width=2)
            bell_cv.create_text(30, 11, text=str(min(n, 9)), fill="white", font=F(8, "bold"))

    class Pages:
        def __init__(self):
            self.cur, self.nav, self.badges = None, {}, {}

        def set_badge(self, f, text):
            b = self.badges[f]
            if text:
                b.config(text=str(text))
                if not b.winfo_ismapped():
                    b.pack(side="right", padx=(0, 16))
            else:
                b.pack_forget()

        def add(self, icon, title, header=True, sub=""):
            f = ttk.Frame(content, padding=(28, 22))
            if header:
                tk.Label(f, text=title, font=F(20, "bold"), bg=BG2, fg="#10201a").pack(anchor="w")
                if sub:
                    tk.Label(f, text=sub, font=F(10), bg=BG2, fg=MUTED).pack(anchor="w", pady=(2, 0))
                tk.Frame(f, height=14, bg=BG2).pack(fill="x")
            row = tk.Frame(side, bg=SIDEBAR, cursor="hand2")
            row.pack(fill="x")
            bar = tk.Frame(row, width=4, bg=SIDEBAR)
            bar.pack(side="left", fill="y")
            lbl = tk.Label(row, text=f"  {icon}   {title}", font=F(12), fg="#cfe8d8", bg=SIDEBAR,
                           anchor="w", padx=14, pady=11, cursor="hand2")
            lbl.pack(side="left", fill="x", expand=True)
            badge = tk.Label(row, text="", font=F(9, "bold"), bg="#e5484d", fg="white", padx=7, pady=1)
            self.nav[f] = (row, bar, lbl)
            self.badges[f] = badge
            for w in (row, lbl, badge):
                w.bind("<Button-1>", lambda _e, fr=f: self.select(fr))
            hover([row, lbl], lambda fr=f: self._paint(fr, hov=True), lambda fr=f: self._paint(fr))
            return f

        def _paint(self, f, hov=False):
            row, bar, lbl = self.nav[f]
            act = f is self.cur
            bg = SIDE_ACT if act else ("#11301f" if hov else SIDEBAR)
            row.config(bg=bg); lbl.config(bg=bg, fg="white" if act else "#cfe8d8",
                                          font=F(12, "bold" if act else "normal"))
            self.badges[f].config(highlightthickness=0)
            bar.config(bg=MINT if act else bg)

        def select(self, f):
            if self.cur is not None:
                self.cur.pack_forget()
            self.cur = f
            f.pack(fill="both", expand=True)
            for fr in self.nav:
                self._paint(fr)

    nb = Pages()
    t_home = nb.add("🏠", "ዋና", header=False)
    t_scan = nb.add("🔍", "ፍተሻ", sub="ፈጣን ፍተሻ አደገኛ ቦታዎችን ብቻ ይመለከታል፤ ሙሉ ፍተሻ ሁሉንም ፋይሎች ይፈትሻል።")
    t_quar = nb.add("🔒", "ማቆያ")
    t_hist = nb.add("📜", "ታሪክ")
    t_upd = nb.add("⬇", "ዝማኔዎች", sub="የፕሮግራሙና የቫይረስ ዝርዝሩ ዝማኔዎች")
    t_set = nb.add("⚙", "ቅንብሮች")
    t_pro = nb.add("⭐", "Pro", header=False)

    side_bottom = tk.Frame(side, bg=SIDEBAR)
    side_bottom.pack(side="bottom", fill="x", padx=18, pady=18)
    plan_badge = tk.Label(side_bottom, font=F(10, "bold"), bg=MINT, fg=GREEN_DARK, padx=10, pady=4,
                          cursor="hand2")
    plan_badge.pack(anchor="w")
    plan_badge.bind("<Button-1>", lambda _e: nb.select(t_pro))
    lang_row = tk.Frame(side_bottom, bg=SIDEBAR)
    lang_row.pack(anchor="w", pady=(14, 6))

    def switch_lang(code):
        if code == LANG:
            return
        cfg["lang"] = code
        save_config(cfg)
        state["restart"] = True
        quit_app()

    for code, name in (("am", "አማርኛ"), ("en", "English")):
        on = code == LANG
        b = tk.Label(lang_row, text=name, font=("Ebrima" if IS_WIN else family, 10, "bold" if on else "normal"),
                     bg=MINT if on else "#173a28", fg=GREEN_DARK if on else "#cfe8d8", padx=10, pady=4,
                     cursor="hand2")
        b.pack(side="left", padx=(0, 6))
        b.bind("<Button-1>", lambda _e, c=code: switch_lang(c))
    tk.Label(side_bottom, text=f"v{VERSION}", font=F(9), bg=SIDEBAR, fg="#7f9c8b").pack(anchor="w")

    # ================= ዋና (Dashboard) =================
    HERO_H = 236
    hcv = tk.Canvas(t_home, height=HERO_H, bg=GREEN_DARK, highlightthickness=0)
    hcv.pack(fill="x")
    hero_state = {"mode": "ok", "w": 0}
    HCX, HCY = 128, HERO_H // 2

    class CText:  # በ canvas ላይ ያለ ጽሁፍ፣ ልክ እንደ Label .config() ይቀበላል
        def __init__(self, x, y, font, fill="white", width=None):
            self.id = hcv.create_text(x, y, text="", anchor="w", font=font, fill=fill, width=width)

        def config(self, text=None, fg=None, **_k):
            if text is not None:
                hcv.itemconfig(self.id, text=tr(text))
            if fg is not None:
                hcv.itemconfig(self.id, fill=fg if fg not in ("#10201a", RED) else "white")
        configure = config

    hero_kicker = CText(260, 48, F(10, "bold"), fill=MINT)
    hero_title = CText(260, 82, F(23, "bold"))
    hero_sub = CText(260, 118, F(11), fill="#d5ecdf", width=560)
    last_scan_lbl = CText(260, 144, F(10), fill="#b5d4c3", width=560)

    def hero_button(text, cmd, primary):
        bg, fg, hv = ("#7ee0a6", GREEN_DARK, "#a5f0c4") if primary else ("#1c5a3c", "white", "#246b48")
        b = tk.Button(hcv, text=text, command=cmd, bg=bg, fg=fg, activebackground=hv, activeforeground=fg,
                      relief="flat", bd=0, cursor="hand2", font=F(12 if primary else 10, "bold"),
                      padx=22 if primary else 14, pady=9 if primary else 7)
        hover([b], lambda: b.config(bg=hv), lambda: b.config(bg=bg))
        b._bg = (bg, hv)
        return b

    hero_btn = hero_button("⚡ ስማርት ፍተሻ", lambda: start_scan("quick"), True)
    hb2 = hero_button("💻 ሙሉ ፍተሻ", lambda: start_scan("full"), False)
    hb3 = hero_button("🔄 አዘምን", lambda: in_thread(update_signatures, db, cfg, log, True), False)
    hcv.create_window(260, 190, window=hero_btn, anchor="w")
    hcv.create_window(260, 190, window=hb2, anchor="w", tags="hb2")
    hcv.create_window(260, 190, window=hb3, anchor="w", tags="hb3")

    def place_hero_buttons():
        root.update_idletasks()
        x = 260 + hero_btn.winfo_reqwidth() + 12
        hcv.coords("hb2", x, 190)
        hcv.coords("hb3", x + hb2.winfo_reqwidth() + 8, 190)

    HERO_COLORS = {"ok": ((9, 45, 30), (22, 110, 66)), "warn": ((70, 42, 6), (168, 98, 12)),
                   "bad": ((70, 14, 16), (176, 38, 32))}

    def hero_mix(t, white):
        """በ gradient ላይ በ t ቦታ ያለውን ቀለም ከነጭ ጋር ያቀላቅላል (stipple ስለማያስፈልግ በ Windows ላይም ያምራል)።"""
        a, b = HERO_COLORS[hero_state["mode"]]
        base = [x + (y - x) * t for x, y in zip(a, b)]
        return "#%02x%02x%02x" % tuple(int(c + (255 - c) * white) for c in base)

    def paint_hero_bg(_e=None):
        w = max(hcv.winfo_width(), 600)
        if _e is None and w == hero_state["w"] and hero_state.get("painted") == hero_state["mode"]:
            return
        hero_state["w"], hero_state["painted"] = w, hero_state["mode"]
        hcv.delete("bg")
        a, b = HERO_COLORS[hero_state["mode"]]
        steps = 90
        for i in range(steps):  # ከግራ ወደ ቀኝ የሚለወጥ ቀለም
            t = i / (steps - 1)
            c = "#%02x%02x%02x" % tuple(int(x + (y - x) * t) for x, y in zip(a, b))
            hcv.create_rectangle(w * i / steps, 0, w * (i + 1) / steps + 1, HERO_H, fill=c, outline="",
                                 tags="bg")
        for r, wh in ((300, 0.07), (210, 0.10), (130, 0.13)):  # ቀኝ ጥግ ላይ ያሉ ለስላሳ ክቦች
            hcv.create_oval(w - r * 0.7, -r * 0.7, w + r * 0.7, r * 0.7, outline=hero_mix(0.97, wh), width=2,
                            tags="bg")
        hcv.tag_lower("bg")

    hcv.bind("<Configure>", lambda e: paint_hero_bg(e))
    pulse = {"t": 0.0, "ok": None}

    def draw_hero(ok):
        hero_state["mode"] = "ok" if ok else "bad"
        if ok and state.get("hero_warn"):
            hero_state["mode"] = "warn"
        paint_hero_bg(True)
        hcv.delete("art")
        cx, cy = HCX, HCY
        tpos = cx / max(hero_state["w"], 600)
        for r, wh in ((100, 0.14), (80, 0.20)):
            hcv.create_oval(cx - r, cy - r, cx + r, cy + r, outline=hero_mix(tpos, wh), width=2, tags="art")
        hcv.create_oval(cx - 62, cy - 62, cx + 62, cy + 62, fill=hero_mix(tpos, 0.10), outline="", tags="art")
        hcv.create_oval(0, 0, 0, 0, outline=MINT, width=2, tags=("art", "pulse"))
        s_ = 5.0
        draw_shield(hcv, cx - 12 * s_, cy - 12.2 * s_, s_, ok, "art_sh")
        hcv.addtag_withtag("art", "art_sh")

    def animate():
        if pulse["ok"]:
            t = pulse["t"] = (pulse["t"] + 0.022) % 1
            r = 64 + 50 * t
            hcv.coords("pulse", HCX - r, HCY - r, HCX + r, HCY + r)
            hcv.itemconfig("pulse", width=max(0.5, 3 * (1 - t)))
        root.after(50, animate)

    tiles = tk.Frame(t_home, bg=BG2)
    tiles.pack(fill="x", pady=16)
    feature_rows = {}

    def tile(i, icon, title, key, needs_pro, action):
        c = tk.Frame(tiles, bg=CARD, highlightthickness=1, highlightbackground=LINE, cursor="hand2")
        c.grid(row=i // 3, column=i % 3, sticky="nsew", padx=(0 if i % 3 == 0 else 8, 0), pady=(0, 8))
        tiles.columnconfigure(i % 3, weight=1, uniform="t")
        ic = tk.Canvas(c, width=48, height=48, bg=CARD, highlightthickness=0, cursor="hand2")
        ic.pack(side="left", padx=(16, 10), pady=16)
        ic.create_oval(2, 2, 46, 46, fill="#e8f5ec", outline="")
        ic.create_text(24, 25, text=icon, font=EMOJI)
        tx = tk.Frame(c, bg=CARD, cursor="hand2")
        tx.pack(side="left", fill="x", expand=True)
        t1 = tk.Label(tx, text=title, font=F(12, "bold"), bg=CARD, fg="#10201a", anchor="w", cursor="hand2")
        t1.pack(anchor="w")
        st = tk.Label(tx, font=F(10), bg=CARD, anchor="w", cursor="hand2")
        st.pack(anchor="w")
        ar = tk.Label(c, text="›", font=F(18), bg=CARD, fg="#9bb5a6", cursor="hand2")
        ar.pack(side="right", padx=14)
        parts = [c, ic, tx, t1, st, ar]
        for w in parts:
            w.bind("<Button-1>", lambda _e: action(), add="+")
        hover(parts, lambda: c.config(highlightbackground=GREEN), lambda: c.config(highlightbackground=LINE))
        feature_rows[key] = (st, needs_pro)

    go_pro_or = lambda page: (lambda: nb.select(page if pro() else t_pro))
    for i, (icon, title, key, needs, act) in enumerate([
            ("⚡", "Real-time ጥበቃ", "rt", False, lambda: nb.select(t_set)),
            ("🛡", "Ransomware ጠባቂ", "ransom", True, go_pro_or(t_set)),
            ("🔌", "USB ጥበቃ", "usb", True, lambda: start_scan("usb")),
            ("🔄", "አውቶማቲክ update", "upd", False, lambda: nb.select(t_upd)),
            ("⏰", "የተያዘለት ፍተሻ", "sched", True, go_pro_or(t_set)),
            ("📊", "የቫይረስ ዝርዝር", "sigs", False, lambda: nb.select(t_upd)),
            ("🧹", "ቆሻሻ ፋይል ማጽጃ", "junk", False, lambda: open_cleaner()),
            ("⬆", "የፕሮግራም ዝማኔ", "app", False, lambda: nb.select(t_upd)),
            ("🔒", "ማቆያ", "quar", False, lambda: nb.select(t_quar))]):
        tile(i, icon, title, key, needs, act)

    logcard = tk.Frame(t_home, bg=CARD, highlightthickness=1, highlightbackground=LINE)
    logcard.pack(fill="both", expand=True)
    tk.Label(logcard, text="የቅርብ ጊዜ ክስተቶች", font=F(11, "bold"), bg=CARD, fg="#10201a").pack(
        anchor="w", padx=16, pady=(12, 6))
    home_log = scrolledtext.ScrolledText(logcard, height=6, font=("Consolas", 9), bg="#0f1a14",
                                         fg="#cfe8d8", state="disabled", relief="flat", bd=0, padx=10, pady=8)
    home_log.pack(fill="both", expand=True, padx=12, pady=(0, 12))

    # ================= ፍተሻ =================
    scan_btns = ttk.Frame(t_scan)
    scan_btns.pack(fill="x")
    ttk.Button(scan_btns, text="⚡ ፈጣን", style="Accent.TButton",
               command=lambda: start_scan("quick")).pack(side="left", padx=4)
    ttk.Button(scan_btns, text="💻 ሙሉ (Home folder)",
               command=lambda: start_scan("full")).pack(side="left", padx=4)
    ttk.Button(scan_btns, text="📁 Folder ምረጥ",
               command=lambda: start_scan("custom")).pack(side="left", padx=4)
    ttk.Button(scan_btns, text="📄 ፋይል ምረጥ",
               command=lambda: start_scan("file")).pack(side="left", padx=4)
    ttk.Button(scan_btns, text="🔌 ፍላሽ",
               command=lambda: start_scan("usb")).pack(side="left", padx=4)
    stop_btn = ttk.Button(scan_btns, text="⏹ አቁም", state="disabled",
                          command=lambda: state["scan_stop"] and state["scan_stop"].set())
    stop_btn.pack(side="right", padx=4)

    deep_var = tk.BooleanVar(value=False)
    ttk.Checkbutton(t_scan, text="ጥልቅ ፍተሻ (cache ሳይጠቀም ሁሉንም ፋይሎች እንደገና ይፈትሻል)",
                    variable=deep_var).pack(anchor="w", pady=(10, 0))
    pbar = ttk.Progressbar(t_scan, mode="determinate", style="green.Horizontal.TProgressbar")
    pbar.pack(fill="x", pady=(12, 4))
    prog_lbl = ttk.Label(t_scan, text="ዝግጁ", foreground=MUTED)
    prog_lbl.pack(anchor="w")
    scan_log = scrolledtext.ScrolledText(t_scan, font=("Consolas", 9), bg="#111", fg="#d8ffd8",
                                         state="disabled", relief="flat")
    scan_log.pack(fill="both", expand=True, pady=(10, 0))

    def start_scan(kind):
        if state["scanning"]:
            messagebox.showinfo("Belete Antivirus", "ሌላ ፍተሻ በሂደት ላይ ነው።")
            return
        if kind == "quick":
            targets = [f for f in cfg["watch_folders"] if os.path.isdir(f)]
            startup = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows",
                                   "Start Menu", "Programs", "Startup")
            for extra in (os.environ.get("TEMP"), startup, os.path.join(HOME, "Downloads"),
                          os.path.join(HOME, "Desktop")):
                if extra and os.path.isdir(extra) and extra not in targets:
                    targets.append(extra)
            label = "ፈጣን"
        elif kind == "full":
            targets, label = [HOME], "ሙሉ"
        elif kind == "custom":
            d = filedialog.askdirectory(title="የሚፈተሸውን folder ይምረጡ")
            if not d:
                return
            targets, label = [d], "ብጁ"
        elif kind == "file":
            f = filedialog.askopenfilename(title="የሚፈተሸውን ፋይል ይምረጡ")
            if not f:
                return
            targets, label = [f], "ፋይል"
        else:  # usb
            if not pro():
                log(PRO_MSG)
                nb.select(t_pro)
                return
            targets = list_removable_drives()
            if not targets:
                messagebox.showinfo("Belete Antivirus", "ምንም ፍላሽ አልተሰካም።")
                return
            label = "USB"
        nb.select(t_scan)
        stop = threading.Event()
        state.update(scan_stop=stop, scanning=True)
        stop_btn.config(state="normal")
        events.put(("progress", 0, 1, "ፋይሎችን በመቁጠር ላይ..."))

        def job():
            report = None
            try:
                prog = lambda d, t, p: events.put(("progress", d, t, p))
                if kind == "usb":
                    for d in targets:
                        scan_usb(d, scanner, log, prog)
                else:
                    report = scanner.scan(targets, log, prog, stop, kind=label, risky_only=(kind == "quick"),
                                          use_cache=not deep_var.get())
            finally:
                events.put(("scan_done", report))
        in_thread(job)

    def show_scan_result(rep):
        """ፍተሻ ሲያልቅ እንደ ታዋቂ antivirus ዎች የውጤት መስኮት ያሳያል።"""
        n_t, n_s = rep.get("threats", 0), rep.get("suspicious", 0)
        if n_t:
            band, title, sub = RED, "ስጋት ተገኝቶ ተወግዷል", f"{n_t} ቫይረሶች ተገኝተው ወደ ማቆያ ተዛውረዋል"
        elif n_s:
            band, title, sub = AMBER, "ፍተሻው ተጠናቋል", f"{n_s} አጠራጣሪ ፋይሎች ተገኝተዋል፤ እርስዎ ይወስኑ"
        else:
            band, title, sub = GREEN, "ኮምፒውተርዎ ንጹህ ነው", "ምንም ስጋት አልተገኘም"
        if rep.get("stopped"):
            title = "ፍተሻው ቆሟል"
        d = tk.Toplevel(root)
        d.title("Belete Antivirus")
        d.configure(bg=CARD)
        d.resizable(False, False)
        d.transient(root)
        W, H = 470, 360
        d.geometry(f"{W}x{H}+{root.winfo_rootx() + (root.winfo_width() - W) // 2}"
                   f"+{root.winfo_rooty() + (root.winfo_height() - H) // 2}")
        head = tk.Canvas(d, width=W, height=120, bg=band, highlightthickness=0)
        head.pack(fill="x")
        draw_shield(head, 26, 14, 3.9, not n_t, "rs")
        head.create_text(140, 46, text=tr(title), anchor="w", fill="white", font=F(17, "bold"))
        head.create_text(140, 80, text=tr(sub), anchor="w", fill="white", font=F(10), width=310)
        grid = tk.Frame(d, bg=CARD)
        grid.pack(fill="x", padx=22, pady=(18, 6))
        secs = rep.get("seconds", 0)
        dur = f"{int(secs // 60)}:{int(secs % 60):02d}"
        for i, (val, lab, col) in enumerate(((f"{rep.get('scanned', 0):,}", "ፋይሎች ተፈትሸዋል", "#10201a"),
                                              (str(n_t), "ቫይረሶች", RED if n_t else "#10201a"),
                                              (str(n_s), "አጠራጣሪ", AMBER if n_s else "#10201a"),
                                              (dur, "ጊዜ", "#10201a"))):
            c = tk.Frame(grid, bg="#f3f6f4", padx=8, pady=10)
            c.grid(row=0, column=i, sticky="nsew", padx=4)
            grid.columnconfigure(i, weight=1)
            tk.Label(c, text=val, font=F(16, "bold"), bg="#f3f6f4", fg=col).pack()
            tk.Label(c, text=lab, font=F(9), bg="#f3f6f4", fg=MUTED).pack()
        tk.Label(d, text=f"{rep.get('kind', '')} · {rep.get('date', '')}", font=F(9), bg=CARD,
                 fg=MUTED).pack(pady=(8, 0))
        row = tk.Frame(d, bg=CARD)
        row.pack(side="bottom", pady=18)
        if n_t:
            flat_button(row, "🔒 ማቆያን ክፈት", lambda: (d.destroy(), nb.select(t_quar)),
                        primary=False).pack(side="left", padx=6)
        if n_s:
            flat_button(row, "📜 ዝርዝሩን እይ", lambda: (d.destroy(), nb.select(t_hist)),
                        primary=False).pack(side="left", padx=6)
        flat_button(row, "እሺ", d.destroy).pack(side="left", padx=6)
        d.bind("<Return>", lambda _e: d.destroy())
        d.bind("<Escape>", lambda _e: d.destroy())
        try:
            d.grab_set()
            d.focus_force()
        except tk.TclError:
            pass

    # ================= ማቆያ =================
    ttk.Label(t_quar, text="የተያዙ ፋይሎች ተመስጥረው ተቀምጠዋል፤ ሊከፈቱም ሆነ ሊሰሩ አይችሉም።",
              foreground=MUTED).pack(anchor="w")
    qcols = ("id", "date", "name", "threat", "original")
    qtree = ttk.Treeview(t_quar, columns=qcols, show="headings", selectmode="extended")
    for c, t, w in zip(qcols, ("ID", "ቀን", "ፋይል", "አይነት", "የነበረበት ቦታ"),
                       (50, 130, 180, 220, 360)):
        qtree.heading(c, text=t)
        qtree.column(c, width=w, anchor="w")
    qtree.pack(fill="both", expand=True, pady=8)
    qbtns = ttk.Frame(t_quar)
    qbtns.pack(fill="x")

    def refresh_quarantine():
        qtree.delete(*qtree.get_children())
        for i in reversed(quarantine_list()):
            qtree.insert("", "end", iid=str(i["id"]),
                         values=(i["id"], i["date"], i["name"], i["threat"], i["original"]))

    def selected_ids():
        return [int(x) for x in qtree.selection()]

    def q_restore():
        ids = selected_ids()
        if not ids:
            return
        if not messagebox.askyesno("ፋይል መመለስ", "እርግጠኛ ነዎት? ፋይሉ ቫይረስ ከሆነ ኮምፒውተርዎን "
                                   "ሊጎዳ ይችላል።\nየተመለሰው ፋይል ወደፊት አይፈተሽም።"):
            return
        for qid in ids:
            try:
                log(f"[+] ተመልሷል: {quarantine_restore(qid, cfg)}")
            except Exception as e:
                log(f"[-] መመለስ አልተቻለም: {e}")
        refresh_quarantine()

    def q_delete(all_items=False):
        ids = [i["id"] for i in quarantine_list()] if all_items else selected_ids()
        if not ids or not messagebox.askyesno("ማጥፋት", f"{len(ids)} ፋይሎች በቋሚነት ይጥፉ?"):
            return
        for qid in ids:
            quarantine_delete(qid)
        log(f"[+] {len(ids)} ፋይሎች በቋሚነት ጠፍተዋል።")
        refresh_quarantine()

    ttk.Button(qbtns, text="↩ መልስ", command=q_restore).pack(side="left", padx=4)
    ttk.Button(qbtns, text="✖ አጥፋ", command=q_delete).pack(side="left", padx=4)
    ttk.Button(qbtns, text="✖ ሁሉንም አጥፋ", command=lambda: q_delete(True)).pack(side="left",
                                                                            padx=4)
    ttk.Button(qbtns, text="⟳ አድስ", command=refresh_quarantine).pack(side="right", padx=4)

    # ================= ታሪክ =================
    hcols = ("date", "kind", "scanned", "threats", "suspicious", "secs")
    htree = ttk.Treeview(t_hist, columns=hcols, show="headings")
    for c, t, w in zip(hcols, ("ቀን", "አይነት", "የተፈተሹ", "ቫይረሶች", "አጠራጣሪ", "ጊዜ (ሰ)"),
                       (150, 100, 110, 90, 90, 90)):
        htree.heading(c, text=t)
        htree.column(c, width=w, anchor="w")
    htree.pack(fill="both", expand=True)
    hdetail = scrolledtext.ScrolledText(t_hist, height=7, font=F(9), state="disabled")
    hdetail.pack(fill="x", pady=(8, 0))
    hist_cache = []

    def refresh_history():
        hist_cache[:] = list(reversed(get_history()))
        htree.delete(*htree.get_children())
        for idx, r in enumerate(hist_cache):
            htree.insert("", "end", iid=str(idx), values=(
                r["date"], r["kind"], f"{r['scanned']:,}", r["threats"],
                r.get("suspicious", 0), r["seconds"]))
        if hist_cache:
            r = hist_cache[0]
            last_scan_lbl.config(text=f"የመጨረሻ ፍተሻ: {r['date']} · {r['kind']} · "
                                      f"{r['scanned']:,} ፋይሎች · {r['threats']} ቫይረሶች")
        else:
            last_scan_lbl.config(text="ገና ምንም ፍተሻ አልተደረገም። ፈጣን ፍተሻ ይሞክሩ።")

    def on_hist_select(_e):
        sel = htree.selection()
        if not sel:
            return
        r = hist_cache[int(sel[0])]
        lines = [f"ዒላማ: {r['target']}"]
        for i in r.get("items", []):
            kind = "ቫይረስ" if i["type"] == "threat" else "አጠራጣሪ"
            lines.append(f"{kind}: {i['name']} — {i['path']}")
        if len(lines) == 1:
            lines.append("ምንም ችግር አልተገኘም ✓")
        hdetail.config(state="normal")
        hdetail.delete("1.0", "end")
        hdetail.insert("end", "\n".join(lines))
        hdetail.config(state="disabled")
    htree.bind("<<TreeviewSelect>>", on_hist_select)

    # ================= ቅንብሮች =================
    set_canvas = ttk.Frame(t_set)
    set_canvas.pack(fill="both", expand=True)
    left, right = ttk.Frame(set_canvas), ttk.Frame(set_canvas)
    left.pack(side="left", fill="both", expand=True, padx=(0, 10))
    right.pack(side="left", fill="both", expand=True)

    def folder_list(parent, title, key, note):
        ttk.Label(parent, text=title, font=F(11, "bold")).pack(anchor="w")
        ttk.Label(parent, text=note, foreground=MUTED).pack(anchor="w")
        lb = tk.Listbox(parent, height=5, font=F(10))
        lb.pack(fill="x", pady=4)
        for f in cfg.get(key, []):
            lb.insert("end", f)
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=(0, 12))

        def add():
            d = filedialog.askdirectory()
            if d and d not in cfg[key]:
                cfg[key].append(d)
                lb.insert("end", d)
                save_config(cfg)
                if key == "watch_folders":
                    restart_realtime()

        def remove():
            for i in reversed(lb.curselection()):
                cfg[key].remove(lb.get(i))
                lb.delete(i)
            save_config(cfg)
            if key == "watch_folders":
                restart_realtime()
        ttk.Button(row, text="➕ ጨምር", command=add).pack(side="left", padx=(0, 4))
        ttk.Button(row, text="➖ አስወግድ", command=remove).pack(side="left")

    cfg.setdefault("exclusions", [])
    folder_list(left, "Real-time የሚጠበቁ folders", "watch_folders",
                "አዲስ ፋይል ሲገባ ወዲያውኑ ይፈተሻል።")
    folder_list(left, "የማይፈተሹ folders (exclusions)", "exclusions",
                "ለምሳሌ የ programming ወይም የጨዋታ folders።")

    def bool_setting(parent, text, key, after=None):
        v = tk.BooleanVar(value=cfg.get(key, False))

        def changed():
            cfg[key] = v.get()
            save_config(cfg)
            if after:
                after()
        ttk.Checkbutton(parent, text=text, variable=v, command=changed).pack(anchor="w", pady=2)

    ttk.Label(right, text="ጥበቃ", font=F(11, "bold")).pack(anchor="w")
    bool_setting(right, "ቫይረስ ሲገኝ በራሱ ወደ ማቆያ አዛውር", "auto_quarantine")
    bool_setting(right, "Ransomware ጠባቂ (Pro)", "ransomware_guard", lambda: restart_realtime())
    start_var = tk.BooleanVar(value=False)
    try:
        start_var.set(startup_enabled())
    except Exception:
        pass

    def on_startup():
        try:
            set_startup(start_var.get())
            log("[+] ኮምፒውተሩ ሲከፈት አብሮ ይነሳል።" if start_var.get()
                else "[i] አብሮ መነሳቱ ጠፍቷል።")
        except Exception as e:
            start_var.set(False)
            log(f"[-] Startup ማስተካከል አልተቻለም: {e}")
    ttk.Checkbutton(right, text="ኮምፒውተሩ ሲከፈት አብሮ ይነሳ", variable=start_var,
                    command=on_startup).pack(anchor="w", pady=2)

    ttk.Label(right, text="የተያዘለት ፍተሻ (Pro)", font=F(11, "bold")).pack(anchor="w",
                                                                    pady=(14, 0))
    sched = cfg["schedule"]
    srow = ttk.Frame(right)
    srow.pack(fill="x", pady=4)
    s_en = tk.BooleanVar(value=sched.get("enabled", False))
    FREQS = [tr("በየቀኑ"), tr("በየሳምንቱ")]
    DAYS = [tr(w) for w in WEEKDAYS]
    s_freq = tk.StringVar(value=FREQS[1] if sched.get("freq") == "weekly" else FREQS[0])
    s_day = tk.StringVar(value=DAYS[int(sched.get("weekday", 6))])
    s_hour = tk.StringVar(value=str(sched.get("hour", 13)))

    def save_sched(*_):
        if s_en.get() and not pro():
            s_en.set(False)
            log(PRO_MSG)
        sched.update(enabled=s_en.get(),
                     freq="weekly" if s_freq.get() == FREQS[1] else "daily",
                     weekday=DAYS.index(s_day.get()))
        try:
            sched["hour"] = max(0, min(23, int(s_hour.get())))
        except ValueError:
            pass
        save_config(cfg)
    ttk.Checkbutton(srow, text="አብራ", variable=s_en, command=save_sched).pack(side="left")
    ttk.Combobox(srow, textvariable=s_freq, values=FREQS, width=9,
                 state="readonly").pack(side="left", padx=4)
    ttk.Combobox(srow, textvariable=s_day, values=DAYS, width=10,
                 state="readonly").pack(side="left", padx=4)
    ttk.Label(srow, text="ሰዓት (0-23):").pack(side="left", padx=(6, 2))
    ttk.Spinbox(srow, from_=0, to=23, textvariable=s_hour, width=4).pack(side="left")
    for v in (s_freq, s_day, s_hour):
        v.trace_add("write", save_sched)

    ttk.Label(right, text="Update", font=F(11, "bold")).pack(anchor="w", pady=(14, 0))
    ttk.Label(right, text="ነፃ Auth-Key ከ https://auth.abuse.ch ያግኙ:",
              foreground=MUTED).pack(anchor="w")
    key_var = tk.StringVar(value=cfg.get("auth_key", ""))
    ke = ttk.Entry(right, textvariable=key_var, show="•", width=44)
    ke.pack(anchor="w", pady=4)

    def save_key():
        cfg["auth_key"] = key_var.get().strip()
        save_config(cfg)
        log("[+] Auth-Key ተቀምጧል።")
    urow = ttk.Frame(right)
    urow.pack(anchor="w")
    ttk.Button(urow, text="አስቀምጥ", command=save_key).pack(side="left", padx=(0, 4))

    def import_sigs():
        p = filedialog.askopenfilename(title="Signature ፋይል (CSV/TXT/ZIP)",
                                       filetypes=[("Signatures", "*.csv *.txt *.zip"),
                                                  ("All", "*.*")])
        if p:
            in_thread(lambda: log(f"[+] {db.import_file(p):,} signatures ከፋይል ተጨምረዋል "
                                  f"(ጠቅላላ {db.count():,})።"))
    ttk.Button(urow, text="⬇ ያለ ኢንተርኔት update (ፋይል)", command=import_sigs).pack(side="left")
    yara_lbl = ttk.Label(right, foreground=MUTED, text=f"YARA: {yara_engine.status}")
    yara_lbl.pack(anchor="w", pady=(8, 0))

    # ================= Pro =================
    pro_top = ttk.Frame(t_pro)
    pro_top.pack(fill="x")
    ttk.Label(pro_top, text="Belete Antivirus Pro", font=F(18, "bold")).pack(anchor="w")
    pro_status = ttk.Label(pro_top, foreground=MUTED, text=(
        "Ransomware ጠባቂ · USB ፍላሽ ጥበቃ · በየ 6 ሰዓቱ አውቶማቲክ update · የተያዘለት ፍተሻ · "
        "አንድ license በኮምፒውተርም በስልክም ይሰራል"))
    pro_status.pack(anchor="w", pady=(2, 10))

    phone_row = ttk.Frame(t_pro)
    phone_row.pack(fill="x", pady=(0, 8))
    ttk.Label(phone_row, text="ስልክ ቁጥር (አማራጭ፣ ለደረሰኝ):").pack(side="left")
    phone_var = tk.StringVar(value=cfg.get("phone", ""))
    ttk.Entry(phone_row, textvariable=phone_var, width=16).pack(side="left", padx=6)

    pay_msg = ttk.Label(t_pro, font=F(10, "bold"), foreground=GREEN)

    def on_paid(res):
        events.put(("activated", res))

    def buy(plan, label):
        if not BELETE_SERVER:
            messagebox.showinfo("Belete Antivirus", "የኦንላይን ክፍያ ገና አልተዘጋጀም።\n"
                                f"በ telebirr ወደ {PAY_PHONE_LOCAL} ከፍለው ደረሰኙን በቴሌግራም "
                                f"{TELEGRAM} ይላኩ።")
            return
        cfg["phone"] = phone_var.get().strip()
        save_config(cfg)
        pay_msg.config(text="የክፍያ ገጽ በማዘጋጀት ላይ...", foreground=MUTED)

        def job():
            if not chapa_available():
                events.put(("telebirr_hint",))
                return
            try:
                tx, url = start_checkout(plan, cfg["phone"])
            except Exception:
                events.put(("telebirr_hint",))
                return
            cfg.setdefault("pending_tx", []).append({"tx": tx, "t": time.time()})
            save_config(cfg)
            webbrowser.open(url)
            events.put(("paymsg", f"የ Chapa ክፍያ ገጽ በ browser ተከፍቷል ({label})። በ telebirr፣ "
                                  "CBE Birr ወይም ካርድ ይክፈሉ፤ ሲጨርሱ Pro እዚህ በራሱ ይነቃል።", GREEN))
            wait_for_payment(tx, cfg, on_paid, log)
        in_thread(job)

    price_row = ttk.Frame(t_pro)
    price_row.pack(fill="x")
    for i, (plan, period, birr, note) in enumerate(PRICES):
        best = i == len(PRICES) - 1
        c = tk.Frame(price_row, bg=CARD, highlightthickness=2,
                     highlightbackground=GREEN if best else "#dfe7e2", padx=18, pady=14)
        c.pack(side="left", fill="both", expand=True, padx=6)
        tk.Label(c, text=period, font=F(12, "bold"), bg=CARD).pack(anchor="w")
        tk.Label(c, text=f"{birr} ብር", font=F(22, "bold"), bg=CARD,
                 fg=GREEN).pack(anchor="w")
        tk.Label(c, text=note, font=F(9), bg=CARD, fg=MUTED).pack(anchor="w")
        ttk.Button(c, text="💳 ክፈል", style="Accent.TButton" if best else "TButton",
                   command=lambda p=plan, l=period: buy(p, l)).pack(anchor="w", pady=(10, 0))
    ttk.Label(t_pro, foreground=MUTED, text=(
        "ክፍያው በ Chapa ነው (telebirr፣ CBE Birr፣ M-Pesa፣ ባንክ፣ ካርድ)። ከከፈሉ በኋላ ምንም "
        "ኮፒ ማድረግ አያስፈልግም፤ Pro በራሱ ይነቃል።")).pack(anchor="w", pady=(10, 0))
    pay_msg.pack(anchor="w", pady=(6, 0))

    alt = tk.Frame(t_pro, bg=CARD, highlightthickness=2, highlightbackground=LINE)
    alt.pack(fill="x", pady=12)
    alt_in = tk.Frame(alt, bg=CARD)
    alt_in.pack(fill="x", padx=16, pady=14)
    tk.Label(alt_in, text="📲 በ telebirr ይክፈሉ · Pro በራሱ ይነቃል", font=F(12, "bold"), bg=CARD,
             fg="#10201a").pack(anchor="w")
    tk.Label(alt_in, bg=CARD, fg=MUTED, justify="left", font=F(10), text=(
        f"1. የመረጡትን ዋጋ በ telebirr ወደ {PAY_PHONE_LOCAL} ይላኩ።\n"
        f"2. ደረሰኙን (screenshot) እና ከታች ያለውን ኮድ በቴሌግራም {TELEGRAM} ይላኩ።\n"
        f"3. \"✅ ከፍያለሁ\" ይጫኑ። ክፍያው ሲረጋገጥ Pro እዚህ በራሱ ይነቃል። {TRIAL_NOTE}")).pack(
        anchor="w", pady=(4, 10))
    code_row = tk.Frame(alt_in, bg=CARD)
    code_row.pack(anchor="w")
    tk.Label(code_row, text="የእርስዎ ኮድ:", font=F(11), bg=CARD, fg=MUTED).pack(side="left")
    tk.Label(code_row, text=claim_code(cfg), font=("Consolas", 22, "bold"), bg="#e8f5ec", fg=GREEN_DARK,
             padx=14, pady=4).pack(side="left", padx=10)

    def copy_text(t, what):
        root.clipboard_clear()
        root.clipboard_append(t)
        log(f"[i] {what} ኮፒ ተደርጓል: {t}")
    brow = tk.Frame(alt_in, bg=CARD)
    brow.pack(anchor="w", pady=(12, 0))
    flat_button(brow, "📋 ኮዱን ኮፒ", lambda: copy_text(claim_code(cfg), "ኮዱ"), primary=False).pack(side="left")
    flat_button(brow, f"📋 {PAY_PHONE_LOCAL}", lambda: copy_text(PAY_PHONE_LOCAL, "ስልክ ቁጥሩ"),
                primary=False).pack(side="left", padx=8)
    flat_button(brow, f"✈ {TELEGRAM}", lambda: webbrowser.open(TELEGRAM_URL), primary=False).pack(side="left")
    claim_msg = tk.Label(alt_in, font=F(10, "bold"), bg=CARD, fg=GREEN, justify="left")

    def i_paid():
        if not BELETE_SERVER:
            messagebox.showinfo("Belete Antivirus", "የሰርቨር አድራሻ (BELETE_SERVER) አልተሞላም")
            return
        cfg["claim_until"] = time.time() + 48 * 3600
        save_config(cfg)
        claim_msg.config(text="⏳ ክፍያዎን በመጠበቅ ላይ... ሲረጋገጥ Pro በራሱ ይነቃል (ፕሮግራሙን መዝጋት ይችላሉ)።")
        claim_msg.pack(anchor="w", pady=(10, 0))
        if not state.get("claiming"):
            state["claiming"] = True
            in_thread(lambda: (wait_for_claim(cfg, on_paid, cfg["claim_until"]),
                               state.update(claiming=False)))
    flat_button(brow, "✅ ከፍያለሁ", i_paid).pack(side="left", padx=(16, 0))

    krow = ttk.Frame(t_pro)
    krow.pack(fill="x")
    keybox = tk.Text(krow, height=2, wrap="char", font=("Consolas", 9))
    keybox.pack(side="left", fill="x", expand=True)
    keybox.insert("1.0", cfg.get("license", ""))
    lic_msg = ttk.Label(t_pro, font=F(10, "bold"))
    lic_msg.pack(anchor="w")

    def apply_license(res, key):
        cfg["license"] = key
        save_config(cfg)
        state["lic"] = res
        keybox.delete("1.0", "end")
        keybox.insert("1.0", key)
        lic_msg.config(text=res["msg"], foreground=GREEN)
        log(f"[🔑] {res['msg']}። እናመሰግናለን!")
        restart_realtime()
        if not (state["usb"] and state["usb"].is_alive()):
            start_usb()
        if BELETE_SERVER:
            in_thread(update_signatures, db, cfg, log, True)

    def activate():
        key = keybox.get("1.0", "end").strip()
        res = check_license(key)
        lic_msg.config(text=res["msg"], foreground=GREEN if res["valid"] else RED)
        if res["valid"]:
            apply_license(res, key)
    ttk.Button(krow, text="🔑 አግብር", command=activate).pack(side="left", padx=6)

    # ---------- የስሪት ማሳወቂያ ----------
    ttk.Button(right, text="🐞 የስህተት መዝገብ",
               command=lambda: open_error_log()).pack(anchor="w", pady=(10, 0))
    ttk.Button(right, text="🔄 አዲስ ስሪት ፈልግ",
               command=lambda: (nb.select(t_upd), in_thread(version_job, True))).pack(anchor="w", pady=(10, 0))

    def open_error_log():
        if os.path.exists(ERROR_LOG):
            _open_path(ERROR_LOG)
        else:
            messagebox.showinfo("Belete Antivirus", "ምንም ስህተት አልተመዘገበም ✓")

    # ================= ዝማኔዎች (Updates) =================
    def card(parent):
        c = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        c.pack(fill="x", pady=(0, 14))
        return c

    def card_head(c, icon, title):
        h = tk.Frame(c, bg=CARD)
        h.pack(fill="x", padx=20, pady=(16, 4))
        ic = tk.Canvas(h, width=46, height=46, bg=CARD, highlightthickness=0)
        ic.pack(side="left")
        ic.create_oval(2, 2, 44, 44, fill="#e8f5ec", outline="")
        ic.create_text(23, 24, text=icon, font=EMOJI)
        tx = tk.Frame(h, bg=CARD)
        tx.pack(side="left", padx=12, fill="x", expand=True)
        tk.Label(tx, text=title, font=F(13, "bold"), bg=CARD, fg="#10201a").pack(anchor="w")
        st = tk.Label(tx, font=F(10, "bold"), bg=CARD, fg=GREEN)
        st.pack(anchor="w")
        return h, st

    c_app = card(t_upd)
    h_app, app_status = card_head(c_app, "🛡", f"Belete Antivirus ፕሮግራም")
    app_info = tk.Label(c_app, font=F(10), bg=CARD, fg=MUTED, justify="left", anchor="w", wraplength=760)
    app_info.pack(fill="x", padx=20)
    app_prog = ttk.Progressbar(c_app, style="green.Horizontal.TProgressbar", maximum=100)
    app_prog_lbl = tk.Label(c_app, font=F(9), bg=CARD, fg=MUTED)
    app_btns = tk.Frame(c_app, bg=CARD)
    app_btns.pack(anchor="w", padx=20, pady=(10, 16))
    upd_now_btn = flat_button(app_btns, "⬇ አሁን አዘምን", lambda: update_now())
    chk_btn = flat_button(app_btns, "🔄 ዝማኔ ፈልግ", lambda: in_thread(version_job, True), primary=False)
    chk_btn.pack(side="left")

    c_db = card(t_upd)
    h_db, db_status = card_head(c_db, "📊", "የቫይረስ ዝርዝር (Database)")
    db_info = tk.Label(c_db, font=F(10), bg=CARD, fg=MUTED, justify="left", anchor="w", wraplength=760)
    db_info.pack(fill="x", padx=20)
    db_btns = tk.Frame(c_db, bg=CARD)
    db_btns.pack(anchor="w", padx=20, pady=(10, 16))
    flat_button(db_btns, "🔄 ዝርዝሩን አሁን አዘምን",
                lambda: in_thread(update_signatures, db, cfg, log, True)).pack(side="left")

    c_auto = card(t_upd)
    auto_var = tk.BooleanVar(value=cfg.get("auto_app_update", False))

    def save_auto():
        cfg["auto_app_update"] = bool(auto_var.get())
        save_config(cfg)
    tk.Checkbutton(c_auto, text="አዲስ ስሪት ሲወጣ ራሱ አውርዶ ይጫን (ፍተሻ በሌለበት ጊዜ)", variable=auto_var,
                   command=save_auto, bg=CARD, activebackground=CARD, font=F(10)).pack(anchor="w", padx=16, pady=12)

    def db_outdated():
        last = cfg.get("last_update", 0)
        return (not last) or (time.time() - last > (12 if pro() else 30) * 3600)

    def ago(ts):
        if not ts:
            return "ገና"
        m = int((time.time() - ts) // 60)
        if m < 1:
            return "አሁን"
        if m < 60:
            return f"ከ {m} ደቂቃ በፊት"
        if m < 48 * 60:
            return f"ከ {m // 60} ሰዓት በፊት"
        return f"ከ {m // 1440} ቀን በፊት"

    def refresh_updates_page():
        nv = state.get("newver")
        if state.get("dl_busy"):
            pass
        elif nv:
            app_status.config(text=f"🎉 አዲስ ስሪት {nv[0]} አለ", fg=AMBER)
            app_info.config(text=f"አሁን ያለዎት: {VERSION}  →  አዲሱ: {nv[0]}\n{nv[2] or ''}")
            if not upd_now_btn.winfo_ismapped():
                upd_now_btn.pack(side="left", padx=(0, 10), before=chk_btn)
        else:
            chk = cfg.get("last_version_check", 0)
            app_status.config(text=f"✓ የቅርብ ጊዜው ስሪት ({VERSION})", fg=GREEN)
            app_info.config(text=f"ለመጨረሻ ጊዜ የተፈለገው: {ago(chk)}")
            upd_now_btn.pack_forget()
        last = cfg.get("last_update", 0)
        if db_outdated():
            db_status.config(text="⚠ ዝርዝሩ ያረጀ ነው፤ ያዘምኑ", fg=AMBER)
        else:
            db_status.config(text="✓ ወቅታዊ ነው", fg=GREEN)
        plan = "Pro: በየ 6 ሰዓቱ ይዘምናል" if pro() else "ነፃ: በቀን 1 ጊዜ ይዘምናል · Pro በየ 6 ሰዓቱ"
        db_info.config(text=f"{db.count():,} የቫይረስ ፊርማዎች · የተዘመነው: {ago(last)} · {plan}")

    def version_job(manual=False):
        try:
            nv = check_new_version()
            cfg["last_version_check"] = time.time()
            save_config(cfg)
        except Exception as e:
            if manual:
                events.put(("paymsg_set", f"ዝማኔ መፈለግ አልተቻለም: {e}"))
            return
        if nv:
            events.put(("newversion",) + nv + (manual,))
        elif manual:
            events.put(("paymsg_set", f"✓ የቅርብ ጊዜውን ስሪት ({VERSION}) እየተጠቀሙ ነው።"))

    def version_loop():
        time.sleep(6)
        first = True
        while True:
            if BELETE_SERVER and (first or time.time() - cfg.get("last_version_check", 0) > 6 * 3600):
                version_job()
            first = False
            time.sleep(1800)

    def show_new_version(ver, url, notes, manual):
        state["newver"] = (ver, url, notes)
        refresh_status()
        if cfg.get("auto_app_update") and not state.get("scanning") and not manual:
            update_now(ask=False)
            return
        if manual or cfg.get("notified_version") != ver:
            cfg["notified_version"] = ver
            save_config(cfg)
            if root.state() == "normal" and messagebox.askyesno(
                    "አዲስ ስሪት አለ", f"🎉 አዲስ ስሪት {ver} ወጥቷል! (አሁን ያለዎት {VERSION})\n\n{notes}\n\n"
                                   "አሁን ላዘምን? (ራሱ አውርዶ ይጭናል፣ ከዚያ እንደገና ይከፈታል)"):
                update_now(ask=False)

    def update_now(ask=True):
        nv = state.get("newver")
        if not nv or state.get("dl_busy"):
            return
        if ask and not messagebox.askyesno("Belete Antivirus",
                                           f"ወደ ስሪት {nv[0]} ላዘምን? ፕሮግራሙ ለአጭር ጊዜ ተዘግቶ ይከፈታል።"):
            return
        state["dl_busy"] = True
        nb.select(t_upd)
        show_window()
        app_status.config(text="⬇ በማውረድ ላይ...", fg=GREEN)
        app_prog.pack(fill="x", padx=20, pady=(8, 0))
        app_prog_lbl.pack(anchor="w", padx=20)
        upd_now_btn.config(state="disabled")

        def job():
            dest = os.path.join(tempfile.gettempdir(), f"BeleteAntivirus-Setup-{nv[0]}.exe")
            try:
                download_update(nv[1], dest, lambda g, t: events.put(("upd_prog", g, t)))
                events.put(("upd_ready", dest))
            except Exception as e:
                events.put(("upd_fail", str(e), nv[1]))
        in_thread(job)

    def install_update(path):
        import subprocess
        app_status.config(text="⚙ በመጫን ላይ... ፕሮግራሙ ራሱ እንደገና ይከፈታል", fg=GREEN)
        root.update()
        try:
            env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
            subprocess.Popen([path, "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CLOSEAPPLICATIONS"],
                             close_fds=True, env=env, creationflags=(0x00000008 | 0x00000200) if IS_WIN else 0)
        except OSError as e:
            state["dl_busy"] = False
            messagebox.showerror("Belete Antivirus", f"መጫን አልተቻለም: {e}")
            return
        state["updating"] = True
        root.after(800, quit_app)

    # ---------- 🔔 ማሳወቂያዎች ----------
    def notifications():
        out = []
        nv = state.get("newver")
        if nv:
            out.append(("🎉", f"አዲስ ስሪት {nv[0]} ወጥቷል", "አዘምን", lambda: update_now()))
        if not (state["rt"] and state["rt"].is_alive()):
            out.append(("🛡", "Real-time ጥበቃ ጠፍቷል", "አብራ", restart_realtime))
        if db_outdated():
            out.append(("⚠", "የቫይረስ ዝርዝሩ ያረጀ ነው", "አዘምን",
                        lambda: (nb.select(t_upd), in_thread(update_signatures, db, cfg, log, True))))
        hist = get_history()
        last_ts = 0
        if hist:
            last_ts = hist[-1].get("ts") or 0
            if not last_ts:
                try:
                    last_ts = datetime.strptime(hist[-1]["date"], "%Y-%m-%d %H:%M").timestamp()
                except (KeyError, ValueError):
                    last_ts = 0
        if time.time() - last_ts > 7 * 86400:
            out.append(("🔍", "ከ7 ቀን በላይ ፍተሻ አልተደረገም", "ፈትሽ", lambda: start_scan("quick")))
        nq = len(quarantine_list())
        if nq:
            out.append(("🔒", f"{nq} ፋይሎች በማቆያ ውስጥ አሉ", "እይ", lambda: nb.select(t_quar)))
        lic = state["lic"]
        if lic["valid"] and lic.get("expires"):
            try:
                left = (datetime.strptime(lic["expires"], "%Y-%m-%d") - datetime.now()).days
                if left <= 5:
                    out.append(("⭐", f"Pro በ {max(left, 0)} ቀን ውስጥ ያልቃል", "አድስ", lambda: nb.select(t_pro)))
            except ValueError:
                pass
        return out

    def open_notifications(_e=None):
        if state.get("notif_win"):
            try:
                state["notif_win"].destroy()
            except tk.TclError:
                pass
            state["notif_win"] = None
            return
        items = notifications()
        w = tk.Toplevel(root)
        w.overrideredirect(True)
        state["notif_win"] = w
        W = 380
        x = bell_cv.winfo_rootx() + bell_cv.winfo_width() - W
        y = bell_cv.winfo_rooty() + bell_cv.winfo_height() + 6
        w.geometry(f"+{x}+{y}")
        box = tk.Frame(w, bg=CARD, highlightthickness=1, highlightbackground="#c9d6ce", width=W)
        box.pack(fill="both", expand=True)
        tk.Label(box, text="🔔 ማሳወቂያዎች", font=F(12, "bold"), bg=CARD, fg="#10201a").pack(anchor="w", padx=16,
                                                                                         pady=(12, 6))
        if not items:
            tk.Label(box, text="✓ ሁሉም ነገር ደህና ነው። ምንም ማሳወቂያ የለም።", font=F(10), bg=CARD,
                     fg=GREEN).pack(anchor="w", padx=16, pady=(0, 14))

        def close():
            if state.get("notif_win"):
                state["notif_win"].destroy()
                state["notif_win"] = None
        for icon, text, btn, act in items:
            r = tk.Frame(box, bg=CARD)
            r.pack(fill="x", padx=12, pady=3)
            tk.Label(r, text=icon, font=EMOJI, bg=CARD).pack(side="left")
            tk.Label(r, text=text, font=F(10), bg=CARD, fg="#10201a", wraplength=220, justify="left").pack(
                side="left", padx=8)
            b = tk.Button(r, text=btn, command=lambda a=act: (close(), a()), bg="#e8f2ec", fg=GREEN, relief="flat",
                          bd=0, font=F(9, "bold"), padx=10, pady=4, cursor="hand2", activebackground="#d6ecdf")
            b.pack(side="right")
        tk.Frame(box, bg=CARD, height=8).pack()
        w.bind("<FocusOut>", lambda _e: root.after(150, lambda: close() if state.get("notif_win") and
                                                   w.focus_get() is None else None))
        w.bind("<Escape>", lambda _e: close())
        w.focus_force()

    bell_cv.bind("<Button-1>", open_notifications)
    upd_pill.bind("<Button-1>", lambda _e: (nb.select(t_upd)))

    # ---------- 🧹 ቆሻሻ ፋይል ማጽጃ ----------
    def open_cleaner():
        d = tk.Toplevel(root)
        d.title("Belete · ቆሻሻ ፋይል ማጽጃ")
        d.configure(bg=CARD)
        d.transient(root)
        d.resizable(False, False)
        W, H = 560, 470
        d.geometry(f"{W}x{H}+{root.winfo_rootx() + (root.winfo_width() - W) // 2}"
                   f"+{root.winfo_rooty() + (root.winfo_height() - H) // 2}")
        head = tk.Canvas(d, width=W, height=96, bg=GREEN_DARK, highlightthickness=0)
        head.pack(fill="x")
        for i in range(60):
            t = i / 59
            c = "#%02x%02x%02x" % tuple(int(a + (b - a) * t) for a, b in zip((9, 45, 30), (22, 110, 66)))
            head.create_rectangle(W * i / 60, 0, W * (i + 1) / 60 + 1, 96, fill=c, outline="")
        head.create_text(28, 36, text="🧹", font=("Segoe UI Emoji", 24) if IS_WIN else EMOJI, anchor="w")
        head.create_text(80, 34, text=tr("ቆሻሻ ፋይል ማጽጃ"), anchor="w", fill="white", font=F(16, "bold"))
        total_id = head.create_text(80, 64, text=tr("በመፈለግ ላይ..."), anchor="w", fill=MINT, font=F(10, "bold"))
        body = tk.Frame(d, bg=CARD)
        body.pack(fill="both", expand=True, padx=22, pady=14)
        rows, found = {}, {}
        cats = junk_targets() + [("bin", "ሪሳይክል ቢን (Recycle Bin)", [], 0)]
        for key, name, folders, age in cats:
            r = tk.Frame(body, bg=CARD)
            r.pack(fill="x", pady=4)
            v = tk.BooleanVar(value=key != "bin")
            tk.Checkbutton(r, text=name, variable=v, bg=CARD, activebackground=CARD, font=F(10)).pack(side="left")
            sz = tk.Label(r, text="…", font=F(10, "bold"), bg=CARD, fg=MUTED)
            sz.pack(side="right")
            rows[key] = (v, sz, folders, age)
        note = tk.Label(body, text="ፋይሎችዎ (ሰነድ፣ ፎቶ፣ ቪዲዮ) አይነኩም። ጊዜያዊ እና የ cache ፋይሎች ብቻ ይጸዳሉ።",
                        font=F(9), bg=CARD, fg=MUTED, wraplength=500, justify="left")
        note.pack(anchor="w", pady=(10, 0))
        btns = tk.Frame(d, bg=CARD)
        btns.pack(side="bottom", pady=16)
        clean_btn = flat_button(btns, "🧹 አሁን አጽዳ", lambda: do_clean())
        clean_btn.config(state="disabled")
        clean_btn.pack(side="left", padx=6)
        flat_button(btns, "ዝጋ", d.destroy, primary=False).pack(side="left", padx=6)
        q = queue.Queue()

        def analyze():
            for key, (_v, _sz, folders, age) in rows.items():
                if key == "bin":
                    found[key] = (recycle_bin_size(), [])
                else:
                    files = list(junk_files(folders, age, key))
                    found[key] = (sum(x for _p, x in files), files)
                q.put(("size", key))
            q.put(("done",))

        def do_clean():
            clean_btn.config(state="disabled")
            head.itemconfig(total_id, text=tr("በማጽዳት ላይ..."))
            sel = [k for k, (v, *_r) in rows.items() if v.get()]

            def job():
                freed = 0
                for k in sel:
                    size, files = found.get(k, (0, []))
                    if k == "bin":
                        empty_recycle_bin()
                        freed += size
                        continue
                    for p_, sz_ in files:
                        try:
                            os.remove(p_)
                            freed += sz_
                        except OSError:
                            pass  # እየተጠቀመበት ያለ ፋይል ይዘለላል
                q.put(("cleaned", freed))
            threading.Thread(target=job, daemon=True).start()

        def poll():
            try:
                while True:
                    m = q.get_nowait()
                    if m[0] == "size":
                        rows[m[1]][1].config(text=fmt_size(found[m[1]][0]), fg="#10201a")
                    elif m[0] == "done":
                        tot = sum(v[0] for v in found.values())
                        head.itemconfig(total_id, text=f"{fmt_size(tot)} " + tr("ማጽዳት ይቻላል"))
                        clean_btn.config(state="normal")
                    elif m[0] == "cleaned":
                        head.itemconfig(total_id, text=f"✓ {fmt_size(m[1])} " + tr("ተጸድቷል! ኮምፒውተርዎ ቀሏል"))
                        log(f"[+] ቆሻሻ ፋይል ማጽጃ: {fmt_size(m[1])} ተጸድቷል።")
                        cfg["last_clean"] = time.time()
                        save_config(cfg)
                        for k in rows:
                            rows[k][1].config(text="✓", fg=GREEN)
            except queue.Empty:
                pass
            if d.winfo_exists():
                d.after(120, poll)
        threading.Thread(target=analyze, daemon=True).start()
        poll()

    # ================= ጥበቃዎችን ማስጀመር =================
    def restart_realtime():
        if state["rt"]:
            state["rt"].stop()
        m = RealtimeMonitor(cfg["watch_folders"], scanner, log, alert,
                            ransomware_guard=pro() and cfg.get("ransomware_guard", True))
        m.start()
        state["rt"] = m

    def start_usb():
        if pro():
            m = USBMonitor(scanner, log)
            m.start()
            state["usb"] = m

    def scheduled_scan():  # ከሌላ thread ስለሚጠራ በ events በኩል ብቻ
        events.put(("sched_scan",))

    # ---------- የ events ዙር ----------
    def write(box, msg):
        box.config(state="normal")
        box.insert("end", msg + "\n")
        if int(box.index("end-1c").split(".")[0]) > 3000:
            box.delete("1.0", "500.0")
        box.see("end")
        box.config(state="disabled")

    def refresh_status():
        lic = state["lic"]
        rt_on = bool(state["rt"] and state["rt"].is_alive())
        guard_on = rt_on and state["rt"].guard
        usb_on = bool(state["usb"] and state["usb"].is_alive())
        upd_on = bool(BELETE_SERVER) or (pro() and bool(cfg.get("auth_key")))
        sch = cfg["schedule"]
        last = cfg.get("last_update", 0)
        vals = {
            "rt": ("በርቷል ✓", True) if rt_on else ("ጠፍቷል ✗", False),
            "ransom": ("በርቷል ✓", True) if guard_on else ("ጠፍቷል", False),
            "usb": ("በርቷል ✓", True) if usb_on else ("ጠፍቷል", False),
            "upd": ((("በየ 6 ሰዓቱ ✓ · " if pro() else "በቀን 1 ጊዜ · ")
                     + (datetime.fromtimestamp(last).strftime("%m-%d %H:%M")
                        if last else "ገና አልተዘመነም")), True) if upd_on else
                   (("Auth-Key ያስገቡ" if pro() else "ጠፍቷል"), False),
            "sched": ((f"{'በየቀኑ' if sch['freq'] == 'daily' else WEEKDAYS[int(sch['weekday'])]}"
                       f" {int(sch['hour']):02d}:00"), True) if sch.get("enabled") and pro()
                     else ("ጠፍቷል", False),
            "sigs": (f"{db.count():,} signatures", not db_outdated()) if not db_outdated()
                    else (f"⚠ {db.count():,} · ያረጀ", False),
            "junk": ((f"የጸዳው: {ago(cfg['last_clean'])}" if cfg.get("last_clean") else "ቦታ ያስለቅቁ ›"), True),
            "app": ((f"⬇ {state['newver'][0]} አለ · አዘምን" if state.get("newver") else f"✓ v{VERSION} ወቅታዊ"),
                    not state.get("newver")),
            "quar": (f"{len(quarantine_list())} ፋይሎች", True),
        }
        for k, (lbl, needs_pro) in feature_rows.items():
            text, ok = vals[k]
            if needs_pro and not pro():
                text, ok = "🔒 Pro ያስፈልጋል", False
            lbl.config(text=text, fg=GREEN if ok else (AMBER if needs_pro else RED))
        nv = state.get("newver")
        warn = bool(nv) or db_outdated()
        if pulse["ok"] is not rt_on or state.get("hero_warn") != warn:
            pulse["ok"] = rt_on
            state["hero_warn"] = warn
            draw_hero(rt_on)
        # --- የዝማኔ ምልክቶች (badge) ---
        n_upd = (1 if nv else 0) + (1 if db_outdated() else 0)
        nb.set_badge(t_upd, n_upd)
        notes = notifications()
        draw_bell(len(notes))
        if nv:
            upd_pill.config(text=tr(f"⬇ አዲስ ስሪት {nv[0]}"))
            if not upd_pill.winfo_ismapped():
                upd_pill.pack(side="right", padx=(0, 8), before=help_lbl)
        else:
            upd_pill.pack_forget()
        top_status.config(text=tr("🟢 ተጠብቀዋል") if rt_on else tr("🔴 ጥበቃ ጠፍቷል"),
                          bg="#e3f4ea" if rt_on else "#fde2e2", fg=GREEN if rt_on else RED)
        refresh_updates_page()
        if tray.get("icon"):
            try:
                tray["icon"].title = tr(f"Belete Antivirus · አዲስ ስሪት {nv[0]} አለ") if nv else \
                    tr("Belete Antivirus · ተጠብቋል") if rt_on else tr("Belete Antivirus · ጥበቃ ጠፍቷል")
            except Exception:
                pass
        if rt_on and nv:
            hero_kicker.config(text="⬇ ዝማኔ እየጠበቀ ነው")
            hero_title.config(text="ተጠብቀዋል · አዲስ ስሪት አለ")
            hero_sub.config(text=f"Belete {nv[0]} ወጥቷል። ለተሻለ ጥበቃ አሁን ያዘምኑ (1 ደቂቃ አይፈጅም)።")
            hero_btn.config(text=f"⬇ አዘምን ({nv[0]})", command=lambda: update_now())
        elif rt_on and db_outdated():
            hero_kicker.config(text="⚠ ትኩረት ያስፈልጋል")
            hero_title.config(text="የቫይረስ ዝርዝሩ ያረጀ ነው")
            hero_sub.config(text=f"አዳዲስ ቫይረሶችን ለመለየት ዝርዝሩን ያዘምኑ · {db.count():,} signatures")
            hero_btn.config(text="🔄 አሁን አዘምን",
                            command=lambda: in_thread(update_signatures, db, cfg, log, True))
        elif rt_on:
            hero_kicker.config(text="● ሁሉም ጥበቃዎች በርተዋል")
            hero_title.config(text="ኮምፒውተርዎ ተጠብቋል")
            hero_sub.config(text=f"Real-time ጥበቃ በርቷል · {db.count():,} የቫይረስ signatures · "
                                 f"በማቆያ: {len(quarantine_list())}")
            hero_btn.config(text="⚡ ስማርት ፍተሻ", command=lambda: start_scan("quick"))
        else:
            hero_kicker.config(text="⚠ አደጋ ላይ ነዎት")
            hero_title.config(text="ኮምፒውተርዎ አልተጠበቀም")
            hero_sub.config(text="Real-time ጥበቃ ጠፍቷል። ቫይረሶች ሳይታዩ ሊገቡ ይችላሉ።")
            hero_btn.config(text="🛡 ጥበቃውን አብራ", command=restart_realtime)
        place_hero_buttons()
        plan_badge.config(text=(f"⭐ PRO · እስከ {lic['expires']}" if lic["expires"] else "⭐ PRO")
                          if lic["valid"] else "ነፃ ስሪት · ወደ Pro ይቀይሩ ›")

    tick = {"n": 0}

    def pump():
        try:
            while True:
                ev = events.get_nowait()
                if ev[0] == "log":
                    write(scan_log, ev[1])
                    write(home_log, ev[1])
                    if "[!]" in ev[1]:
                        root.deiconify()
                        root.lift()
                        root.bell()
                elif ev[0] == "progress":
                    _, d, t, p = ev
                    pbar.config(maximum=max(t, 1), value=d)
                    prog_lbl.config(text=f"{d:,} / {t:,}  ·  {str(p)[-90:]}")
                elif ev[0] == "scan_done":
                    state["scanning"] = False
                    stop_btn.config(state="disabled")
                    prog_lbl.config(text="ተጠናቋል ✓")
                    refresh_history()
                    refresh_quarantine()
                    if len(ev) > 1 and ev[1] and root.state() == "normal":
                        show_scan_result(ev[1])
                elif ev[0] == "show":
                    show_window()
                elif ev[0] == "activated":
                    res = ev[1]
                    apply_license(res, cfg["license"])
                    pay_msg.config(text=f"✅ ክፍያው ተሳክቷል! {res['msg']}", foreground=GREEN)
                    show_window()
                    nb.select(t_home)
                    messagebox.showinfo("Belete Antivirus Pro",
                                        f"✅ ክፍያዎ ተሳክቷል!\n{res['msg']}።\nእናመሰግናለን!")
                elif ev[0] == "telebirr_hint":
                    pay_msg.config(text="ለጊዜው በ telebirr ይክፈሉ፤ ከታች ያሉትን 3 ደረጃዎች ይከተሉ። Pro በራሱ ይነቃል።",
                                   foreground=AMBER)
                    alt.config(highlightbackground=GREEN)
                elif ev[0] == "paymsg":
                    pay_msg.config(text=ev[1], foreground=ev[2])
                elif ev[0] == "paymsg_set":
                    messagebox.showinfo("Belete Antivirus", ev[1])
                elif ev[0] == "sched_scan":
                    start_scan("quick" if cfg["schedule"].get("freq") == "daily" else "full")
                elif ev[0] == "newversion":
                    show_new_version(*ev[1:])
                elif ev[0] == "upd_prog":
                    _, g, t = ev
                    pct = g * 100 / t if t else 0
                    app_prog.config(value=pct)
                    app_prog_lbl.config(text=f"{fmt_size(g)} / {fmt_size(t) if t else '?'}  ·  {pct:.0f}%")
                elif ev[0] == "upd_ready":
                    app_prog.config(value=100)
                    install_update(ev[1])
                elif ev[0] == "upd_fail":
                    state["dl_busy"] = False
                    upd_now_btn.config(state="normal")
                    app_prog.pack_forget()
                    app_prog_lbl.pack_forget()
                    refresh_updates_page()
                    if messagebox.askyesno("Belete Antivirus",
                                           f"ራሱ ማውረድ አልተቻለም ({ev[1]})።\nከድረ-ገጹ በ browser ላውርድ?"):
                        webbrowser.open(ev[2])
                elif ev[0] == "do_update":
                    show_window()
                    update_now()
                elif ev[0] == "quick":
                    show_window()
                    start_scan("quick")
                elif ev[0] == "quit":
                    quit_app()
                    return
                elif ev[0] == "alert":
                    root.deiconify()
                    root.lift()
                    root.bell()
                    write(home_log, f"[!!!] {ev[1]}")
                    messagebox.showwarning(ev[1], ev[2])
        except queue.Empty:
            pass
        tick["n"] += 1
        if tick["n"] % 5 == 1:
            refresh_status()
        if tick["n"] % 25 == 1 and not state["scanning"]:
            refresh_quarantine()
        root.after(300, pump)

    # ---------- ጅምር ----------
    refresh_quarantine()
    refresh_history()
    updater = AutoUpdater(db, cfg, log)
    updater.start()
    scheduler = Scheduler(cfg, scheduled_scan, log)
    scheduler.start()
    restart_realtime()
    start_usb()
    log(f"Belete Antivirus {VERSION} ተጀምሯል · {db.count():,} signatures")
    if state["lic"]["valid"]:
        log(f"[🔑] {state['lic']['msg']}")
    elif cfg.get("license"):
        log(f"[-] License: {state['lic']['msg']}")
    if pro() and not cfg.get("auth_key"):
        log("[i] አውቶማቲክ update እንዲሰራ በ '⚙ ቅንብሮች' ውስጥ Auth-Key ያስገቡ።")
    # ---------- System tray (ከሰዓቱ አጠገብ ያለው ምልክት) ----------
    tray = {"icon": None}

    def show_window():
        root.deiconify()
        root.state("normal")
        root.lift()
        root.focus_force()

    def start_tray():
        try:
            import pystray
            from PIL import Image
        except ImportError:
            return False
        try:
            img = Image.open(resource("belete.png"))
        except Exception:
            img = Image.new("RGB", (64, 64), GREEN)
        menu = pystray.Menu(
            pystray.MenuItem(tr("Belete Antivirus ክፈት"), lambda *_: events.put(("show",)), default=True),
            pystray.MenuItem(tr("⚡ ፈጣን ፍተሻ"), lambda *_: events.put(("quick",))),
            pystray.MenuItem(tr("⬇ አዲሱን ስሪት ጫን"), lambda *_: events.put(("do_update",)),
                             visible=lambda _i: bool(state.get("newver"))),
            pystray.MenuItem(tr("ውጣ"), lambda *_: events.put(("quit",))),
        )
        tray["icon"] = pystray.Icon("BeleteAntivirus", img, tr("Belete Antivirus · ተጠብቋል"), menu)
        tray["icon"].run_detached()
        return True

    nb.select(t_home)
    animate()
    has_tray = start_tray()

    # ያልተጠናቀቁ ክፍያዎችን መከታተል (ፕሮግራሙ በክፍያ መሃል ተዘግቶ ከነበረ)
    if BELETE_SERVER and not pro():
        pend = [t for t in cfg.get("pending_tx", []) if time.time() - t["t"] < 86400]
        cfg["pending_tx"] = pend
        save_config(cfg)
        for t in pend:
            in_thread(wait_for_payment, t["tx"], cfg, on_paid, log, None, 20)
        if cfg.get("claim_until", 0) > time.time():  # "ከፍያለሁ" ብሎ ከነበረ መጠበቁን ይቀጥላል
            state["claiming"] = True
            in_thread(wait_for_claim, cfg, on_paid, cfg["claim_until"])
    in_thread(version_loop)
    splash_step(86, "የእውነተኛ ጊዜ ጥበቃ በማስጀመር ላይ...")
    splash_step(100, "ዝግጁ ✓ ኮምፒውተርዎ ተጠብቋል")
    time.sleep(0.25)
    splash_close()
    if "--minimized" in sys.argv:
        if has_tray:
            root.withdraw()
        else:
            root.iconify()
    else:
        root.deiconify()
        root.lift()
        try:
            root.focus_force()
        except tk.TclError:
            pass

    def quit_app():
        for k in ("rt", "usb"):
            if state[k]:
                state[k].stop()
        updater.stop_event.set()
        scheduler.stop_event.set()
        scanner.save_cache()
        if tray["icon"]:
            try:
                tray["icon"].stop()
            except Exception:
                pass
        try:
            single.close()
        except OSError:
            pass
        restarting = state.get("restart") or state.get("updating")
        if state.get("restart"):  # ቋንቋ ሲቀየር ፕሮግራሙን እንደገና ያስጀምራል
            import subprocess
            cmd = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, os.path.abspath(__file__)]
            env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
            flags = 0x00000008 | 0x00000200 if IS_WIN else 0  # DETACHED_PROCESS | NEW_PROCESS_GROUP
            try:
                subprocess.Popen(cmd + ["--relaunch"], close_fds=True, env=env, creationflags=flags)
            except OSError as e:
                log_error("restart", type(e), e, e.__traceback__)
        try:
            root.destroy()
        finally:
            if restarting:  # ፍተሻ ቢኖርም አይጠብቅም፤ አዲሱ ወዲያው እንዲከፈት
                os._exit(0)

    def on_close():
        if has_tray:
            root.withdraw()
            if not cfg.get("tray_hint_shown"):
                cfg["tray_hint_shown"] = True
                save_config(cfg)
                messagebox.showinfo("Belete Antivirus", "ጥበቃው ከበስተጀርባ ይቀጥላል።\n"
                                    "ለመክፈት ከሰዓቱ አጠገብ ያለውን 🛡 ምልክት ይጫኑ።")
        elif messagebox.askyesno("Belete Antivirus", "ጥበቃው ከበስተጀርባ እንዲቀጥል ፕሮግራሙን ልቀንሰው?\n"
                                                      "('No' ከመረጡ ሙሉ በሙሉ ይዘጋል)"):
            root.iconify()
        else:
            quit_app()
    root.protocol("WM_DELETE_WINDOW", on_close)
    pump()
    root.mainloop()


# =====================================================================
#  Command line
# =====================================================================
def main():
    args = [a for a in sys.argv[1:] if a not in ("--minimized", "--relaunch")]
    if not args:
        try:
            run_gui()
        except ImportError:
            print("tkinter አልተገኘም። Python ከ python.org ሲጭኑ 'tcl/tk' መመረጡን ያረጋግጡ።")
            print(__doc__)
        return

    cmd = args[0]
    cfg = load_config()
    db = SignatureDB()
    scanner = Scanner(db, cfg, YaraEngine())
    quar = "--no-quarantine" not in args
    pos = [a for a in args[1:] if not a.startswith("--")]

    if cmd == "scan" and pos:
        r = scanner.scan(pos, auto_quarantine=quar, use_cache="--deep" not in args)
        sys.exit(1 if r["threats"] else 0)
    elif cmd == "update":
        update_signatures(db, cfg, force=True)
    elif cmd == "setkey" and pos:
        cfg["auth_key"] = pos[0]
        save_config(cfg)
        print("Auth-Key ተቀምጧል።")
    elif cmd == "import" and pos:
        print(f"{db.import_file(pos[0])} signatures ተጨምረዋል (ጠቅላላ {db.count()})።")
    elif cmd == "license" and pos:
        res = check_license(pos[0])
        print(res["msg"])
        if res["valid"]:
            cfg["license"] = pos[0]
            save_config(cfg)
    elif cmd == "watch":
        folders = pos or cfg["watch_folders"]
        AutoUpdater(db, cfg, print).start()
        m = RealtimeMonitor(folders, scanner, print,
                            ransomware_guard=is_pro(cfg) and cfg.get("ransomware_guard", True))
        m.start()
        print("ለማቆም Ctrl+C ይጫኑ።")
        try:
            while m.is_alive():
                time.sleep(1)
        except KeyboardInterrupt:
            m.stop()
            m.join(5)
    elif cmd == "usb":
        if not is_pro(cfg):
            print(PRO_MSG)
            return
        drives = pos or list_removable_drives()
        if not drives:
            print("ምንም ፍላሽ አልተገኘም።")
        for d in drives:
            scan_usb(d, scanner, print)
    elif cmd == "version":
        nv = check_new_version()
        print(f"አዲስ ስሪት {nv[0]}: {nv[1]}" if nv else f"የቅርብ ጊዜው ስሪት ({VERSION}) ነው።")
    elif cmd == "buy" and pos:
        import webbrowser
        tx, url = start_checkout(pos[0], pos[1] if len(pos) > 1 else "")
        print("የክፍያ ገጽ:", url)
        webbrowser.open(url)
        ok = wait_for_payment(tx, cfg, lambda r: print("✅", r["msg"]), print)
        print("ተሳክቷል" if ok else "አልተጠናቀቀም")
    elif cmd == "quarantine":
        items = quarantine_list()
        for i in items:
            print(f"{i['id']:>4}  {i['date']}  {i['threat']:<35}  {i['original']}")
        print(f"ጠቅላላ: {len(items)}")
    elif cmd == "restore" and pos:
        print("ተመልሷል:", quarantine_restore(int(pos[0]), cfg))
    elif cmd == "delete" and pos:
        quarantine_delete(int(pos[0]))
        print("ጠፍቷል።")
    elif cmd == "history":
        for r in get_history()[-20:]:
            print(f"{r['date']}  {r['kind']:<5} {r['scanned']:>7,} ፋይሎች  {r['threats']} ቫይረሶች")
    elif cmd == "startup" and pos:
        set_startup(pos[0] == "on")
        print("ተስተካክሏል።")
    elif cmd == "test" and pos:
        os.makedirs(pos[0], exist_ok=True)
        p = os.path.join(pos[0], "eicar_test.com")
        with open(p, "wb") as f:
            f.write(EICAR_STRING)
        print(f"የሙከራ ፋይል ተፈጥሯል: {p} (ምንም ጉዳት የለውም)")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
