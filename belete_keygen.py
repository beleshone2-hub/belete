#!/usr/bin/env python3
"""
Belete Keygen - የ license key ማመንጫ (ለእርስዎ ብቻ! ለደንበኞች አይስጡ)
=====================================================================
1) አንድ ጊዜ ብቻ:  python belete_keygen.py init --patch belete_antivirus.py
   -> private key ይፈጥራል (belete_private.key) እና public key-ውን በ antivirus ውስጥ ይሞላል።
   ⚠ belete_private.key ን በጥንቃቄ ያስቀምጡ (backup ይያዙ)። ከጠፋ አዲስ keys መስጠት አይችሉም፤
     ሌላ ሰው ካገኘው ደግሞ ነፃ Pro keys መስራት ይችላል። GitHub ላይ ፈጽሞ አይጫኑት።

2) ደንበኛ ሲከፍል:  python belete_keygen.py new --name "አበበ ከበደ" --phone 0911xxxxxx --days 365
   -> license key ያትማል፣ እና በ licenses.csv ውስጥ ይመዘግባል።
   --days 0 = ለዘላለም

3) Key ለማረጋገጥ:  python belete_keygen.py check <KEY>

4) Public key-ውን ወደ ሌላ ፋይል ለማስገባት (ለምሳሌ አዲስ ስሪት ወይም የ Android app):
   python belete_keygen.py patch belete_antivirus.py
   python belete_keygen.py patch BeleteAntivirus/app/src/main/java/et/belete/antivirus/core/License.java

5) የሰርቨር አድራሻ ወደ apps ለማስገባት:
   python belete_keygen.py setserver https://YOUR-SERVER belete_antivirus.py BeleteAntivirus/app/src/main/java/et/belete/antivirus/Engine.kt

6) ለሰርቨሩ የሚያስፈልገውን BELETE_PRIVATE_KEY ለማየት:
   python belete_keygen.py showsecret
"""
import argparse
import base64
import csv
import hashlib
import os
import re
import sys
from datetime import datetime, timedelta

PRIVATE_FILE = "belete_private.key"
LEDGER = "licenses.csv"
LICENSE_DOMAIN = b"BELETE-LICENSE-v1"
LICENSE_EPOCH = datetime(2026, 1, 1)
LIFETIME = 0xFFFF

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


def _expand(secret):
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_public(secret):
    return _compress(_mul(_expand(secret)[0], _G))


def ed25519_sign(secret, msg):
    a, prefix = _expand(secret)
    pub = _compress(_mul(a, _G))
    r = _hint(prefix + msg)
    rs = _compress(_mul(r, _G))
    s = (r + _hint(rs + pub + msg) * a) % _L
    return rs + int.to_bytes(s, 32, "little")


# =====================================================================
def load_secret():
    if not os.path.exists(PRIVATE_FILE):
        sys.exit(f"{PRIVATE_FILE} አልተገኘም። መጀመሪያ 'init' ያሂዱ።")
    return bytes.fromhex(open(PRIVATE_FILE).read().strip())


def format_key(raw):
    s = base64.b32encode(raw).decode().rstrip("=")
    return "BLT-" + "-".join(s[i:i + 6] for i in range(0, len(s), 6))


def next_serial():
    if not os.path.exists(LEDGER):
        return 1001
    with open(LEDGER, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return max((int(r["serial"]) for r in rows), default=1000) + 1


def cmd_init(args):
    if os.path.exists(PRIVATE_FILE) and not args.force:
        sys.exit(f"{PRIVATE_FILE} አስቀድሞ አለ። ከዚህ በፊት የሰጧቸው keys እንዳይበላሹ አልተካሁትም "
                 "(በእርግጥ ከፈለጉ --force ይጠቀሙ)።")
    secret = os.urandom(32)
    with open(PRIVATE_FILE, "w") as f:
        f.write(secret.hex())
    pub = ed25519_public(secret).hex()
    print(f"Private key ተፈጥሯል: {os.path.abspath(PRIVATE_FILE)}  ⚠ ሚስጥር ነው!")
    print(f"Public key: {pub}")
    if args.patch:
        patch_file(args.patch, pub)


def patch_file(path, pub):
    src = open(path, encoding="utf-8").read()
    new, n = re.subn(r'LICENSE_PUBLIC_KEY_HEX = "[0-9a-f]*"',
                     f'LICENSE_PUBLIC_KEY_HEX = "{pub}"', src)
    if n != 1:
        sys.exit(f"በ {path} ውስጥ LICENSE_PUBLIC_KEY_HEX አልተገኘም።")
    open(path, "w", encoding="utf-8").write(new)
    print(f"Public key በ {path} ውስጥ ተሞልቷል።")


def cmd_patch(args):
    pub = ed25519_public(load_secret()).hex()
    for path in args.files:
        patch_file(path, pub)


def cmd_setserver(args):
    url = args.url.rstrip("/")
    if not url.startswith("https://") and not url.startswith("http://127.0.0.1") \
            and not url.startswith("http://localhost"):
        sys.exit("አድራሻው በ https:// መጀመር አለበት።")
    for path in args.files:
        src = open(path, encoding="utf-8").read()
        new, n = re.subn(r'BELETE_SERVER = "[^"]*"', f'BELETE_SERVER = "{url}"', src)
        if n != 1:
            sys.exit(f"በ {path} ውስጥ BELETE_SERVER አልተገኘም።")
        open(path, "w", encoding="utf-8").write(new)
        print(f"የሰርቨር አድራሻ በ {path} ውስጥ ተሞልቷል።")


def cmd_showsecret(args):
    print("⚠ ይህ ሚስጥር ነው! በሰርቨሩ BELETE_PRIVATE_KEY ውስጥ ብቻ ያስገቡት:")
    print(load_secret().hex())


def cmd_new(args):
    secret = load_secret()
    serial = next_serial()
    if args.days == 0:
        days, exp = LIFETIME, "ለዘላለም"
    else:
        expd = datetime.now() + timedelta(days=args.days)
        days = (expd - LICENSE_EPOCH).days
        exp = expd.strftime("%Y-%m-%d")
    payload = bytes([1, 1]) + days.to_bytes(2, "big") + serial.to_bytes(4, "big")
    key = format_key(payload + ed25519_sign(secret, LICENSE_DOMAIN + payload))
    new_file = not os.path.exists(LEDGER)
    with open(LEDGER, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["serial", "date", "name", "phone", "expires", "note", "key"])
        w.writerow([serial, datetime.now().strftime("%Y-%m-%d %H:%M"), args.name,
                    args.phone, exp, args.note, key])
    print(f"ደንበኛ #{serial}: {args.name} ({args.phone}) · እስከ: {exp}\n")
    print(key)
    print("\nይህን key ሙሉውን ኮፒ አድርገው ለደንበኛው ይላኩ።")


def cmd_check(args):
    s = re.sub(r"[^A-Z2-7]", "", args.key.upper().replace("BLT", "", 1))
    raw = base64.b32decode(s + "=" * (-len(s) % 8))
    payload, sig = raw[:8], raw[8:]
    pub = ed25519_public(load_secret())
    ok = ed25519_verify(pub, LICENSE_DOMAIN + payload, sig)
    days = int.from_bytes(payload[2:4], "big")
    exp = "ለዘላለም" if days == LIFETIME else (LICENSE_EPOCH + timedelta(days=days)).strftime("%Y-%m-%d")
    print(f"{'ትክክለኛ ✓' if ok else 'የውሸት ✗'}  serial={int.from_bytes(payload[4:8], 'big')}  እስከ={exp}")


def main():
    p = argparse.ArgumentParser(description="Belete Antivirus license ማመንጫ")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("init")
    a.add_argument("--patch", help="public key-ውን የሚሞላበት belete_antivirus.py")
    a.add_argument("--force", action="store_true")
    a.set_defaults(fn=cmd_init)
    b = sub.add_parser("new")
    b.add_argument("--name", required=True)
    b.add_argument("--phone", default="")
    b.add_argument("--days", type=int, default=365)
    b.add_argument("--note", default="", help="ለምሳሌ የ telebirr ደረሰኝ ቁጥር")
    b.set_defaults(fn=cmd_new)
    d = sub.add_parser("patch")
    d.add_argument("files", nargs="+")
    d.set_defaults(fn=cmd_patch)
    e = sub.add_parser("setserver")
    e.add_argument("url")
    e.add_argument("files", nargs="+")
    e.set_defaults(fn=cmd_setserver)
    f = sub.add_parser("showsecret")
    f.set_defaults(fn=cmd_showsecret)
    c = sub.add_parser("check")
    c.add_argument("key")
    c.set_defaults(fn=cmd_check)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
