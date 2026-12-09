#!/usr/bin/env python3
"""CyberWatch: a single-pane cybersecurity news, advisory and vulnerability aggregator.

Pulls RSS/Atom feeds (news, vendor/government advisories, research), the CISA Known
Exploited Vulnerabilities catalog, newly published CVEs from NVD and EPSS exploit
probabilities, stores everything in SQLite and renders output/index.html.

Standard library only (Python 3.8+).  Usage:
    python3 cyberwatch.py            # fetch everything, rebuild dashboard
    python3 cyberwatch.py --render   # rebuild dashboard from the database only
    python3 cyberwatch.py --open     # ...and open it in the browser afterwards
"""
import argparse
import concurrent.futures as cf
import datetime as dt
import email.utils
import gzip
import hashlib
import html
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import traceback
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "data" / "cyberwatch.db"
OUT_PATH = ROOT / "output" / "index.html"
TEMPLATE = ROOT / "template.html"
SOURCES = ROOT / "sources.json"

UA = "Mozilla/5.0 (Macintosh; personal reader) CyberWatch/1.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_API = "https://cveawg.mitre.org/api/cve/"
POC_TREE = "https://api.github.com/repos/nomi-sec/PoC-in-GitHub/git/trees/master?recursive=1"
MSF_META = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_KEY = os.environ.get("NVD_API_KEY", "").strip()
NVD_PAUSE = 0.7 if NVD_KEY else 6.5  # NVD allows 50 req/30s with a key, 5 without
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")

# Window kept on the dashboard
FEED_DAYS = 14
CVE_DAYS = 7


def utcnow():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(d):
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def log(msg):
    print("[%s] %s" % (dt.datetime.now().strftime("%H:%M:%S"), msg), flush=True)


# --------------------------------------------------------------------------- HTTP

def http_get(url, timeout=45, retries=2):
    last = None
    for attempt in range(retries + 1):
        try:
            headers = {"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "gzip"}
            if url.startswith(NVD_URL) and NVD_KEY:
                headers["apiKey"] = NVD_KEY  # free key from nvd.nist.gov: 10x higher rate limit
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read()
                if r.headers.get("Content-Encoding") == "gzip":
                    data = gzip.decompress(data)
                return data
        except Exception as e:  # noqa: BLE001 - report any network failure
            last = e
            if attempt < retries:
                time.sleep(3 * (attempt + 1))
    raise last


# --------------------------------------------------------------------------- parsing helpers

def parse_date(s):
    if not s:
        return None
    s = s.strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
        if d:
            return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
    except (TypeError, ValueError, IndexError):
        pass
    t = s.replace("Z", "+00:00")
    t = re.sub(r"(\.\d+)", "", t)  # drop fractional seconds (3.9 fromisoformat is strict)
    for cand in (t, t[:19], t[:10]):
        try:
            d = dt.datetime.fromisoformat(cand)
            return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def clean_text(s, limit=420):
    if not s:
        return ""
    s = html.unescape(TAG_RE.sub(" ", s))
    s = WS_RE.sub(" ", s).strip()
    return (s[: limit - 1].rstrip() + "…") if len(s) > limit else s


def local(tag):
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def child_text(el, *names):
    for c in el:
        if local(c.tag) in names:
            txt = "".join(c.itertext()).strip()
            if txt:
                return txt
    return ""


def parse_feed(raw):
    """Parse RSS 2.0 / RSS 1.0 / Atom into a list of dicts."""
    # Strip characters that are illegal in XML 1.0 (a common cause of broken feeds)
    raw = re.sub(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]", b"", raw)
    root = ET.fromstring(raw)
    entries = [e for e in root.iter() if local(e.tag) in ("item", "entry")]
    out = []
    for e in entries:
        title = clean_text(child_text(e, "title"), 300)
        link = ""
        for c in e:
            if local(c.tag) == "link":
                href = c.attrib.get("href")
                rel = c.attrib.get("rel", "alternate")
                if href and rel == "alternate":
                    link = href
                    break
                if href and not link:
                    link = href
                elif (c.text or "").strip() and not link:
                    link = c.text.strip()
        guid = child_text(e, "guid", "id") or link or title
        date = parse_date(child_text(e, "pubdate", "published", "updated", "date", "issued", "modified"))
        body = child_text(e, "description", "summary", "encoded", "content")
        full_text = title + " " + html.unescape(TAG_RE.sub(" ", body or ""))
        cves = sorted({c.upper() for c in CVE_RE.findall(full_text)})
        out.append({"title": title or "(untitled)", "link": link, "guid": guid,
                    "published": date, "summary": clean_text(body), "cves": cves})
    return out


# --------------------------------------------------------------------------- database

SCHEMA = """
CREATE TABLE IF NOT EXISTS items(
  id TEXT PRIMARY KEY, source TEXT, category TEXT, title TEXT, link TEXT,
  summary TEXT, published TEXT, first_seen TEXT, cves TEXT);
CREATE INDEX IF NOT EXISTS items_pub ON items(published);
CREATE TABLE IF NOT EXISTS kev(
  cve TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT, description TEXT,
  date_added TEXT, due_date TEXT, ransomware TEXT, action TEXT, cwes TEXT, notes TEXT,
  first_seen TEXT);
CREATE TABLE IF NOT EXISTS cves(
  cve TEXT PRIMARY KEY, published TEXT, modified TEXT, status TEXT, description TEXT,
  score REAL, severity TEXT, vector TEXT, cvss_version TEXT, cwes TEXT, vendor TEXT,
  product TEXT, refs TEXT, first_seen TEXT);
CREATE INDEX IF NOT EXISTS cves_pub ON cves(published);
CREATE TABLE IF NOT EXISTS epss(cve TEXT PRIMARY KEY, epss REAL, percentile REAL, date TEXT);
CREATE TABLE IF NOT EXISTS sources(
  name TEXT PRIMARY KEY, category TEXT, url TEXT, last_ok TEXT, last_attempt TEXT,
  last_error TEXT, last_count INTEGER);
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, started TEXT, finished TEXT, stats TEXT);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS adp(
  cve TEXT PRIMARY KEY, exploitation TEXT, automatable TEXT, impact TEXT, checked TEXT);
CREATE TABLE IF NOT EXISTS poc(cve TEXT PRIMARY KEY, path TEXT);
CREATE TABLE IF NOT EXISTS msf(cve TEXT PRIMARY KEY, modules TEXT);
"""


def db_connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def meta_get(con, key, default=None):
    r = con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def meta_set(con, key, value):
    con.execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", (key, value))


def record_source(con, name, category, url, now, count=None, error=None):
    prev = con.execute("SELECT last_ok FROM sources WHERE name=?", (name,)).fetchone()
    last_ok = iso(now) if error is None else (prev["last_ok"] if prev else None)
    con.execute("INSERT OR REPLACE INTO sources VALUES(?,?,?,?,?,?,?)",
                (name, category, url, last_ok, iso(now), error, count))


# --------------------------------------------------------------------------- collectors

def parse_xsa(raw):
    """Xen Security Advisories JSON (xenbits.xen.org/xsa/xsa.json)."""
    data = json.loads(raw)
    xsas = data[0]["xsas"] if isinstance(data, list) and data and "xsas" in data[0] else data
    out = []
    for x in sorted(xsas, key=lambda i: i.get("public_time") or "", reverse=True):
        num = x.get("xsa")
        title = "XSA-%s: %s" % (num, x.get("title", ""))
        cves = sorted({c.upper() for c in x.get("cve", []) or []})
        out.append({"title": clean_text(title, 300), "link": "https://xenbits.xen.org/xsa/advisory-%s.html" % num,
                    "guid": "xsa-%s" % num, "published": parse_date((x.get("public_time") or "").replace(" ", "T")),
                    "summary": "Xen Security Advisory %s. Affects: %s" % (
                        num, ", ".join(sorted({f.get("project") or "" for f in x.get("files", [])} - {""})) or "Xen"),
                    "cves": cves})
    return out


def parse_ghsa(raw):
    """GitHub repository security advisories (api.github.com/repos/<o>/<r>/security-advisories)."""
    out = []
    for a in json.loads(raw):
        cves = [a["cve_id"].upper()] if a.get("cve_id") else []
        sev = (a.get("severity") or "").capitalize()
        title = (a.get("summary") or a.get("ghsa_id")) + (" (Severity: %s)" % sev if sev else "")
        if cves:
            title = cves[0] + " " + title
        out.append({"title": clean_text(title, 300), "link": a.get("html_url"), "guid": a.get("ghsa_id"),
                    "published": parse_date(a.get("published_at")), "summary": clean_text(a.get("description") or ""),
                    "cves": sorted(set(cves) | {c.upper() for c in CVE_RE.findall(a.get("description") or "")})})
    return out


PARSERS = {"rss": parse_feed, "xsa": parse_xsa, "ghsa": parse_ghsa}


def fetch_feeds(con, feeds, now):
    def one(f):
        try:
            return f, PARSERS[f.get("format", "rss")](http_get(f["url"])), None
        except Exception as e:  # noqa: BLE001
            return f, None, "%s: %s" % (type(e).__name__, e)

    new = 0
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for f, entries, err in ex.map(one, feeds):
            if err:
                log("  ! %-24s %s" % (f["name"], err))
                record_source(con, f["name"], f["category"], f["url"], now, error=err)
                continue
            entries = entries[: f.get("max_items", 100)]
            added = 0
            for e in entries:
                iid = hashlib.sha1((f["name"] + "|" + (e["guid"] or e["link"])).encode()).hexdigest()
                pub = e["published"] or now
                if pub > now + dt.timedelta(days=1):  # bogus future dates
                    pub = now
                cur = con.execute(
                    "INSERT OR IGNORE INTO items VALUES(?,?,?,?,?,?,?,?,?)",
                    (iid, f["name"], f["category"], e["title"], e["link"], e["summary"],
                     iso(pub), iso(now), json.dumps(e["cves"])))
                added += cur.rowcount
            new += added
            record_source(con, f["name"], f["category"], f["url"], now, count=len(entries))
            log("  ✓ %-24s %3d items, %3d new" % (f["name"], len(entries), added))
    return new


def fetch_kev(con, now):
    data = json.loads(http_get(KEV_URL, timeout=60))
    for v in data.get("vulnerabilities", []):
        con.execute(
            """INSERT INTO kev VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(cve) DO UPDATE SET vendor=excluded.vendor, product=excluded.product,
               name=excluded.name, description=excluded.description, due_date=excluded.due_date,
               ransomware=excluded.ransomware, action=excluded.action, cwes=excluded.cwes,
               notes=excluded.notes""",
            (v["cveID"], v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"),
             v.get("shortDescription"), v.get("dateAdded"), v.get("dueDate"),
             v.get("knownRansomwareCampaignUse"), v.get("requiredAction"),
             json.dumps(v.get("cwes", [])), v.get("notes"), iso(now)))
    count = len(data.get("vulnerabilities", []))
    record_source(con, "CISA KEV", "vuln", KEV_URL, now, count=count)
    log("  ✓ CISA KEV catalog         %d entries (catalog %s)" % (count, data.get("catalogVersion")))


def _best_metric(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        ms = metrics.get(key) or []
        if not ms:
            continue
        ms = sorted(ms, key=lambda m: m.get("type") != "Primary")  # prefer NVD's own score
        d = ms[0].get("cvssData", {})
        sev = d.get("baseSeverity") or ms[0].get("baseSeverity")
        return d.get("baseScore"), sev, d.get("vectorString"), d.get("version")
    return None, None, None, None


def _store_cve(con, c, now):
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    score, sev, vector, ver = _best_metric(c.get("metrics", {}))
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})
    vendor = product = None
    for a in c.get("affected", []) or []:
        for ad in a.get("affectedData", []) or []:
            vendor, product = ad.get("vendor"), ad.get("product")
            break
        if vendor:
            break
    if not vendor:  # fall back to the first CPE
        for cfg in c.get("configurations", []):
            for n in cfg.get("nodes", []):
                for m in n.get("cpeMatch", []):
                    parts = m.get("criteria", "").split(":")
                    if len(parts) > 5:
                        vendor, product = parts[3].replace("_", " "), parts[4].replace("_", " ")
                        break
                if vendor:
                    break
            if vendor:
                break
    refs = [r["url"] for r in c.get("references", [])][:6]
    con.execute(
        """INSERT INTO cves VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(cve) DO UPDATE SET modified=excluded.modified, status=excluded.status,
           description=excluded.description, score=excluded.score, severity=excluded.severity,
           vector=excluded.vector, cvss_version=excluded.cvss_version, cwes=excluded.cwes,
           vendor=excluded.vendor, product=excluded.product, refs=excluded.refs""",
        (c["id"], c.get("published", "")[:19] + "Z", c.get("lastModified", "")[:19] + "Z",
         c.get("vulnStatus"), clean_text(desc, 600), score, (sev or "").upper() or None, vector,
         ver, json.dumps(cwes), vendor, product, json.dumps(refs), iso(now)))


def _nvd_fmt(d):
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def month_from(now):
    """Start of the 'This month' window: 1st of the current UTC month, minus a day so viewers
    ahead of UTC (e.g. Taipei) still get their whole local month."""
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0) - dt.timedelta(days=1)


def fetch_nvd(con, now, backfill_days):
    last = parse_date(meta_get(con, "nvd_last_end"))
    start = (last - dt.timedelta(hours=2)) if last else now - dt.timedelta(days=backfill_days)
    # Make sure the whole current month is covered (for the "This month" tab)
    need = month_from(now)
    covered = parse_date(meta_get(con, "nvd_covered_from"))
    if covered is None or covered > need:
        start = min(start, need)
    start = max(start, now - dt.timedelta(days=119))  # API limit: 120-day ranges
    total_seen, idx = 0, 0
    while True:
        q = urllib.parse.urlencode({"pubStartDate": _nvd_fmt(start), "pubEndDate": _nvd_fmt(now),
                                    "resultsPerPage": 2000, "startIndex": idx})
        data = json.loads(http_get(NVD_URL + "?" + q, timeout=120, retries=3))
        vulns = data.get("vulnerabilities", [])
        for v in vulns:
            _store_cve(con, v["cve"], now)
        total_seen += len(vulns)
        idx += len(vulns)
        if not vulns or idx >= data.get("totalResults", 0):
            break
        time.sleep(NVD_PAUSE)  # stay within NVD's rate limit
    meta_set(con, "nvd_last_end", iso(now))
    if covered is None or start < covered:
        meta_set(con, "nvd_covered_from", iso(start))
    record_source(con, "NVD (new CVEs)", "vuln", NVD_URL, now, count=total_seen)
    log("  ✓ NVD new CVEs             %d CVEs published since %s" % (total_seen, iso(start)))


def fetch_missing_cves(con, now, limit=25):
    """Look up CVEs in recent KEV additions / news that we don't yet have NVD details for."""
    since = iso(now - dt.timedelta(days=CVE_DAYS))
    kev_since = iso(now - dt.timedelta(days=30))[:10]
    have = {r["cve"] for r in con.execute("SELECT cve FROM cves")}
    kev_recent = [r["cve"] for r in con.execute(
        "SELECT cve FROM kev WHERE date_added>=? ORDER BY date_added DESC", (kev_since,))]
    mentioned = set()
    for r in con.execute("SELECT cves FROM items WHERE published>=?", (since,)):
        mentioned.update(json.loads(r["cves"] or "[]"))
    missing = [c for c in kev_recent if c not in have and CVE_RE.fullmatch(c)]  # exploited CVEs first; skip placeholders like "EMBARGOED"
    missing += sorted((c for c in mentioned - have - set(missing) if CVE_RE.fullmatch(c)), reverse=True)
    missing = missing[:limit]
    got = 0
    for cve in missing:
        try:
            data = json.loads(http_get(NVD_URL + "?cveId=" + cve, timeout=60, retries=1))
            for v in data.get("vulnerabilities", []):
                _store_cve(con, v["cve"], now)
                got += 1
        except Exception as e:  # noqa: BLE001
            log("  ! NVD lookup %s failed: %s" % (cve, e))
        time.sleep(NVD_PAUSE)
    if missing:
        log("  ✓ NVD lookups for CVEs in the news: %d/%d" % (got, len(missing)))


def fetch_epss(con, now, cfg=None):
    since = iso(now - dt.timedelta(days=CVE_DAYS))
    want = set(month_vendor_cves(con, cfg or {}, now))
    for r in con.execute("SELECT cve FROM cves WHERE published>=? AND (score>=7 OR score IS NULL)", (since,)):
        want.add(r["cve"])
    for r in con.execute("SELECT cve FROM kev"):
        want.add(r["cve"])
    for r in con.execute("SELECT cves FROM items WHERE published>=?", (since,)):
        want.update(json.loads(r["cves"] or "[]"))
    want = sorted(want)
    got = 0
    for i in range(0, len(want), 100):
        batch = want[i:i + 100]
        try:
            data = json.loads(http_get(EPSS_URL + "?" + urllib.parse.urlencode(
                {"cve": ",".join(batch), "limit": 100}), timeout=60))
            for d in data.get("data", []):
                con.execute("INSERT OR REPLACE INTO epss VALUES(?,?,?,?)",
                            (d["cve"], float(d["epss"]), float(d["percentile"]), d.get("date")))
                got += 1
        except Exception as e:  # noqa: BLE001
            log("  ! EPSS batch failed: %s" % e)
    record_source(con, "FIRST EPSS", "vuln", EPSS_URL, now, count=got)
    log("  ✓ FIRST EPSS scores        %d CVEs scored" % got)


def _signal_candidates(con, now):
    """CVEs worth enriching: recent High+/unscored CVEs, KEV additions (90d), CVEs in the news."""
    since = iso(now - dt.timedelta(days=CVE_DAYS))
    want = {r["cve"] for r in con.execute(
        "SELECT cve FROM cves WHERE published>=? AND (score>=7 OR score IS NULL)", (since,))}
    want |= {r["cve"] for r in con.execute(
        "SELECT cve FROM kev WHERE date_added>=?", (iso(now - dt.timedelta(days=90))[:10],))}
    for r in con.execute("SELECT cves FROM items WHERE published>=?", (iso(now - dt.timedelta(days=FEED_DAYS)),)):
        want.update(json.loads(r["cves"] or "[]"))
    return want


def fetch_adp(con, now, limit=2500):
    """CISA's ADP container on cve.org: SSVC exploitation / automatable / technical impact."""
    want = _signal_candidates(con, now)
    checked = {r["cve"]: (r["checked"], r["exploitation"]) for r in con.execute("SELECT * FROM adp")}
    stale = iso(now - dt.timedelta(days=2))
    todo = []
    for c in sorted(want, reverse=True):
        prev = checked.get(c)
        # (re)check if never checked, or no verdict yet and last check is >2 days old
        if prev is None or (prev[1] in (None, "", "none") and prev[0] < stale):
            todo.append(c)
    todo = todo[:limit]

    def one(cve):
        try:
            d = json.loads(http_get(CVE_API + cve, timeout=30, retries=1))
        except Exception as e:  # noqa: BLE001
            return cve, None, str(e)
        ex = au = ti = None
        for a in d.get("containers", {}).get("adp", []) or []:
            for m in a.get("metrics", []) or []:
                o = (m.get("other") or {})
                if o.get("type") != "ssvc":
                    continue
                for opt in (o.get("content") or {}).get("options", []):
                    ex = opt.get("Exploitation", ex)
                    au = opt.get("Automatable", au)
                    ti = opt.get("Technical Impact", ti)
        return cve, (ex, au, ti), None

    got = errs = 0
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        for cve, res, err in ex.map(one, todo):
            if err:
                errs += 1
                continue
            con.execute("INSERT OR REPLACE INTO adp VALUES(?,?,?,?,?)", (cve, res[0], res[1], res[2], iso(now)))
            got += 1 if res[0] else 0
    record_source(con, "CISA SSVC (cve.org ADP)", "vuln", CVE_API, now, count=len(todo) - errs,
                  error=("%d/%d lookups failed" % (errs, len(todo))) if todo and errs > len(todo) / 2 else None)
    log("  ✓ CISA SSVC verdicts       %d checked, %d with a verdict, %d errors" % (len(todo), got, errs))


def fetch_exploit_refs(con, now):
    """Public proof-of-concept repos (nomi-sec/PoC-in-GitHub) and Metasploit modules."""
    tree = json.loads(http_get(POC_TREE, timeout=90))
    rows = []
    for t in tree.get("tree", []):
        m = re.match(r"^\d{4}/(CVE-\d{4}-\d{4,7})\.json$", t.get("path", ""))
        if m:
            rows.append((m.group(1), t["path"]))
    if rows:
        con.execute("DELETE FROM poc")
        con.executemany("INSERT OR REPLACE INTO poc VALUES(?,?)", rows)
    record_source(con, "PoC-in-GitHub", "vuln", "https://github.com/nomi-sec/PoC-in-GitHub", now, count=len(rows))
    log("  ✓ Public PoC index         %d CVEs with GitHub PoCs" % len(rows))

    meta = json.loads(http_get(MSF_META, timeout=120))
    mods = {}
    for m in meta.values():
        for ref in m.get("references", []) or []:
            if ref.upper().startswith("CVE-"):
                mods.setdefault(ref.upper(), []).append(m.get("fullname") or m.get("name"))
    if mods:
        con.execute("DELETE FROM msf")
        con.executemany("INSERT OR REPLACE INTO msf VALUES(?,?)",
                        [(c, json.dumps(sorted(set(v))[:5])) for c, v in mods.items()])
    record_source(con, "Metasploit modules", "vuln", "https://github.com/rapid7/metasploit-framework", now, count=len(mods))
    log("  ✓ Metasploit modules       %d CVEs with modules" % len(mods))


STOP = set("""a an the and or of to in on for with by from at as is are was were be been it its this that
these those new now over after into via how why what who your you our we their has have had not no but
can will may more than up out about amid says said report reports warns warning patch patches patched
update updates fix fixes fixed flaw flaws bug bugs vulnerability vulnerabilities security attack attacks
attackers hackers hacker exploit exploited exploiting exploitation critical high severity zero day
zero-day cve""".split())


def _tokens(title):
    words = re.findall(r"[a-z0-9][a-z0-9\-\.]+", title.lower())
    out = set()
    for w in words:
        w = w.strip(".-")
        if len(w) < 3 or w in STOP:
            continue
        if w.endswith("s") and len(w) > 4 and not w.endswith("ss"):
            w = w[:-1]
        out.add(w)
    return out


def group_stories(items):
    """Cluster news/research items that cover the same story (title overlap / shared CVEs, ≤4 days)."""
    pool = [it for it in items if it["cat"] != "advisory"]
    for it in pool:
        it["_tok"] = _tokens(it["title"])
        it["_t"] = parse_date(it["pub"])
    groups = []  # list of (lead item, tokens union, cve set)
    for it in sorted(pool, key=lambda x: x["_t"], reverse=True):
        best, best_score = None, 0.0
        for g in groups:
            lead = g[0]
            if abs((lead["_t"] - it["_t"]).total_seconds()) > 4 * 86400 or lead["src"] == it["src"]:
                continue
            shared = len(it["_tok"] & g[1])
            union = len(it["_tok"] | lead["_tok"]) or 1
            jac = len(it["_tok"] & lead["_tok"]) / union
            same_cve = bool(set(it["cves"]) & g[2])
            score = jac + (0.3 if same_cve else 0)
            if (jac >= 0.34 and shared >= 3) or (same_cve and shared >= 2) or score >= 0.5:
                if score > best_score:
                    best, best_score = g, score
        if best:
            it["grp"] = best[0]["id"]
            best[1].update(it["_tok"])
            best[2].update(it["cves"])
        else:
            it["grp"] = it["id"]
            groups.append((it, set(it["_tok"]), set(it["cves"])))
    for it in pool:
        it.pop("_tok", None)
        it.pop("_t", None)


# --------------------------------------------------------------------------- rendering

def build_payload(con, cfg):
    now = utcnow()
    feed_since = iso(now - dt.timedelta(days=FEED_DAYS))
    cve_since = iso(now - dt.timedelta(days=CVE_DAYS))
    runs = [dict(r) for r in con.execute("SELECT * FROM runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 2")]
    epss = {r["cve"]: [round(r["epss"], 5), round(r["percentile"], 4)] for r in con.execute("SELECT * FROM epss")}

    feed_vendor = {f["name"]: f["vendor"] for f in cfg.get("feeds", []) if f.get("vendor")}
    items = [{"id": r["id"], "src": r["source"], "cat": r["category"], "title": r["title"], "ven": feed_vendor.get(r["source"]),
              "link": r["link"], "sum": r["summary"], "pub": r["published"], "seen": r["first_seen"],
              "cves": json.loads(r["cves"] or "[]")}
             for r in con.execute("SELECT * FROM items WHERE published>=? ORDER BY published DESC", (feed_since,))]

    kev = [{"cve": r["cve"], "vendor": r["vendor"], "product": r["product"], "name": r["name"],
            "desc": r["description"], "added": r["date_added"], "due": r["due_date"],
            "ransom": r["ransomware"], "action": r["action"], "cwes": json.loads(r["cwes"] or "[]")}
           for r in con.execute("SELECT * FROM kev ORDER BY date_added DESC, cve DESC")]
    kev_ids = {k["cve"] for k in kev}

    mentioned = set()
    for it in items:
        mentioned.update(it["cves"])
    month_ids = set(month_vendor_cves(con, cfg, now))
    cves = [{"cve": r["cve"], "pub": r["published"], "status": r["status"], "desc": r["description"],
             "score": r["score"], "sev": r["severity"], "vector": r["vector"], "ver": r["cvss_version"],
             "cwes": json.loads(r["cwes"] or "[]"), "vendor": r["vendor"], "product": r["product"],
             "refs": json.loads(r["refs"] or "[]"), "seen": r["first_seen"]}
            for r in con.execute("SELECT * FROM cves ORDER BY published DESC")
            if r["published"] >= cve_since or r["cve"] in mentioned or r["cve"] in kev_ids or r["cve"] in month_ids]
    # Keep the payload lean: drop old/low-severity CVEs unless referenced elsewhere.
    # This month's vendor CVEs (any severity) are kept for the "This month" tab; "mo" marks
    # the ones that only exist for that tab so the other views keep their 7-day scope.
    def regular(c):
        return (c["pub"] >= cve_since and ((c["score"] or 0) >= 7 or c["score"] is None)
                or c["cve"] in mentioned or c["cve"] in kev_ids)
    cves = [c for c in cves if regular(c) or c["cve"] in month_ids]
    for c in cves:
        if not regular(c):
            c["mo"] = 1

    group_stories(items)
    # Feeds marked "bundle" (e.g. MSRC posts one item per CVE) collapse into one entry per day
    bundled = {f["name"] for f in cfg.get("feeds", []) if f.get("bundle")}
    for it in items:
        if it["src"] in bundled:
            it["grp"] = "bundle|%s|%s" % (it["src"], it["pub"][:10])
            it["bundle"] = 1
    known = kev_ids | {c["cve"] for c in cves} | mentioned
    adp = {r["cve"]: [r["exploitation"], r["automatable"], r["impact"]]
           for r in con.execute("SELECT * FROM adp WHERE exploitation IS NOT NULL") if r["cve"] in known}
    poc = {r["cve"]: r["path"] for r in con.execute("SELECT * FROM poc") if r["cve"] in known}
    msf = {r["cve"]: json.loads(r["modules"]) for r in con.execute("SELECT * FROM msf") if r["cve"] in known}
    epss = {k: v for k, v in epss.items() if k in known}

    sources = [dict(r) for r in con.execute("SELECT * FROM sources ORDER BY category, name")]
    return {"generated": iso(now), "lastRun": runs[0] if runs else None,
            "prevRun": runs[1] if len(runs) > 1 else None, "watchlist": cfg.get("watchlist", []),
            "month_from": iso(month_from(now)), "assets": cfg.get("assets", []), "focus": cfg.get("focus", True), "items": items, "kev": kev, "cves": cves, "epss": epss,
            "adp": adp, "poc": poc, "msf": msf, "sources": sources}


def render(con, cfg):
    payload = build_payload(con, cfg)
    blob = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).replace("</", "<\\/")
    page = TEMPLATE.read_text(encoding="utf-8").replace("/*__CYBERWATCH_DATA__*/null", blob)
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT_PATH.with_suffix(".tmp")
    tmp.write_text(page, encoding="utf-8")
    tmp.replace(OUT_PATH)
    log("Dashboard written: %s (%d items, %d KEV, %d CVEs, %.1f MB)" % (
        OUT_PATH, len(payload["items"]), len(payload["kev"]), len(payload["cves"]),
        OUT_PATH.stat().st_size / 1e6))
    return payload


def asset_matcher(cfg):
    """Same whole-word, case-insensitive matching the dashboard uses for the 'assets' list."""
    pats = []
    for a in cfg.get("assets", []):
        for t in a.get("match", []):
            pats.append(r"(?:^|[^a-z0-9])" + re.escape(t.lower()) + r"(?:$|[^a-z0-9])")
    if not pats:
        return None
    rx = re.compile("|".join(pats))
    return lambda *texts: bool(rx.search(" | ".join(t for t in texts if t).lower()))


def month_vendor_cves(con, cfg, now):
    """CVEs published this month that match one of the vendors in sources.json."""
    hit = asset_matcher(cfg)
    if not hit:
        return []
    return [r["cve"] for r in con.execute("SELECT cve, vendor, product, description FROM cves WHERE published>=?",
                                          (iso(month_from(now)),))
            if hit(r["vendor"], r["product"], None if r["vendor"] else r["description"])]


def focus_stats(con, cfg, now, run_start):
    """Counts for the morning notification, limited to the user's vendors."""
    hit = asset_matcher(cfg)
    if not hit:
        return None
    kev_new = [r for r in con.execute("SELECT * FROM kev WHERE first_seen=?", (run_start,))
               if hit(r["vendor"], r["product"], r["name"])]
    kev_week = [r for r in con.execute("SELECT * FROM kev WHERE date_added>=?", (iso(now - dt.timedelta(days=7))[:10],))
                if hit(r["vendor"], r["product"], r["name"])]
    crit = [r for r in con.execute("SELECT * FROM cves WHERE first_seen=? AND score>=9 AND published>=?",
                                   (run_start, iso(now - dt.timedelta(days=3))))
            if hit(r["vendor"], r["product"], None if r["vendor"] else r["description"])]
    vendor_feeds = {f["name"] for f in cfg.get("feeds", []) if f.get("vendor")}
    stories = [r for r in con.execute("SELECT * FROM items WHERE first_seen=?", (run_start,))
               if r["source"] in vendor_feeds or hit(r["title"], r["summary"])]
    return {"kev_new": len(kev_new), "kev_week": len(kev_week), "crit": len(crit), "stories": len(stories),
            "kev_names": ["%s %s" % (r["vendor"], r["product"]) for r in kev_new][:3]}


def notify(title, msg):
    if sys.platform != "darwin":
        return
    script = 'display notification %s with title %s' % (json.dumps(msg), json.dumps(title))
    subprocess.run(["osascript", "-e", script], check=False, capture_output=True)


# --------------------------------------------------------------------------- main

def run(args):
    cfg = json.loads(SOURCES.read_text(encoding="utf-8"))
    con = db_connect()
    now = utcnow()
    if args.render:
        render(con, cfg)
        return
    run_id = con.execute("INSERT INTO runs(started) VALUES(?)", (iso(now),)).lastrowid
    con.commit()
    kev_before = con.execute("SELECT COUNT(*) FROM kev").fetchone()[0]
    stats = {"errors": []}

    steps = [("feeds", lambda: stats.__setitem__("new_items", fetch_feeds(con, cfg["feeds"], now))),
             ("kev", lambda: fetch_kev(con, now))]
    if not args.no_nvd:
        steps += [("nvd", lambda: fetch_nvd(con, now, args.backfill_days)),
                  ("nvd-lookups", lambda: fetch_missing_cves(con, now))]
    steps += [("epss", lambda: fetch_epss(con, now, cfg)),
              ("exploit-refs", lambda: fetch_exploit_refs(con, now)),
              ("ssvc", lambda: fetch_adp(con, now))]

    for name, fn in steps:
        log("Fetching %s…" % name)
        try:
            fn()
            con.commit()
        except Exception as e:  # noqa: BLE001 - one broken source must not stop the run
            con.rollback()
            msg = "%s: %s" % (type(e).__name__, e)
            stats["errors"].append({name: msg})
            log("  ! %s failed: %s" % (name, msg))
            labels = {"kev": "CISA KEV", "nvd": "NVD (new CVEs)", "epss": "FIRST EPSS",
                      "exploit-refs": "PoC-in-GitHub", "ssvc": "CISA SSVC (cve.org ADP)"}
            if name in labels:
                label = labels[name]
                record_source(con, label, "vuln", "", now, error=msg)
                con.commit()
            if args.verbose:
                traceback.print_exc()

    stats["new_kev"] = con.execute("SELECT COUNT(*) FROM kev").fetchone()[0] - kev_before if kev_before else 0
    stats["new_cves"] = con.execute("SELECT COUNT(*) FROM cves WHERE first_seen=?", (iso(now),)).fetchone()[0]
    stats["new_crit"] = con.execute("SELECT COUNT(*) FROM cves WHERE first_seen=? AND score>=9 AND published>=?",
        (iso(now), iso(now - dt.timedelta(days=3)))).fetchone()[0]
    con.execute("UPDATE runs SET finished=?, stats=? WHERE id=?", (iso(utcnow()), json.dumps(stats), run_id))
    # Housekeeping: keep 90 days of feed items and 60 days of CVEs
    con.execute("DELETE FROM items WHERE published < ?", (iso(now - dt.timedelta(days=90)),))
    con.execute("DELETE FROM cves WHERE published < ? AND cve NOT IN (SELECT cve FROM kev)",
                (iso(now - dt.timedelta(days=60)),))
    con.commit()
    render(con, cfg)

    fs = focus_stats(con, cfg, now, iso(now)) if cfg.get("focus", True) else None
    if fs is not None:
        if fs["kev_new"]:
            summary = "⚠ %d new KEV on your vendors (%s) · " % (fs["kev_new"], ", ".join(fs["kev_names"]))
        else:
            summary = "No new KEV on your vendors · "
        summary += "%d critical CVEs · %d stories on your vendors" % (fs["crit"], fs["stories"])
    else:
        summary = "%d new KEV · %d new critical CVEs · %d new stories" % (
            stats["new_kev"], stats["new_crit"], stats.get("new_items", 0))
    if stats["errors"]:
        summary += " · %d source error(s)" % len(stats["errors"])
    log("Done: " + summary)
    if args.notify:
        notify("CyberWatch morning briefing ready", summary)
    if args.open:
        subprocess.run(["open", str(OUT_PATH)], check=False)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--render", action="store_true", help="only rebuild the dashboard from the database")
    p.add_argument("--no-nvd", action="store_true", help="skip the (slow) NVD CVE download")
    p.add_argument("--backfill-days", type=int, default=7, help="days of CVEs to pull on first run")
    p.add_argument("--notify", action="store_true", help="show a macOS notification when finished")
    p.add_argument("--open", action="store_true", help="open the dashboard when finished")
    p.add_argument("-v", "--verbose", action="store_true")
    run(p.parse_args())


if __name__ == "__main__":
    main()
