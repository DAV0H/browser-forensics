#!/usr/bin/env python3
"""
browser_forensics.py - Build a timeline from Chrome/Edge/Brave and Firefox history.

Extracts:
  - Page visits with timestamps and how the user got there (typed, link, reload...)
  - Downloads: file path, source URL, size, and whether the browser flagged it
  - Search terms typed into Google, Bing, DuckDuckGo, YouTube and others
Then merges everything into one sorted timeline (CSV) and prints a summary:
date range, top domains, downloads, searches, and suspicious items.

Usage:
  python3 browser_forensics.py --auto                      # find profiles on this machine
  python3 browser_forensics.py --chrome /path/to/History
  python3 browser_forensics.py --firefox /path/to/places.sqlite
  python3 browser_forensics.py --auto --since 2026-12-01 --until 2026-12-07 -o timeline.csv
  python3 browser_forensics.py --auto --grep invoice

Databases are copied to a temp folder before reading, so the original
evidence is never modified (and it works while the browser is open).

Standard library only.
"""

import argparse
import csv
import glob
import ipaddress
import os
import shutil
import sqlite3
import sys
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# Chrome: low byte of visits.transition
CHROME_TRANSITIONS = {0: "link", 1: "typed", 2: "bookmark", 3: "subframe",
                      4: "subframe", 5: "generated", 6: "start_page",
                      7: "form_submit", 8: "reload", 9: "keyword", 10: "keyword"}
# Firefox: moz_historyvisits.visit_type
FIREFOX_TRANSITIONS = {1: "link", 2: "typed", 3: "bookmark", 4: "embed",
                       5: "redirect", 6: "redirect", 7: "download",
                       8: "framed_link", 9: "reload"}
CHROME_DL_STATE = {0: "in progress", 1: "complete", 2: "cancelled", 3: "interrupted"}

SEARCH_ENGINES = {"google.": "q", "bing.com": "q", "duckduckgo.com": "q",
                  "search.yahoo.com": "p", "youtube.com": "search_query",
                  "search.brave.com": "q", "yandex.": "text", "baidu.com": "wd"}

RISKY_EXT = {".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
             ".hta", ".jar", ".iso", ".img", ".lnk", ".dll", ".apk", ".sh",
             ".docm", ".xlsm"}
ARCHIVES = {".zip", ".rar", ".7z"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".mp4"}


# --------------------------------------------------------------------------
# Time helpers
# --------------------------------------------------------------------------
def chrome_time(us):
    """Chrome/WebKit time: microseconds since 1601-01-01 UTC."""
    if not us:
        return None
    try:
        return CHROME_EPOCH + timedelta(microseconds=int(us))
    except (OverflowError, ValueError):
        return None


def firefox_time(us):
    """Firefox PRTime: microseconds since 1970-01-01 UTC."""
    if not us:
        return None
    try:
        return datetime.fromtimestamp(int(us) / 1_000_000, tz=timezone.utc)
    except (OverflowError, ValueError, OSError):
        return None


# --------------------------------------------------------------------------
# Safe database access
# --------------------------------------------------------------------------
def open_copy(path, tmpdir):
    """Copy a SQLite DB (and its -wal/-shm journal) and open the copy read-only."""
    base = os.path.join(tmpdir, f"{len(os.listdir(tmpdir))}_{os.path.basename(path)}")
    shutil.copy2(path, base)
    for suffix in ("-wal", "-shm", "-journal"):
        if os.path.exists(path + suffix):
            shutil.copy2(path + suffix, base + suffix)
    con = sqlite3.connect(f"file:{base}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def has_table(con, name):
    return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                       (name,)).fetchone() is not None


# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------
def parse_chrome(path, tmpdir, browser="Chrome"):
    con = open_copy(path, tmpdir)
    events = []
    if has_table(con, "visits"):
        for r in con.execute("""
                SELECT v.visit_time, u.url, u.title, v.transition, u.visit_count
                FROM visits v JOIN urls u ON v.url = u.id"""):
            events.append({
                "time": chrome_time(r["visit_time"]), "browser": browser,
                "type": "visit", "url": r["url"], "title": r["title"] or "",
                "detail": CHROME_TRANSITIONS.get((r["transition"] or 0) & 0xFF, "other"),
            })
    if has_table(con, "downloads"):
        chain = {}
        if has_table(con, "downloads_url_chains"):
            for r in con.execute("SELECT id, url FROM downloads_url_chains ORDER BY chain_index"):
                chain[r["id"]] = r["url"]  # last in chain = final URL
        for r in con.execute("SELECT * FROM downloads"):
            keys = r.keys()
            danger = r["danger_type"] if "danger_type" in keys else 0
            events.append({
                "time": chrome_time(r["start_time"]), "browser": browser,
                "type": "download",
                "url": chain.get(r["id"]) or (r["tab_url"] if "tab_url" in keys else ""),
                "title": r["target_path"] or r["current_path"] or "",
                "detail": f"{CHROME_DL_STATE.get(r['state'], 'unknown')}, "
                          f"{r['total_bytes'] or 0} bytes"
                          + (f", flagged by browser (danger_type={danger})" if danger else ""),
            })
    con.close()
    return events


def parse_firefox(path, tmpdir):
    con = open_copy(path, tmpdir)
    events = []
    if has_table(con, "moz_historyvisits"):
        for r in con.execute("""
                SELECT h.visit_date, p.url, p.title, h.visit_type
                FROM moz_historyvisits h JOIN moz_places p ON h.place_id = p.id"""):
            events.append({
                "time": firefox_time(r["visit_date"]), "browser": "Firefox",
                "type": "visit", "url": r["url"], "title": r["title"] or "",
                "detail": FIREFOX_TRANSITIONS.get(r["visit_type"], "other"),
            })
    # Firefox keeps download info as annotations on the source URL
    if has_table(con, "moz_annos") and has_table(con, "moz_anno_attributes"):
        for r in con.execute("""
                SELECT a.dateAdded, a.content, p.url
                FROM moz_annos a
                JOIN moz_anno_attributes n ON a.anno_attribute_id = n.id
                JOIN moz_places p ON a.place_id = p.id
                WHERE n.name = 'downloads/destinationFileURI'"""):
            dest = r["content"].replace("file://", "")
            events.append({
                "time": firefox_time(r["dateAdded"]), "browser": "Firefox",
                "type": "download", "url": r["url"], "title": dest, "detail": "",
            })
    con.close()
    return events


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------
def search_term(url):
    try:
        u = urlparse(url)
    except ValueError:
        return None
    host = (u.hostname or "").lower()
    for engine, param in SEARCH_ENGINES.items():
        if engine in host and ("search" in u.path or u.path in ("", "/", "/s", "/results", "/html/")):
            values = parse_qs(u.query).get(param)
            if values and values[0].strip():
                return values[0].strip()
    return None


def flags_for(e):
    flags = []
    host = (urlparse(e["url"]).hostname or "") if e["url"] else ""
    try:
        ipaddress.ip_address(host)
        flags.append("raw IP URL")
    except ValueError:
        pass
    if e["type"] == "download":
        name = os.path.basename(e["title"].replace("\\", "/")).lower()
        ext = os.path.splitext(name)[1]
        if ext in RISKY_EXT:
            flags.append(f"risky file type {ext}")
        # invoice.pdf.exe / invoice.pdf.zip: pretends to be a document
        inner = os.path.splitext(os.path.splitext(name)[0])[1]
        if inner in DOC_EXT and (ext in RISKY_EXT or ext in ARCHIVES):
            flags.append(f"double extension ({inner}{ext})")
        if "flagged by browser" in e["detail"]:
            flags.append("browser warning")
    return flags


def add_search_events(events):
    out = []
    for e in events:
        if e["type"] == "visit":
            term = search_term(e["url"])
            if term:
                out.append({**e, "type": "search", "title": term,
                            "detail": urlparse(e["url"]).hostname})
    return out


# --------------------------------------------------------------------------
# Profile discovery
# --------------------------------------------------------------------------
def discover():
    home = os.path.expanduser("~")
    local = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
    roaming = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
    chromium = {
        "Chrome": [f"{home}/.config/google-chrome", f"{local}/Google/Chrome/User Data",
                   f"{home}/Library/Application Support/Google/Chrome"],
        "Chromium": [f"{home}/.config/chromium", f"{home}/snap/chromium/common/chromium"],
        "Edge": [f"{home}/.config/microsoft-edge", f"{local}/Microsoft/Edge/User Data",
                 f"{home}/Library/Application Support/Microsoft Edge"],
        "Brave": [f"{home}/.config/BraveSoftware/Brave-Browser",
                  f"{local}/BraveSoftware/Brave-Browser/User Data",
                  f"{home}/Library/Application Support/BraveSoftware/Brave-Browser"],
    }
    found = []
    for browser, roots in chromium.items():
        for root in roots:
            for db in glob.glob(os.path.join(root, "*", "History")):
                found.append((browser, db))
    for root in (f"{home}/.mozilla/firefox", f"{home}/snap/firefox/common/.mozilla/firefox",
                 f"{roaming}/Mozilla/Firefox/Profiles",
                 f"{home}/Library/Application Support/Firefox/Profiles"):
        for db in glob.glob(os.path.join(root, "*", "places.sqlite")):
            found.append(("Firefox", db))
    return found


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
def fmt(t):
    return t.strftime("%Y-%m-%d %H:%M:%S") if t else "?"


def print_summary(events, top):
    visits = [e for e in events if e["type"] == "visit"]
    downloads = [e for e in events if e["type"] == "download"]
    searches = [e for e in events if e["type"] == "search"]
    timed = [e["time"] for e in events if e["time"]]
    line = "-" * 64
    print(f"\n{line}\n  BROWSER TIMELINE SUMMARY (times in UTC)\n{line}")
    if timed:
        print(f"Range:      {fmt(min(timed))}  ->  {fmt(max(timed))}")
    print(f"Visits:     {len(visits)}")
    print(f"Downloads:  {len(downloads)}")
    print(f"Searches:   {len(searches)}")
    print(f"Browsers:   {', '.join(sorted({e['browser'] for e in events})) or 'none'}")

    domains = Counter((urlparse(e["url"]).hostname or "?") for e in visits)
    print(f"\nTop {top} domains:")
    for d, n in domains.most_common(top):
        print(f"  {n:>5}  {d}")

    print("\nSearches:")
    for e in sorted(searches, key=lambda e: e["time"] or datetime.min.replace(tzinfo=timezone.utc)):
        print(f"  {fmt(e['time'])}  [{e['detail']}] {e['title']}")
    if not searches:
        print("  none")

    print("\nDownloads:")
    for e in sorted(downloads, key=lambda e: e["time"] or datetime.min.replace(tzinfo=timezone.utc)):
        f = flags_for(e)
        print(f"  {fmt(e['time'])}  {e['title']}")
        print(f"      from {e['url']}  {e['detail']}" + (f"  [!] {', '.join(f)}" if f else ""))
    if not downloads:
        print("  none")

    flagged = [e for e in events if e["type"] != "download" and flags_for(e)]
    if flagged:
        print("\nOther suspicious items:")
        for e in flagged:
            print(f"  {fmt(e['time'])}  {e['url']}  [!] {', '.join(flags_for(e))}")
    print(line)


def write_csv(events, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["time_utc", "browser", "type", "title_or_file", "url", "detail", "flags"])
        for e in events:
            w.writerow([fmt(e["time"]), e["browser"], e["type"], e["title"],
                        e["url"], e["detail"], "; ".join(flags_for(e))])
    print(f"Timeline of {len(events)} events saved to {path}")


def parse_day(s, end=False):
    d = datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return d + timedelta(days=1) if end else d


def main():
    ap = argparse.ArgumentParser(description="Browser history and downloads timeline for forensics.")
    ap.add_argument("--auto", action="store_true", help="find browser profiles on this machine")
    ap.add_argument("--chrome", nargs="*", default=[], metavar="HISTORY",
                    help="Chrome/Edge/Brave 'History' file(s)")
    ap.add_argument("--firefox", nargs="*", default=[], metavar="PLACES",
                    help="Firefox 'places.sqlite' file(s)")
    ap.add_argument("--since", help="only events on/after YYYY-MM-DD (UTC)")
    ap.add_argument("--until", help="only events on/before YYYY-MM-DD (UTC)")
    ap.add_argument("--grep", help="only events whose URL or title contains this text")
    ap.add_argument("--top", type=int, default=10, help="how many top domains to show")
    ap.add_argument("-o", "--output", default="timeline.csv", help="CSV output (default timeline.csv)")
    args = ap.parse_args()

    sources = [("Chrome", p) for p in args.chrome] + [("Firefox", p) for p in args.firefox]
    if args.auto:
        found = discover()
        for browser, path in found:
            print(f"[+] Found {browser}: {path}")
        if not found and not sources:
            sys.exit("No Chrome, Edge, Brave, Chromium or Firefox profiles found for this user.\n"
                     "Point to a database directly with --chrome or --firefox.")
        sources += found
    if not sources:
        ap.error("nothing to parse: use --auto, --chrome or --firefox")

    events = []
    with tempfile.TemporaryDirectory() as tmp:
        for browser, path in sources:
            try:
                if browser == "Firefox":
                    events += parse_firefox(path, tmp)
                else:
                    events += parse_chrome(path, tmp, browser)
            except (sqlite3.DatabaseError, OSError) as e:
                print(f"[-] Could not read {path}: {e}", file=sys.stderr)
    events += add_search_events(events)

    if args.since:
        start = parse_day(args.since)
        events = [e for e in events if e["time"] and e["time"] >= start]
    if args.until:
        end = parse_day(args.until, end=True)
        events = [e for e in events if e["time"] and e["time"] < end]
    if args.grep:
        g = args.grep.lower()
        events = [e for e in events if g in (e["url"] or "").lower() or g in e["title"].lower()]

    events.sort(key=lambda e: e["time"] or datetime.min.replace(tzinfo=timezone.utc))
    print_summary(events, args.top)
    write_csv(events, args.output)


if __name__ == "__main__":
    main()
