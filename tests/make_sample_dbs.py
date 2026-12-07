#!/usr/bin/env python3
"""Build small fake Chrome and Firefox history databases for testing.

They use the same table and column names as the real browsers, with a
fictional browsing session. Run:  python3 tests/make_sample_dbs.py
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).parent / "sample_data"
OUT.mkdir(exist_ok=True)


def chrome_ts(s):
    d = datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return int((d - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 1_000_000)


def ff_ts(s):
    d = datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return int(d.timestamp() * 1_000_000)


# ---------------- Chrome "History" ----------------
p = OUT / "History"
p.unlink(missing_ok=True)
c = sqlite3.connect(p)
c.executescript("""
CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
  visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0,
  last_visit_time INTEGER, hidden INTEGER DEFAULT 0);
CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
  from_visit INTEGER, transition INTEGER DEFAULT 0, segment_id INTEGER,
  visit_duration INTEGER DEFAULT 0);
CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR, current_path LONGVARCHAR,
  target_path LONGVARCHAR, start_time INTEGER, received_bytes INTEGER,
  total_bytes INTEGER, state INTEGER, danger_type INTEGER, interrupt_reason INTEGER,
  end_time INTEGER, opened INTEGER, referrer VARCHAR, tab_url VARCHAR, mime_type VARCHAR);
CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url LONGVARCHAR);
""")
urls = [
    (1, "https://www.google.com/search?q=free+photo+editor+download", "free photo editor download - Google Search"),
    (2, "https://free-photo-editor.example.com/", "Free Photo Editor Pro"),
    (3, "https://mail.example.com/inbox", "Inbox"),
    (4, "http://203.0.113.50/invoice/view.php", "Invoice"),
    (5, "https://www.youtube.com/results?search_query=how+to+remove+malware", "YouTube"),
    (6, "https://github.com/DAV0H", "DAV0H - GitHub"),
]
c.executemany("INSERT INTO urls(id,url,title) VALUES(?,?,?)", urls)
visits = [  # (url_id, time, transition)  1=typed 0=link 7=form_submit
    (6, "2026-12-05 14:00:00", 1),
    (1, "2026-12-05 14:02:10", 7),
    (2, "2026-12-05 14:02:30", 0),
    (3, "2026-12-05 14:10:00", 1),
    (4, "2026-12-05 14:11:05", 0),
    (5, "2026-12-05 14:30:00", 7),
]
c.executemany("INSERT INTO visits(url,visit_time,transition) VALUES(?,?,?)",
              [(u, chrome_ts(t), tr) for u, t, tr in visits])
c.execute("INSERT INTO downloads VALUES(1,'g1',?,?,?,4200000,4200000,1,0,0,?,1,'',?,'application/x-msdownload')",
          ("/home/user/Downloads/PhotoEditorSetup.exe", "/home/user/Downloads/PhotoEditorSetup.exe",
           chrome_ts("2026-12-05 14:03:00"), chrome_ts("2026-12-05 14:03:20"),
           "https://free-photo-editor.example.com/"))
c.execute("INSERT INTO downloads_url_chains VALUES(1,0,'https://free-photo-editor.example.com/dl/PhotoEditorSetup.exe')")
c.execute("INSERT INTO downloads VALUES(2,'g2',?,?,?,88000,88000,1,3,0,?,0,'',?,'application/zip')",
          ("/home/user/Downloads/Invoice_4471.pdf.zip", "/home/user/Downloads/Invoice_4471.pdf.zip",
           chrome_ts("2026-12-05 14:11:30"), chrome_ts("2026-12-05 14:11:31"),
           "http://203.0.113.50/invoice/view.php"))
c.execute("INSERT INTO downloads_url_chains VALUES(2,0,'http://203.0.113.50/invoice/Invoice_4471.pdf.zip')")
c.commit()
c.close()

# ---------------- Firefox "places.sqlite" ----------------
p = OUT / "places.sqlite"
p.unlink(missing_ok=True)
c = sqlite3.connect(p)
c.executescript("""
CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
  rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, last_visit_date INTEGER);
CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, from_visit INTEGER,
  place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER);
CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);
CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL,
  anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0,
  expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0,
  lastModified INTEGER DEFAULT 0);
""")
places = [
    (1, "https://duckduckgo.com/?q=chfi+exam+study+guide", "chfi exam study guide at DuckDuckGo"),
    (2, "https://www.eccouncil.example.org/chfi", "CHFI"),
    (3, "https://tryhackme.example.com/room/forensics", "Forensics Room"),
    (4, "https://downloads.example.net/tools/volatility3.zip", "volatility3.zip"),
]
c.executemany("INSERT INTO moz_places(id,url,title) VALUES(?,?,?)", places)
c.executemany("INSERT INTO moz_historyvisits(place_id,visit_date,visit_type) VALUES(?,?,?)", [
    (1, ff_ts("2026-12-06 19:00:00"), 2),
    (2, ff_ts("2026-12-06 19:00:20"), 1),
    (3, ff_ts("2026-12-06 19:20:00"), 2),
    (4, ff_ts("2026-12-06 19:25:00"), 7),
])
c.execute("INSERT INTO moz_anno_attributes VALUES(1,'downloads/destinationFileURI')")
c.execute("INSERT INTO moz_annos(place_id,anno_attribute_id,content,dateAdded) VALUES(4,1,?,?)",
          ("file:///home/user/Downloads/volatility3.zip", ff_ts("2026-12-06 19:25:02")))
c.commit()
c.close()
print(f"Wrote {OUT}/History and {OUT}/places.sqlite")
