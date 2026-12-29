#!/usr/bin/env python3
"""Rebuild tools/established.csv.zip: sites that were there long before any campaign.

    python3 tools/established.py        # about a minute, downloads some 60 MB

The gate refuses a malware/ or malicious/ entry that IS one of these names. Page hashes, page titles
and favicons match everybody who runs the same software, so a pivot on one of them brings in
universities, banks and shops together with the attacker. A name gets in here when it is

* on three of four popularity lists (Tranco, Umbrella, Majestic, CrUX), Majestic or CrUX among them:
  the other two count DNS queries, and a botnet makes plenty of those. It also has to be on Tranco or
  CrUX of a year before: g1ha.lol was registered in September 2026, put into many hacked sites
  and "popular" by December. What was on our list already stays, the lists change every week
* an English word under .com (from /usr/share/dict/words): long sold, never a throwaway
* a university or a US government body

A correct entry that is on the list anyway goes into tools/established.allow, with the reason.
"""

import csv
import datetime
import gzip
import io
import json
import os
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
UMBRELLA = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
MAJESTIC = "https://downloads.majestic.com/majestic_million.csv"
CRUX = "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/%s.csv.gz"
TRANCO_DAY = "https://tranco-list.eu/api/lists/date/%s"
UNIVERSITIES = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/university_domains/list.json"
GOVERNMENT = "https://raw.githubusercontent.com/cisagov/dotgov-data/main/current-full.csv"
WORDS = "/usr/share/dict/words"


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "maltrail-trails"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def rows(raw):
    return csv.reader(io.StringIO(raw.decode("utf8", "replace")))


def unzip(raw):
    archive = zipfile.ZipFile(io.BytesIO(raw))
    return archive.read(archive.namelist()[0])


def bare(name):
    name = name.strip().strip(".").lower()
    return name[4:] if name.startswith("www.") else name


def main():
    lists = {
        "tranco": set(bare(_[1]) for _ in rows(unzip(fetch(TRANCO))) if len(_) > 1),
        "umbrella": set(bare(_[1]) for _ in rows(unzip(fetch(UMBRELLA))) if len(_) > 1),
        "majestic": set(bare(_[2]) for _ in rows(fetch(MAJESTIC)) if _[0].isdigit()),
        "crux": set(bare(_[0].split("://")[-1].split(":")[0]) for _ in rows(gzip.decompress(fetch(CRUX % "current"))) if _[1].isdigit()),
    }
    before = datetime.date.today() - datetime.timedelta(days=365)
    lists["tranco, a year before"] = set(bare(_[1]) for _ in rows(fetch(json.loads(fetch(TRANCO_DAY % before).decode("utf8"))["download"])) if len(_) > 1)
    lists["crux, a year before"] = set(bare(_[0].split("://")[-1].split(":")[0]) for _ in rows(gzip.decompress(fetch(CRUX % before.strftime("%Y%m")))) if _[1].isdigit())
    for name, found in lists.items():
        if len(found) < 500000:
            raise SystemExit("[x] %s has only %d names, not writing a list from that" % (name, len(found)))

    old = lists.pop("tranco, a year before") | lists.pop("crux, a year before")
    path = os.path.join(HERE, "established.csv.zip")
    with open(path, "rb") as f:
        already = set(_[1] for _ in rows(unzip(f.read())))
    names = already & old | set(_ for _ in (lists["majestic"] | lists["crux"]) & old if sum(_ in found for found in lists.values()) >= 3)
    popular = len(names)
    with open(WORDS, encoding="utf8") as f:
        names.update(_.strip().lower() + ".com" for _ in f if _.strip().isalpha() and _.strip().isascii() and len(_.strip()) > 2)
    names.update(bare(_) for _ in json.loads(fetch(UNIVERSITIES).decode("utf8"))["list"])
    names.update(bare(_[0]) for _ in rows(fetch(GOVERNMENT)) if "." in _[0])
    names = sorted(_ for _ in names if "." in _ and "/" not in _)

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        entry = zipfile.ZipInfo("established-%s.csv" % datetime.date.today().isoformat(), (2026, 1, 1, 0, 0, 0))
        entry.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(entry, "".join("%d,%s\n" % _ for _ in enumerate(names, 1)))
    print("[i] %d names (%d from the popularity lists), %d KB" % (len(names), popular, os.path.getsize(path) // 1024))


if __name__ == "__main__":
    main()
