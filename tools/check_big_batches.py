#!/usr/bin/env python3
"""Refuse a big batch of names found by one trait (page hash, icon, title, address) when it is full of old sites.

    python3 tools/check_big_batches.py             the gate
    python3 tools/check_big_batches.py --update    write the sizes of today into tools/big-batches.list

Attackers use names they bought this year or last. Honest sites that share the trait were bought long ago.
So for every batch over LIMIT names that is new, or has grown a lot since it was last looked at, SAMPLE random
names are looked up in the public registry: more than MAX_OLD of them registered over YEARS years ago, and
somebody has to go through the batch by hand. Names nobody owns any more do not count as old.
"""

import datetime
import glob
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIST = os.path.join(ROOT, "tools", "big-batches.list")
TRAIT = re.compile(r"validin|_hash|favicon|title|jarm|ja3|sha1|yara|banner|body", re.I)
# these only say who sells the name, or whom somebody links to: the shop's 20,000 other customers did nothing wrong
WEAK = re.compile(r"SOA_RNAME|TXT_FOR|NS_FOR|MX_FOR|HOST-[A-Z]+_LINKS", re.I)
NAME = re.compile(r"^(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]+$")
SECOND = set("co com org net gov edu ac go or me ltd web gob my biz sch ne gen nom info in".split())
# an entry somebody commented out, in the middle of a batch: "# example.con  (no such TLD)"
RETIRED = re.compile(r"^#\s*[^\s=]+\.[^\s=]+\s*(\(.*|#.*)?$")
LIMIT, GROWTH, SAMPLE, ENOUGH, MAX_OLD, YEARS = 60, 1.25, 40, 20, 0.1, 5
PLAIN = 1000  # a list without any trait in its comment is somebody's report, and is looked at only when it is this big


def owned(name):
    """The part somebody registers"""
    part = name.split(".")
    return ".".join(part[-3:] if len(part) > 2 and part[-2] in SECOND and len(part[-1]) == 2 else part[-2:])


def batches(lines):
    """(comment, names) for each run of lines under one trait"""
    comment, names, after = [], set(), False
    for line in list(lines) + ["#"]:
        line = line.strip()
        if after and RETIRED.match(line):
            continue
        if line.startswith("#"):
            if after:
                if len(names) > PLAIN or TRAIT.search(" ".join(comment)) or WEAK.search(" ".join(comment)):
                    yield next((_ for _ in comment if WEAK.search(_)), comment[-1]), names
                comment, names, after = [], set(), False
            comment.append(line)
        elif line:
            after = True
            # shop.example.com says nothing about who owns example.com: only names listed as a whole count
            name = line.split(" #")[0].strip().lower()
            name = name[4:] if name.startswith("www.") else name
            if NAME.match(name) and name == owned(name):
                names.add(name)


def servers():
    with urllib.request.urlopen("https://data.iana.org/rdap/dns.json", timeout=30) as f:
        return dict((zone, urls[0]) for zones, urls in json.load(f)["services"] for zone in zones)


def registered(name, where):
    """The year a name was registered, 0 when nobody owns it, None when the registry does not say"""
    base = where.get(name.rsplit(".", 1)[1])
    if not base:
        return None
    request = urllib.request.Request("%s/domain/%s" % (base.rstrip("/"), name), headers={"Accept": "application/rdap+json", "User-Agent": "python"})
    try:
        with urllib.request.urlopen(request, timeout=15) as f:
            dates = [_.get("eventDate", "") for _ in json.load(f).get("events", []) if _.get("eventAction") == "registration"]
        return int(dates[0][:4]) if dates else None
    except urllib.error.HTTPError as ex:
        return 0 if ex.code == 404 else None
    except (OSError, ValueError):
        return None


def sample(names, look, pause=1.0):
    """[(name, year)] of random names, more tries when registries do not answer"""
    order, known = sorted(names), []
    random.Random(len(order)).shuffle(order)
    for name in order[:2 * SAMPLE]:
        year = look(name)
        if year is not None:
            known.append((name, year))
        if len(known) == SAMPLE:
            break
        time.sleep(pause)
    return known


def old(known, today):
    return ["%s (%d)" % _ for _ in known if 0 < _[1] <= today - YEARS]


def main():
    today = datetime.date.today().year
    assert old([("a.com", 0), ("b.com", today), ("c.com", 2001)], today) == ["c.com (2001)"]
    assert [len(_[1]) for _ in batches(["# Reference: https://a.b/c", "x.com", "# TITLE-HOST=y", "www.y.com", "# z.con  (no such TLD)", "a.z.com", "q.co.uk"])] == [2]

    assert [_[0] for _ in batches(["# SOA_RNAME_FOR=shop.com", "# Reference: https://a.b/c", "x.com"])] == ["# SOA_RNAME_FOR=shop.com"]

    sizes = {}
    for path in sorted(glob.glob(os.path.join(ROOT, "mal*", "*.txt"))):
        with open(path, encoding="utf8", errors="replace") as f:
            for comment, names in batches(f):
                key = "%s\t%s" % (os.path.relpath(path, ROOT), comment)
                sizes.setdefault(key, set()).update(names)
    big = dict((key, names) for key, names in sizes.items() if len(names) > LIMIT)
    if "--update" in sys.argv:
        with open(LIST, "w", encoding="utf8") as f:
            f.write("# Big batches that were looked at, with their size: file, trait, names. Written by check_big_batches.py --update\n")
            f.writelines("%s\t%d\n" % (key, len(names)) for key, names in sorted(big.items()))
        print("[i] %d big batches written" % len(big))
        return 0

    with open(LIST, encoding="utf8") as f:
        seen = dict((_.rstrip("\n").rpartition("\t")[0], int(_.rpartition("\t")[2])) for _ in f if not _.startswith("#"))
    todo = [(key, names) for key, names in sorted(big.items()) if len(names) > max(LIMIT, GROWTH * seen.get(key, 0))]
    where = servers() if todo else {}
    wrong = 0
    for key, names in todo:
        if WEAK.search(key.partition("\t")[2]):
            wrong += 1
            print("[x] %s: %d names. A shared DNS contact, record or link is no proof, keep only what the source names" % (key.replace("\t", "  "), len(names)))
            continue
        # some countries (.de, .it, .ru, .cn...) publish no dates: a batch of only those cannot be judged, and is let in
        dated = [_ for _ in names if _.rsplit(".", 1)[1] in where]
        known = sample(dated, lambda _: registered(_, where))
        found = old(known, today)
        few = len(known) < min(ENOUGH, len(dated) // 2)
        bad = few or len(found) > MAX_OLD * len(known)
        wrong += bad
        print("[%s] %s: %d names, %d of %d looked up are %d+ years old %s" % ("x" if bad else "i", key.replace("\t", "  "), len(names), len(found), len(known), YEARS, ", ".join(found)))
        if few:
            print("    Too few answers from the registries. Run it again later.")
    if wrong:
        print("[!] Sites this old were not bought by the attacker, they only share the trait. Take them out, or when they are right (hacked, or\n"
              "    named in a report) run tools/check_big_batches.py --update and commit the list")
    print("[i] %d big batches, %d new or grown" % (len(big), len(todo)))
    return 1 if wrong or not big else 0


if __name__ == "__main__":
    sys.exit(main())
