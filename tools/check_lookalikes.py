#!/usr/bin/env python3
"""Refuse names that are listed only because their page looks like somebody else's.

    python3 tools/check_lookalikes.py

An icon, a page hash or a title finds everybody who uses the same template. The icon of the free admin
page vue-pure-admin brought a hospital, universities and 6,000 more names into an APT file, and a
report that names one domain had grown to 25,349. So:

* a hash in tools/stock-pages.list is never a reason: it belongs to free software
* in malware/apt_*.txt, one reference with such a rule may have LIMIT names. Being APT is a claim about
  who is behind it, and a page cannot tell that. tools/lookalikes.allow has the groups that were checked,
  with the number they may have
"""

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = re.compile(r"# *((?:BANNER|BODY|CLASS|FAVICON|HEADER|HTML|TITLE)[A-Z0-9_/ -]*)=\s*(\S+)")
LIMIT = 200


def listed(name):
    """The lines of a list: everything up to '#' is the entry"""
    with open(os.path.join(ROOT, "tools", name), encoding="utf8") as f:
        return [_.split("#")[0].split() for _ in f if _.split("#")[0].strip()]


def groups(lines):
    """(line number, first reference, rules, number of names) for each reference of a file"""
    start, reference, rules, names = 1, "", [], 0
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if line.startswith("# Reference:"):
            if names:
                yield start, reference, rules, names
                reference, rules, names = "", [], 0
            if not reference:
                start, reference = number, line.split(":", 1)[1].split("#")[0].strip()
        elif RULE.match(line):
            rules.append(RULE.match(line).groups())
        elif line and not line.startswith("#"):
            names += 1
    yield start, reference, rules, names


def check(path, lines, stock, allowed):
    """What is wrong in a file, as text"""
    for start, reference, rules, names in groups(lines):
        for _, value in rules:
            if value.lower() in stock:
                yield "%s:%d  %s is the page or icon of %s, everybody who uses it has it" % (path, start, value, stock[value.lower()])
        if rules and names > max(LIMIT, allowed.get((path, reference), 0)) and os.path.basename(path).startswith("apt_"):
            yield "%s:%d  %d names under %s, found by how a page looks. Keep those the report names" % (path, start, names, reference)


def main():
    stock = dict((_[0].lower(), " ".join(_[1:])) for _ in listed("stock-pages.list"))
    allowed = dict(((_[0], _[1]), int(_[2])) for _ in listed("lookalikes.allow"))
    wrong = []
    for path in sorted(glob.glob(os.path.join(ROOT, "mal*", "*.txt"))):
        with open(path, encoding="utf8", errors="replace") as f:
            wrong.extend(check(os.path.relpath(path, ROOT), f, stock, allowed))
    for _ in wrong:
        print("[x] %s" % _)
    if wrong:
        raise SystemExit("[x] %d group(s) listed only for their looks. A group that is right goes into tools/lookalikes.allow" % len(wrong))
    print("[i] nothing is listed only for its looks (%d group(s) allowed, %d stock pages known)" % (len(allowed), len(stock)))


if __name__ == "__main__":
    assert list(check("malware/apt_x.txt", ["# Reference: r", "# TITLE-HOST=a"] + ["a"] * (LIMIT + 1), {}, {}))
    assert not list(check("malware/apt_x.txt", ["# Reference: r"] + ["a"] * (LIMIT + 1), {}, {}))
    assert list(check("malware/x.txt", ["# Reference: r", "# FAVICON_HASH-HOST=AA"], {"aa": "x"}, {}))
    sys.exit(main())
