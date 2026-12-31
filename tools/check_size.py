#!/usr/bin/env python3
"""Refuse thousands of entries at once, and threats with more names than any gang would buy.

    python3 tools/check_size.py             the gate
    python3 tools/check_size.py --update    after a cleaning: lower the numbers in tools/size.list, never raise them

One page fingerprint, searched again every few days, made "interlock" 292,000 names big in a year. Each step
passed the gate. So there are three limits, and all of them count the whole threat (x.txt, x-1.txt, x-2.txt):

    NEW      entries a threat may gain since the last published set
    SOURCE   entries one report, page hash, title or address may bring, all its blocks together
    THREAT   registered names in one threat

NEW is measured from the last published set and not from the last commit: a batch that is too big keeps the gate
red until it is out, otherwise the next small commit would publish it. Exceptions are lines in tools/size.list:
what, highest number, reason. A threat on that list may still gain NEW names over its number. An exception for NEW names the release it starts from, so it ends with the next one.
"""

import collections
import io
import os
import re
import subprocess
import sys
import tarfile

from check_big_batches import NAME, RETIRED, ROOT, owned

LIST = os.path.join(ROOT, "tools", "size.list")
NEW, SOURCE, THREAT = 200, 200, 10000


def family(path):
    return re.sub(r"(-\d+)?\.txt$", "", path.replace(os.sep, "/"))


def source(line):
    """What a comment line says the names come from, the same for each new search of the same thing. Empty for a remark"""
    line = line.lstrip("# ")
    match = re.search(r"validin\.com/\S*?[?&]find=([^&#\s]+)", line)
    if match:
        return "find=" + match.group(1).lower()
    match = re.match(r"[A-Z][A-Z0-9_/-]+=.+", line)
    if match:
        return match.group(0).strip()
    match = re.match(r"Reference: *(\S+://.+)", line)
    return match.group(1).strip() if match else ""


def read(files):
    """{threat: entries}, {(threat, source): entries} out of (path, lines)"""
    threats, sources = collections.defaultdict(set), collections.defaultdict(set)
    for path, lines in files:
        key, comment, after = family(path), set(), False
        for line in lines:
            line = line.strip()
            if after and RETIRED.match(line):
                continue
            if line.startswith("#"):
                if after:
                    comment, after = set(), False
                comment.add(source(line))
            elif line:
                after = True
                entry = line.split(" #")[0].strip()
                threats[key].add(entry)
                for _ in comment - {""}:
                    sources[(key, _)].add(entry)
    return threats, sources


def names(entries):
    found = set()
    for entry in entries:
        name = re.sub(r"^\w+://", "", entry.lower()).split("/")[0].split(":")[0]
        if NAME.match(name):
            found.add(owned(name))
    return found


def measure(now, sources, before, release):
    """[(what, number, limit)] of everything over its limit. What moved from one threat to another is not new"""
    known = set().union(*before.values()) if before else set()
    rows = [("new %s %s" % (key, release), len(entries - known), NEW) for key, entries in now.items()]
    rows += [("source %s %s" % key, len(entries), SOURCE) for key, entries in sources.items()]
    rows += [("threat %s" % key, len(names(entries)), THREAT) for key, entries in now.items() if len(entries) > THREAT]
    return sorted(_ for _ in rows if _[1] > _[2])


def git(*args):
    return subprocess.run(("git", "-C", ROOT) + args, stdout=subprocess.PIPE, check=True).stdout


def published():
    """(release, files) of the newest published set"""
    release = max(_.rpartition("/")[2] for _ in git("ls-remote", "--tags", "origin", "content-*").decode().split() if "/content-" in _)
    # --depth would cut the history of a full clone short, so only where it is short already (GitHub)
    shallow = git("rev-parse", "--is-shallow-repository").decode().strip() == "true"
    git("fetch", "-q", *(["--depth", "1"] if shallow else []), "origin", "refs/tags/" + release)
    with tarfile.open(fileobj=io.BytesIO(git("archive", "FETCH_HEAD", "malware", "malicious"))) as tar:
        return release, [(_.name, tar.extractfile(_).read().decode("utf8", "replace").splitlines()) for _ in tar if _.name.endswith(".txt")]


def here():
    for folder in ("malware", "malicious"):
        for name in sorted(os.listdir(os.path.join(ROOT, folder))):
            if name.endswith(".txt"):
                with open(os.path.join(ROOT, folder, name), encoding="utf8", errors="replace") as f:
                    yield "%s/%s" % (folder, name), f.read().splitlines()


def check():
    lines = ["# Reference: https://app.validin.com/detail?type=hash&find=AB#tab=x (# 2026-01-01)", "a.com", "# z.con  (no such TLD)", "1.2.3.4:80", "",
             "# Reference: https://app.validin.com/detail?find=ab&type=hash", "# BANNER_0_HASH-HOST=9", "x.b.com", "# a remark", "y.b.com"]
    threats, sources = read([("malware/x-1.txt", lines), ("malware/x.txt", ["q.com"])])
    assert threats == {"malware/x": {"a.com", "1.2.3.4:80", "x.b.com", "y.b.com", "q.com"}}
    assert dict((k[1], len(v)) for k, v in sources.items()) == {"find=ab": 3, "BANNER_0_HASH-HOST=9": 1}
    assert names(threats["malware/x"]) == {"a.com", "b.com", "q.com"}
    many = set("n%d.com" % _ for _ in range(NEW + 1))
    assert measure({"m": many}, {}, {"m": {"o.com"}}, "r") == [("new m r", NEW + 1, NEW)]
    assert not measure({"m": many}, {}, {"other": many}, "r") and not measure({"m": many}, {}, {"m": {"n1.com"}}, "r")

    listed = {"threat m": 20000, "source m u": 300}
    assert not over_list([("threat m", 20000 + NEW, THREAT), ("source m u", 300, SOURCE)], listed)
    assert len(over_list([("threat m", 20001 + NEW, THREAT), ("source m u", 301, SOURCE), ("threat n", THREAT + 1, THREAT)], listed)) == 3


def over_list(over, allowed):
    """What is over its number in the list. A threat that is on the list may still gain NEW names, or no report about it could be added"""
    return [_ for _ in over if _[1] > allowed.get(_[0], 0) + (NEW if _[0] in allowed and _[0].startswith("threat ") else 0)]


def main():
    check()
    release, old = published()
    now, sources = read(here())
    over = measure(now, sources, read(old)[0], release)
    with open(LIST, encoding="utf8") as f:
        text = f.read().splitlines()
    allowed = {}
    for line in text:
        if line and not line.startswith("#"):
            what, most, reason = line.split("\t")
            if not reason.strip():
                sys.exit("[x] tools/size.list: no reason for %s" % what)
            allowed[what] = int(most)
    if "--update" in sys.argv:
        size = dict((_[0], _[1]) for _ in over)
        with open(LIST, "w", encoding="utf8") as f:
            for line in text:
                what, _, rest = line.partition("\t")
                if not line or line.startswith("#"):
                    f.write(line + "\n")
                elif what in size:
                    f.write("%s\t%d\t%s\n" % (what, min(size[what], allowed[what]), rest.partition("\t")[2]))
        return 0

    wrong = over_list(over, allowed)
    for what, number, limit in wrong:
        print("[x] %s: %d entries, %d allowed" % (what, number, max(limit, allowed.get(what, 0))))
    if wrong:
        print("[!] Nobody buys that many names for one malware. List what the report itself names and take out what a search added.\n"
              "    This stays red, and nothing new is published, until it is out")
    print("[i] %d threats, %d sources, compared with %s" % (len(now), len(sources), release))
    return 1 if wrong or not now else 0


if __name__ == "__main__":
    sys.exit(main())
