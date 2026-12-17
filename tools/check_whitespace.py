#!/usr/bin/env python3
"""Whitespace gate for the trail files: one line per entry, nothing around it.

Fails on a tab, a carriage return, whitespace at either end of a line, a blank first line, a run
of blank lines, a blank last line, or a missing final newline. Every one of these has been
committed here (most often by a web editor), and every one is invisible in a review.

Also fails on a block of nothing but '# Reference:' lines with no trails under it (a blank line,
then the next '# Reference:'): its trails were deleted and it was left behind. The fix deletes it.
A block with a note in it is left alone.

    python3 tools/check_whitespace.py          # report, exit 1 on findings
    python3 tools/check_whitespace.py --fix    # rewrite the offending files

A fix never changes an entry: it only deletes blank lines, whitespace and orphan references.
"""

import os
import sys

PILES = ("malware", "malicious", "suspicious")


def normalize(text):
    out = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = line.strip(" \t")          # only these two: a stray U+00A0 is a broken ENTRY, the other gate's business
        if line == "" and (not out or out[-1] == ""):
            continue                      # a blank first line, or the second of a run
        out.append(line)
    while out and out[-1] == "":
        out.pop()
    kept = []
    for i, line in enumerate(out):
        if orphan(out, i):
            while kept and kept[-1].startswith("# Reference:"):
                kept.pop()
            continue
        kept.append(line)
    out = kept
    return "\n".join(out) + "\n" if out else ""


def orphan(lines, i):
    """Is lines[i] the blank line that leaves the reference above it with no trails?"""
    if lines[i] != "" or i + 1 >= len(lines) or not lines[i + 1].startswith("# Reference:"):
        return False
    j = i - 1
    while j >= 0 and lines[j].startswith("#"):
        if not lines[j].startswith("# Reference:"):
            return False                  # a note in the block says something: not ours to delete
        j -= 1
    return j < i - 1


def problems(raw):
    """(line, what) for each offending line, so the report says where to look (#19664)."""
    lines = raw.split("\n")
    if lines[-1] == "":
        lines.pop()                       # the final newline itself
    elif raw:
        yield len(lines), "no final newline"
    for number, line in enumerate(lines, 1):
        if "\r" in line:
            yield number, "carriage return"
        elif line != line.strip(" \t"):
            yield number, "space or tab at the start or end"
        elif line == "" and number == 1:
            yield number, "blank first line"
        elif line == "" and number == len(lines):
            yield number, "blank last line"
        elif line == "" and lines[number - 2] == "":
            yield number, "second blank line in a row"
        elif orphan(lines, number - 1):
            yield number - 1, "reference with no trails under it"


def main(argv):
    fix = "--fix" in argv
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bad = []
    for pile in PILES:
        for dirpath, _, names in os.walk(os.path.join(root, pile)):
            for name in sorted(names):
                if not name.endswith(".txt"):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, "rb") as f:
                    raw = f.read().decode("utf-8", "surrogateescape")
                clean = normalize(raw)
                if clean == raw:
                    continue
                bad.append((os.path.relpath(path, root), list(problems(raw))[:5]))
                if fix:
                    with open(path, "wb") as f:
                        f.write(clean.encode("utf-8", "surrogateescape"))
    for path, where in bad:
        print("%s %s" % ("[fixed]" if fix else "[!]", path))
        for number, what in where:
            print("      %s:%d  %s" % (path, number, what))
    if bad and not fix:
        print("[!] %d file(s) with stray whitespace or an orphan reference: run 'python3 tools/check_whitespace.py --fix'" % len(bad))
        return 1
    print("[i] %s" % ("%d file(s) normalized" % len(bad) if fix else "whitespace is clean"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
