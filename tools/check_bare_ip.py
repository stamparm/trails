#!/usr/bin/env python3
"""No new IP address without a port in malware/ and malicious/.

    python3 tools/check_bare_ip.py          # report, exit 1 on findings

An address changes hands within weeks and then flags whoever rents it next, on every port. IP:port
stays useful for years, because an old infection keeps calling the same one. So: write the port, or
leave the address out. Sinkholes (sinkhole_*.txt) are the exception, they keep their address.

What was here before the check is in tools/bare-ip.allow, one 'file address' per line.
"""

import os
import re
import sys

PILES = ("malware", "malicious")
BARE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(/32)?$")
HERE = os.path.dirname(os.path.abspath(__file__))


def findings(root):
    for pile in PILES:
        for dirpath, _, names in os.walk(os.path.join(root, pile)):
            for name in sorted(names):
                if not name.endswith(".txt") or name.startswith("sinkhole_"):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf8", errors="replace") as f:
                    for number, line in enumerate(f, 1):
                        value = line.split("#")[0].strip()
                        if BARE.match(value):
                            yield os.path.relpath(path, root).replace(os.sep, "/"), number, value


def main():
    with open(os.path.join(HERE, "bare-ip.allow"), encoding="utf8") as f:
        allowed = set(tuple(_.split()) for _ in f if _.strip() and not _.startswith("#"))
    found = list(findings(os.path.dirname(HERE)))
    bad = [_ for _ in found if (_[0], _[2]) not in allowed]
    for path, number, value in bad:
        print("[!] %s:%d  %s has no port" % (path, number, value))
    if bad:
        print("[!] %d address(es) without a port: write IP:port, or leave them out" % len(bad))
        return 1
    print("[i] no new address without a port (%d allowed)" % len(found))
    return 0


if __name__ == "__main__":
    sys.exit(main())
