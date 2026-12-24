#!/usr/bin/env python3
"""No public server and no honeypot in malware/ and malicious/.

    python3 tools/check_noise.py          # report, exit 1 on findings

Both come from lists that were copied without looking. A sandbox reports every address a sample talked to, also the
public torrent and DNS servers (tools/public-servers.list). A search for a banner also finds honeypots, and those answer
on every port: in 2024 one search brought 91 of them with 29,522 IP:port trails, as Gafgyt servers.

More than PORTS ports of one address under one reference count as a honeypot. What really has that many is in
tools/many-ports.allow, one 'file address' per line.
"""

import collections
import os
import re
import sys

PILES = ("malware", "malicious")
PORTS = 30
TRAIL = re.compile(r"^(?:https?://)?(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?(?:/.*)?$")
HERE = os.path.dirname(os.path.abspath(__file__))


def words(name):
    with open(os.path.join(HERE, name), encoding="utf8") as f:
        return [_.split(None, 1) for _ in f if _.strip() and not _.startswith("#")]


def findings(root, public, allowed):
    for pile in PILES:
        for dirpath, _, names in os.walk(os.path.join(root, pile)):
            for name in sorted(names):
                if not name.endswith(".txt"):
                    continue
                path = os.path.join(dirpath, name)
                shown = os.path.relpath(path, root).replace(os.sep, "/")
                block, ports = 0, collections.defaultdict(set)
                with open(path, encoding="utf8", errors="replace") as f:
                    for number, line in enumerate(f, 1):
                        if line.startswith("# Reference"):
                            block = number
                        match = TRAIL.match(line.split("#")[0].strip())
                        if not match:
                            continue
                        address, port = match.groups()
                        if address in public:
                            yield "%s:%d  %s is a public server (%s)" % (shown, number, line.strip(), public[address])
                        if port:
                            ports[block, address].add(port)
                for (block, address), found in sorted(ports.items()):
                    if len(found) > PORTS and (shown, address) not in allowed:
                        yield "%s:%d  %s has %d ports, that is a honeypot" % (shown, block, address, len(found))


def main():
    public = dict((_[0], _[1].strip()) for _ in words("public-servers.list"))
    allowed = set((_[0], _[1].strip()) for _ in words("many-ports.allow"))
    bad = list(findings(os.path.dirname(HERE), public, allowed))
    for each in bad:
        print("[!] %s" % each)
    if bad:
        print("[!] %d finding(s): take them out" % len(bad))
        return 1
    print("[i] no public servers, no honeypots (%d allowed)" % len(allowed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
