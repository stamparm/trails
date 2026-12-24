#!/usr/bin/env python3
"""No public server and no honeypot in malware/ and malicious/.

    python3 tools/check_noise.py          # report, exit 1 on findings
    python3 tools/check_noise.py --live   # the same, also against today's lists of public trackers and STUN servers

Both come from lists that were copied without looking. A sandbox reports every address a sample talked to, also the
public torrent and DNS servers (tools/public-servers.list). A search for a banner also finds honeypots, and those answer
on every port: in 2024 one search brought 91 of them with 29,522 IP:port trails, as Gafgyt servers.

More than PORTS ports of one address under one reference count as a honeypot. A trail on a port that torrent clients
have by default (TORRENT) needs a look: of the 86 that were here, 57 were people who watch a torrent and 29 were not, mostly
Qakbot. Other "torrent" ports, like 6969 and 1337, are not in it, malware uses them far more. What is right anyway is in
tools/many-ports.allow, one 'file address' per line.
"""

import collections
import os
import re
import sys
import time
import urllib.request

PILES = ("malware", "malicious")
PORTS = 30
TORRENT = ("6881", "51413")
TRAIL = re.compile(r"^(?:[a-z]+://)?([a-z0-9_-]+(?:\.[a-z0-9_-]+)+)(?::(\d+))?(?:/.*)?$", re.I)
LIVE = ("ngosang/trackerslist/master/trackers_all.txt", "ngosang/trackerslist/master/trackers_all_ip.txt",
        "XIU2/TrackersListCollection/master/all.txt",
        "pradt2/always-online-stun/master/valid_hosts.txt", "pradt2/always-online-stun/master/valid_ipv4s.txt")
HERE = os.path.dirname(os.path.abspath(__file__))


def words(name):
    with open(os.path.join(HERE, name), encoding="utf8") as f:
        return [_.split(None, 1) for _ in f if _.strip() and not _.startswith("#")]


def live():
    """Host -> list it is on. No list is an error, not a pass."""

    retval = {}
    for path in LIVE:
        for attempt in range(3):
            try:
                url = "https://raw.githubusercontent.com/" + path
                lines = urllib.request.urlopen(url, timeout=20).read().decode("utf8").split()
                break
            except OSError as ex:
                if attempt == 2:
                    sys.exit("[!] can't download %s (%s), run it again" % (url, ex))
                time.sleep(5)
        hosts = [_.group(1).lower() for _ in map(TRAIL.match, lines) if _]
        if len(hosts) < 20:
            sys.exit("[!] only %d hosts in %s, did it move?" % (len(hosts), url))
        retval.update((_, "on the list %s" % path.split("/master")[0]) for _ in hosts)
    return retval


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
                        address, port = match.group(1).lower(), match.group(2)
                        if address in public:
                            yield "%s:%d  %s is a public server (%s)" % (shown, number, line.strip(), public[address])
                        if port in TORRENT and (shown, address) not in allowed:
                            yield "%s:%d  %s is a torrent port, is it really malware?" % (shown, number, line.strip())
                        if port:
                            ports[block, address].add(port)
                for (block, address), found in sorted(ports.items()):
                    if len(found) > PORTS and (shown, address) not in allowed:
                        yield "%s:%d  %s has %d ports, that is a honeypot" % (shown, block, address, len(found))


def main():
    public = live() if "--live" in sys.argv[1:] else {}
    public.update((_[0], _[1].strip()) for _ in words("public-servers.list"))
    allowed = set((_[0], _[1].strip()) for _ in words("many-ports.allow"))
    bad = list(findings(os.path.dirname(HERE), public, allowed))
    for each in bad:
        print("[!] %s" % each)
    if bad:
        print("[!] %d finding(s): take them out, or if one is right, put 'file address' in tools/many-ports.allow" % len(bad))
        return 1
    print("[i] no public servers, no honeypots (%d public, %d allowed)" % (len(public), len(allowed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
