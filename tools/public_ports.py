#!/usr/bin/env python3
"""Rebuild tools/public-ports.gz: every Tor server there has been since 2012, and the servers of the Electrum wallet.

    python3 tools/public_ports.py        # adds what came since the last time, seconds

Malware that uses Tor starts at the public Tor servers like everybody else does, and a sandbox writes those down as
"contacted". Reports are read years later, when the server is long gone from today's list, so this keeps the old ones too:
Tor publishes who was a server at every hour, and one hour of each month is enough. In 2026-12 that found 49 such trails.

Only the very same IP:port counts, the rest of such a machine can be anything. Ports 443 and 80 of old servers are left
out: most of those hits were a rented address that belonged to an attacker in some other year. For servers of today
check_noise.py --live looks at all ports.
"""

import datetime
import gzip
import json
import os
import re
import tarfile
import urllib.error
import urllib.request

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public-ports.gz")
MONTH = "https://collector.torproject.org/archive/relay-descriptors/consensuses/consensuses-%d-%02d.tar.xz"
TOR = "https://onionoo.torproject.org/details?running=true&fields=or_addresses,dir_address"
ELECTRUM = "https://raw.githubusercontent.com/spesmilo/electrum/master/electrum/chains/mainnet/servers.json"
FIRST = (2012, 1)


def fetch(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "maltrail-trails"}), timeout=30)


def today():
    """What is a server right now, all ports."""

    with fetch(TOR) as response:
        retval = set(re.findall(r'"(\d+\.\d+\.\d+\.\d+:\d+)"', response.read().decode("utf8")))
    if len(retval) < 3000:
        raise ValueError("only %d Tor servers" % len(retval))
    with fetch(ELECTRUM) as response:
        servers = json.loads(response.read().decode("utf8"))
    if len(servers) < 20:
        raise ValueError("only %d Electrum servers" % len(servers))
    retval.update("%s:%s" % (host.lower(), ports[_]) for host, ports in servers.items() for _ in "st" if ports.get(_))
    return retval


def month(year, number):
    """The first hour of that month. The archive is read only as far as that."""

    with fetch(MONTH % (year, number)) as response, tarfile.open(fileobj=response, mode="r|xz") as archive:
        text = archive.extractfile(next(_ for _ in archive if _.isfile())).read().decode("latin1")
    # r <name> <id> <digest> <date> <time> <IP> <port> <directory port, 0 for none>
    lines = [_.split()[-3:] for _ in text.split("\n") if _.startswith("r ")]
    if len(lines) < 1000:
        raise SystemExit("[x] only %d Tor servers in %d-%02d, not writing a list from that" % (len(lines), year, number))
    return set("%s:%s" % (ip, port) for ip, *ports in lines for port in ports if port != "0")


def load():
    """(year, month) of the last one read, all IP:port"""

    if not os.path.exists(PATH):
        return FIRST, set()
    with gzip.open(PATH, "rt", encoding="ascii") as f:
        last, *known = f.read().split()
    return tuple(int(_) for _ in last.split("-")), set(known)


def main():
    (year, number), known = load()
    before, now = len(known), datetime.date.today()
    while (year, number) <= (now.year, now.month):
        try:
            known |= month(year, number)
        except urllib.error.HTTPError as ex:
            if ex.code != 404 or (year, number) != (now.year, now.month):    # the archive of a new month may not be there yet
                raise
            break
        last = (year, number)
        year, number = (year, number + 1) if number < 12 else (year + 1, 1)
    else:
        year, number = last
    known = set(_ for _ in known | today() if not _.endswith((":443", ":80")))
    with open(PATH, "wb") as f:
        f.write(gzip.compress("\n".join(["%d-%02d" % (year, number)] + sorted(known)).encode("ascii"), 9))
    print("[i] %d servers, %d of them new, %d KB" % (len(known), len(known) - before, os.path.getsize(PATH) // 1024))


if __name__ == "__main__":
    main()
