#!/usr/bin/env python3
"""
Addresses that serve thousands of unrelated sites (Google, Cloudflare, Shopify, Front Door...) never
belong in malware/ or malicious/: whatever ran behind one, the next visitor of the address is somebody
else. A page title search once listed Google and every Shopify shop as Lumma Stealer.

Looks at bare addresses, http(s)://address and address:port for the web ports. A URL with a path stays.
"""
import glob, ipaddress, os, re, sys

RANGES = {
    "Google front ends": "142.250.0.0/15 172.217.0.0/16 172.253.0.0/16 216.58.192.0/19 74.125.0.0/16 173.194.0.0/16 209.85.128.0/17 64.233.160.0/19 192.178.0.0/15 108.177.0.0/17 199.36.153.0/24 199.36.158.0/24",
    "Cloudflare": "104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 188.114.96.0/20 162.158.0.0/15 141.101.64.0/18 190.93.240.0/20 197.234.240.0/22 198.41.128.0/17 173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 108.162.192.0/18 131.0.72.0/22",
    "Fastly": "151.101.0.0/16 199.232.0.0/16 146.75.0.0/17",
    "Shopify": "23.227.38.0/23",
    "Vercel": "76.76.21.0/24 64.29.17.0/24 216.198.79.0/24 66.33.60.0/24",
    "Azure Front Door": "150.171.0.0/16 13.107.0.0/16",
    "GitHub": "185.199.108.0/22 140.82.112.0/20",
}
WEB = {None, "80", "443", "8080", "8443"}
LINE = re.compile(r"^(?:https?://)?(\d+\.\d+\.\d+\.\d+)(?::(\d+))?/?$")

def owner(address):
    try:
        address = ipaddress.ip_address(address)
    except ValueError:
        return None
    return next((name for name, nets in NETS if any(address in net for net in nets)), None)

NETS = [(name, [ipaddress.ip_network(_) for _ in nets.split()]) for name, nets in RANGES.items()]

def main():
    assert owner("23.227.38.32") == "Shopify" and owner("8.8.8.8") is None
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    found = seen = 0
    for path in sorted(glob.glob(os.path.join(root, "mal*", "*.txt"))):
        if os.path.basename(path).startswith("sinkhole_"):
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            for number, line in enumerate(f, 1):
                match = LINE.match(line.split(" #")[0].strip())
                if match and match.group(2) in WEB:
                    seen += 1
                    name = owner(match.group(1))
                    if name:
                        found += 1
                        print("%s:%d  %s is %s" % (os.path.relpath(path, root), number, match.group(0), name))
    print("[%s] %d of %d web addresses belong to a shared service" % ("x" if found else "i", found, seen))
    return 1 if found or not seen else 0

if __name__ == "__main__":
    sys.exit(main())
