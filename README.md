<p align="center">
  <a href="https://github.com/stamparm/maltrail"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/stamparm/maltrail/master/docs/logo-dark.png"><img src="https://raw.githubusercontent.com/stamparm/maltrail/master/docs/logo.png" alt="Maltrail" width="360"></picture></a>
</p>

# Maltrail Trails

Maltrail Trails is the static detection content for [Maltrail](https://github.com/stamparm/maltrail):
more than a million indicators, sorted into three threat classes, each one attributed to the report it was
extracted from. "Trails" below is shorthand for Maltrail Trails.

New content lands here daily. For the current size, see the newest
[release](https://github.com/stamparm/trails/releases) — it reports the number of trails it was
assembled from.

## License

**TL;DR:** Internal defensive use, research, and teaching are free. If Maltrail Trails is systematically ingested or used as an intelligence source in a commercial product, service, MSSP/MDR offering, DNS/security service, or redistributed feed, you need separate written permission or a commercial license. Independently obtained IOCs may still be checked against and referenced to Maltrail Trails. Attribution or a link back to the repository does not make otherwise restricted commercial use permitted.

Maltrail Trails is free for **internal defensive use** — including use by companies to protect their own systems — and for bona fide **research, education and teaching**. If you want to build current Trails content or Trails-derived intelligence into a product, service, MSSP/MDR offering, OEM integration or redistributed feed, you need separate written permission. Commercial licensing, exceptions, and proportionate terms for smaller or early-stage projects: **sales@sekuripy.hr**.

Nothing already released is taken back: everything published up to and including [`e7d704c8c`](https://github.com/stamparm/trails/commit/e7d704c8c18f31eed28645cccb40fc53705f94be) remains MIT-licensed forever. New content is published under the [Maltrail Trails Community Data License 1.0](LICENSE.md) and becomes additionally available under CC BY 4.0 three years after publication. The license covers our curated Trails corpus, not independently sourced facts or Maltrail's third-party runtime feeds.

**For the exact terms, definitions and edge cases, read the [full license](LICENSE.md).**

### Commercial use clarification

If you obtained an IOC independently and only use Maltrail Trails as a reference or corroborating source, that is fine.

If Maltrail Trails itself is ingested, indexed, processed, correlated, or otherwise used as an input to a commercial product or service, the commercial license terms apply.

Providing attribution or a link back to Maltrail Trails does not change that.

## Why it is not in the main repository

Content lands here tens of times a day; the engine does not. When the two shared a repository,
`trails/static` accounted for **98.7% of every blob byte in the history** and 9,169 of 9,549
commits, which made `git log`, `git blame` and `git bisect` useless on the code — and meant updating
detection required pulling a new version of the software.

The main repository's history was not rewritten to hide that; the content simply moved here and
stopped growing there.

## How a deployment gets this

Not by cloning. Four times a day a workflow assembles every file into one CSV, compresses it and
publishes it as a release, so a deployment fetches one file:

```text
STATIC_TRAILS_URL https://github.com/stamparm/trails/releases/latest/download/trails.csv.gz
```

That is the default in `maltrail.conf`. Point it at a specific `content-YYYYMMDD-HHMM` release
instead to **pin** a version, so a bad publish is not immediately global.

Each release carries:

| asset | |
| --- | --- |
| `trails.csv.gz` | the assembled set, gzipped |
| `trails.csv.sha256` | sha256 of the **uncompressed** CSV — it identifies the trail set, not one compression of it |

The client checks that 65-byte digest before downloading anything, so a deployment that updates more
often than the content changes transfers 65 bytes. Assets are attested with GitHub's keyless
provenance:

```bash
gh attestation verify trails.csv.gz --repo stamparm/trails
```

Assembly is done by `core/assemble.py` **in the engine repository**, not here. It has to agree with
the engine on normalisation — `VALID_DNS_NAME_REGEX`, `IGNORE_DNS_QUERY_SUFFIXES`, the whitelist,
idna encoding — and a copy living here would drift from it. One implementation, versioned with the
code that must match it.

## File format

A trail file is plain text. One indicator per line, blank lines and `#` comments ignored:

```text
# Aliases: crysan, 3losh, 3loshrat, sheetrat

# Reference: https://twitter.com/CERT_Polska/status/1072793091856392192
# Reference: https://www.cert.pl/news/single/trojan-oraz-ransomware-w-kampanii/

213.152.161.99:47390
213.152.161.100:47390
```

An indicator may be a domain (without a port, `evil.com:8080` matches nothing), a URL or `host/path`, an IPv4 address, an `IP:port` pair, a CIDR
range, a JA3/JA4 fingerprint, a certificate hash, or a bracketed regular expression.

**A TLS fingerprint says what it is.** Write it with its type, one per line, so a hash is never
read as a name, nor one kind of hash taken for another:

```text
ja3:8527da8b8a640065e72ec6b6f99764f3
ja4:t13d1313h1_f57a46bbacb6_7f0f34a4126d
cert:9d30e06354c3c7c4cc83fd3cab5801df8385a776
cert:78b3ed83ebf4cd28c547d16bda7590577ec9b7ca24295f12bab651de65aee470
```

| type | value | matched against |
| --- | --- | --- |
| `ja3:` | MD5 hex, 32 characters | a client's TLS ClientHello, over TCP or QUIC |
| `ja4:` | the JA4 string (`t…` for TCP, `q…` for QUIC) | a client's TLS ClientHello, over TCP or QUIC |
| `cert:` | SHA-1 (40) or SHA-256 (64) hex of the DER certificate | the certificate a server presents (TLS 1.2 and older send it in the clear) |

The assembled set carries the bare value. A value that does not fit its type fails the gate; an
untyped hash still matches, but the gate warns until it is written with its type.

**`# Reference:` applies to the indicators below it, until the next one.** That is how the
dashboard cites a detection's source, so putting a citation in the wrong place misattributes every
indicator under it. A bare `# Reference:` with no value deliberately ends a group, so what follows
is not attributed to the citation above.

**`# Aliases:`** lists other names for the same family, once per file.

Both headers are exact: one `#`, one space, capitalised name, one colon, one space. The gate rejects
near-misses like `# Referecne:` rather than silently treating them as ordinary comments.

## The directory decides the threat class

The directory name becomes the classification in every event and feeds the severity the dashboard
shows:

| directory | means | example `info` |
| --- | --- | --- |
| `malware/` | confirmed malicious infrastructure | `asyncrat (malware)` |
| `malicious/` | malicious activity, broader than one family | `magentocore (malicious)` |
| `suspicious/` | worth looking at, not a verdict | `dynamic domain (suspicious)` |

The filename becomes the family name, with underscores as spaces: `apt_kimsuky.txt` →
`apt kimsuky (malware)`.

Only these three names carry meaning. Any other directory is class-less — so a new pile does not
invent a new threat class by accident.

## Every commit is gated

`.github/workflows/gate.yml` runs on every push, in seconds:

- **Reachable on the wire** — an entry that idna refuses, that `VALID_DNS_NAME_REGEX` rejects, or
  whose last label is dropped before lookup can never match anything. It is not detection, it is
  the appearance of detection.
- **Fingerprints fit their type** — a `ja3:`, `ja4:` or `cert:` value of the wrong shape would be
  left out of the build, so it fails here instead.
- **No canary matches** — no trail may match a name that must never be flagged. This is the check
  that sees regex trails; a popularity-list intersection cannot, because a pattern is never *equal*
  to a domain.
- **No established site**: a name on three popularity lists that was there a year ago too, an English word under `.com`, a
  university or a US government body does not get in as malware. The list is
  `tools/established.csv.zip` and `tools/established.py` rebuilds it. An entry that is right anyway
  goes into `tools/established.allow` with the reason.
- **Nothing listed only for its looks**: an icon, a page hash or a title finds everybody who uses the
  same template. In `apt_*.txt` a reference with such a rule may have 200 names, and what comes with
  free software (`tools/stock-pages.list`) is never a reason. List what the report names.
  `tools/lookalikes.allow` has the exceptions. An APT file may have 200
  domains under one reference, whatever brought them there.
- **No IP address without a port** in `malware/` and `malicious/`. An address changes hands within
  weeks, `IP:port` stays useful for years. Sinkholes are the exception.
- **No thousands of entries at once.** A threat may gain 200 entries between two releases, one report, page hash,
  title or address may bring 200 in all, and a threat may have 10,000 registered names. Nobody buys more for one
  malware. List what the report itself names, not what a search for something similar finds. `tools/check_size.py`
  stays red until the batch is out, and nothing new is published until then. `tools/size.list` has the exceptions
  with their reasons. Names a malware generates itself (DGA) are the usual one.
- **No big batch full of old sites.** A search by one trait (page hash, icon, title) brings honest sites along. When such a batch has more than 60 names,
  `tools/check_big_batches.py` looks up 40 of them and refuses it when more than one in ten was registered five or more
  years ago. Take those out, or run it with `--update` when they are right, for example hacked sites from a report.
  A shared DNS contact, a shared TXT record or the links on somebody's page are no proof at all: such a batch is always refused.
- **No public servers and no honeypots.** A sandbox report lists every address a sample talked to, also
  the public torrent, DNS and Tor servers it used like everybody else. The list has every Tor server since 2012 (`tools/public_ports.py` adds the newest). An address with dozens of open ports is a
  honeypot. `tools/check_noise.py` refuses both, and asks about the usual torrent ports 6881 and 51413. If the trail
  is right anyway, add `file address` to `tools/many-ports.allow`.
- **It assembles** — the same code the publisher runs.

A trail here becomes an alert on somebody else's network at three in the morning. `com.cn` was
listed as malware once; it is a ccTLD.

## Contributing

Open a pull request. An indicator needs:

1. **A verifiable source** under a `# Reference:` header — a report, a sandbox run, a VirusTotal
   link. "I saw it" is not a source.
2. **The right directory.** If you are unsure whether something is malicious or merely suspicious,
   it is suspicious.
3. **Specificity.** A shared platform's apex (`azurewebsites.net`), a public suffix, or a CDN edge
   address flags every tenant on it.
4. **The right file** — an existing family file if one fits, rather than a new one.
5. **More than a shared look.** A page hash, a title, a banner or a favicon matches everybody who
   runs the same software. Pivots like that brought in thousands of schools, shops and hosting
   customers. Take a name from one only if something else speaks against it too: a fresh
   registration, a lure in the name, a sample that talks to it. A real site that was hacked goes in
   as a full URL.
6. **An attack, not a product.** Somebody who hosts an AI agent, an API gateway or a scanner for
   themselves is not an indicator, whatever its login page is called. A tool belongs here when it was
   built to attack or when that one server was seen attacking.

The gate will tell you if an entry can never match or hits a canary. It cannot tell you whether the
indicator is *correct*; that is what the reference is for.

By submitting material for inclusion in Maltrail Trails, you agree to [§10](LICENSE.md). If your
contribution is accepted or incorporated into the official repository, then to the maximum extent
permitted by law you assign to Mikhail Kasimov and Miroslav Stampar all transferable rights you own
or control in that accepted contribution. Where a right cannot legally be assigned, §10 provides a
perpetual, irrevocable, transferable and sublicensable fallback license so the accepted contribution
can be maintained, commercially licensed and later made available under CC BY 4.0 with the rest of
Maltrail Trails. A submission that is not accepted or incorporated is not assigned merely because
you sent it. If you do not agree to those terms, do not submit material for inclusion.

5. **False positives** and **false negatives** in trail data: the fastest way is a right-click on the
threat in Maltrail 4.0 and then *Report to Maltrail*. An ordinary [issue](https://github.com/stamparm/trails/issues)
or [pull request](https://github.com/stamparm/trails/pulls) is fine too.

## Derived blocklist

A domain-only list derived from the `malware/` static trails is published at
[`maltrail-malware-domains.txt`](https://github.com/stamparm/trails/releases/latest/download/maltrail-malware-domains.txt).
The same file is at
[`raw.githubusercontent.com/stamparm/trails/blocklist/maltrail-malware-domains.txt`](https://raw.githubusercontent.com/stamparm/trails/blocklist/maltrail-malware-domains.txt)
for clients that fail on a release download, such as some Android blockers.

It can be used as an input to DNS filtering systems, subject to the terms in [`LICENSE.md`](https://github.com/stamparm/trails/blob/main/LICENSE.md). Operators should review and test it before enabling blocking, as threat-intelligence lists can contain false positives or indicators that are not appropriate for every environment.
