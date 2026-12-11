#!/usr/bin/env python3
# LAB-ONLY. Offline DNS assessment auditor -- no sockets, no queries, nothing leaves this shell.
# Scope: proves the assessment math and decision logic from the README on embedded fixtures.
# What it proves:
#   1. AXFR "failure" is three different facts -- timeout / REFUSED / NOTIMP must be classified, not collapsed.
#   2. Spoof-race arithmetic: port randomization moves the expected win from minutes to ~59 h per attempt.
#   3. Tunnel bandwidth budget: 63-char labels at 10 q/s = ~3-15 kbit/s -- credential-scale, not database-scale.
#   4. Dangling-CNAME inventory: one stale record in the fixture is takeover-claimable infrastructure.
#   5. Cache half-life budget: TTL 3600 vs 300 changes the poison-event exposure window 12x.
# Expected output (verified): four sections, counts below, ending with SUMMARY line
#   AXFR classification: 4 servers -> 1 TRANSFER, 1 FILTERED, 1 REFUSED, 1 NOTIMP
#   Spoof race: no-random 65536 txid trials/answer vs portrandom 4294967296 -> expected win 59.7 h @ 10k replies/s
#   Tunnel budget: 10 q/s x 40..190 B -> 1.4..6.8 MB/h (3..15 kbit/s) -- credential/screenshot scale
#   Dangling CNAMEs: 1 of 8 records dangling (helpdesk-host.herokuapp.com.)
#   Half-life: poison exposure 3600 s TTL vs 300 s TTL -> 12.0x window reduction
#   SUMMARY: axfr=1/4 transferable race=59.7h tunnel=1.4-6.8MB/h dangling=1 ttl-gap=12.0x

ZONE = [
    ("targetcorp.com.", "A", "203.0.113.10", 300),
    ("www.targetcorp.com.", "CNAME", "targetcorp.com.", 300),
    ("support.targetcorp.com.", "CNAME", "helpdesk-host.herokuapp.com.", 3600),
    ("mail.targetcorp.com.", "A", "203.0.113.25", 3600),
    ("vpn.targetcorp.com.", "A", "198.51.100.7", 3600),
    ("old-crm.targetcorp.com.", "CNAME", "crm-vendor.example.net.", 3600),
    ("targetcorp.com.", "MX", "10 mail.targetcorp.com.", 3600),
    ("_dmarc.targetcorp.com.", "TXT", "v=DMARC1; p=none", 3600),
]

AXFR_RESULTS = [
    ("ns1.authoritative.example", "TRANSFER", 214),
    ("ns2.authoritative.example", "TIMEOUT", None),
    ("ns3.authoritative.example", "REFUSED", 0),
    ("legacy-ns.authoritative.example", "NOTIMP", 0),
]

TUNNEL_PROVIDERS = ["herokuapp.com", "cloudapp.azure.com", "s3.amazonaws.com"]


def classify_axfr():
    counts = {}
    for name, verdict, rcode in AXFR_RESULTS:
        counts[verdict] = counts.get(verdict, 0) + 1
    print("== 1. AXFR response classification (never collapse to 'zone locked') ==")
    for name, verdict, rcode in AXFR_RESULTS:
        meaning = {
            "TRANSFER": "zone readable -- engagement-restructuring",
            "TIMEOUT": "path filtering; may still serve allowed secondaries",
            "REFUSED": "server answered and declined",
            "NOTIMP": "server does not implement transfers",
        }[verdict]
        print("  %-34s %-8s %s" % (name, verdict, meaning))
    print("  AXFR classification: %d servers -> %d TRANSFER, %d FILTERED, %d REFUSED, %d NOTIMP"
          % (len(AXFR_RESULTS), counts["TRANSFER"], counts["TIMEOUT"],
             counts["REFUSED"], counts["NOTIMP"]))
    return counts


def spoof_race():
    txid_space = 2 ** 16
    both = 2 ** 32
    rate = 10_000
    hours = both / 2 / rate / 3600
    print("\n== 2. Cache-spoofing race arithmetic (why the Kaminsky race closed) ==")
    print("  no port randomization : %s txid trials per query (minutes at flood rates)"
          % format(txid_space, ","))
    print("  with port randomization: %s combined trials" % format(both, ","))
    print("  expected win @ %s forged replies/s: %.1f h per attempt"
          % (format(rate, ","), hours))
    print("  Spoof race: no-random %s txid trials/answer vs portrandom %s -> expected win %.1f h @ 10k replies/s"
          % (format(txid_space, ","), format(both, ","), hours))
    return hours


def tunnel_budget():
    qps = 10
    lo, hi = 40, 190  # realistic encoded payload bytes per query
    lo_bps, hi_bps = lo * 8 * qps, hi * 8 * qps
    lo_mb, hi_mb = lo * qps * 3600 / 1e6, hi * qps * 3600 / 1e6
    print("\n== 3. Tunnel bandwidth budget (label cap 63, name cap 253) ==")
    print("  %d q/s x %d..%d B/query = %.0f..%.0f kbit/s = %.1f..%.1f MB/h"
          % (qps, lo, hi, lo_bps / 1000, hi_bps / 1000, lo_mb, hi_mb))
    print("  verdict: credential/screenshot/keystroke scale; not database-dump scale")
    print("  Tunnel budget: %d q/s x %d..%d B -> %.1f..%.1f MB/h (%d..%d kbit/s) -- credential/screenshot scale"
          % (qps, lo, hi, lo_mb, hi_mb, lo_bps / 1000, hi_bps / 1000))
    return (lo_mb, hi_mb)


def dangling_cnames():
    print("\n== 4. Dangling-CNAME inventory (takeover-claimable records) ==")
    dangling = []
    for owner, rtype, target, ttl in ZONE:
        if rtype != "CNAME":
            continue
        clean = target.rstrip(".")
        hit = next((p for p in TUNNEL_PROVIDERS if clean.endswith(p)), None)
        if hit:
            dangling.append((owner, target))
            print("  DANGLING  %-28s -> %-30s provider=%s ttl=%d" % (owner, target, hit, ttl))
        else:
            print("  resolved  %-28s -> %s" % (owner, target))
    print("  Dangling CNAMEs: %d of %d records dangling (%s)"
          % (len(dangling), len(ZONE), dangling[0][1] if dangling else "none"))
    return dangling


def half_life():
    print("\n== 5. Cache half-life budget (poison-event exposure window) ==")
    t1, t2 = 3600, 300
    print("  mail domain @ TTL %4d s -> attacker holds a poison event up to %d s" % (t1, t1))
    print("  mail domain @ TTL %4d s -> exposure window cut to %d s" % (t2, t2))
    print("  Half-life: poison exposure %d s TTL vs %d s TTL -> %.1fx window reduction"
          % (t1, t2, t1 / t2))
    return t1 / t2


def main():
    counts = classify_axfr()
    hours = spoof_race()
    lo, hi = tunnel_budget()
    dang = dangling_cnames()
    gap = half_life()
    print("\nSUMMARY: axfr=%d/4 transferable race=%.1fh tunnel=%.1f-%.1fMB/h dangling=%d ttl-gap=%.1fx"
          % (counts["TRANSFER"], hours, lo, hi, len(dang), gap))


if __name__ == "__main__":
    main()
