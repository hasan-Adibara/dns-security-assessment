# DNS Security Assessment

DNS is the one protocol that appears in every phase of every engagement: reconnaissance input externally, attack surface internally, and a C2 and exfiltration channel that most SOC stacks still cannot see. This guide is the full assessment sequence we run against client DNS, from public zone hygiene through resolver posture to the internal namespace, and it assumes the assessor is comfortable reading zone files and pcap side by side.

## External: what the public namespace gives away

Start with the delegation map and try to break your own assumptions about scope. AXFR against every authoritative nameserver, for every zone you can associate with the client - the main domain, the acquisitions, the three-letter country-code domains marketing registered a decade ago. AXFR success is rarer than it used to be, but when it lands it hands you the internal naming convention, undocumented hosts and the VPN concentrator names that make the external VPN assessment twice as effective. I once pulled 11,000 internal hostnames from a forgotten zone on a secondary nameserver that a hosting provider still ran; that single response restructured the whole engagement.

Then walk the namespace for dangling references. Every CNAME that resolves to a deprovisioned cloud service is a potential takeover, and every takeover at a hostname that appears in OAuth redirect URIs, SPF records or login URLs is an account-takeover or phishing primitive rather than an informational note. Correlate the zone with certificate transparency logs: certs issued for hostnames the zone does not contain tell you where shadow infrastructure lives.

## Recursion, cache, and the amplifier question

Test every resolver, external and internal, for open recursion - but test it from the right vantage points. Resolver ACLs frequently distinguish source networks, so a resolver that refuses your clean VPS may answer happily from a customer IP range or from the client's own ASN. Both views go in the report, because the amplification exposure question is answered by what the internet can see, not what you can see from your test rig. A telco client with a leaking resolver is not just exposed, they are contributing attack infrastructure against other people, which their upstreams and regulators both care about.

Cache snooping, NXNSAttack-style delegation exposure and DNSSEC validation gaps round out the resolver tier. On DNSSEC: the finding is rarely "no DNSSEC" in isolation, it is the combination of no DNSSEC on a zone whose records feed authentication decisions (MX, SPF, DKIM selectors) - that is a phishing-enabler chain, and it is how I frame it in reports, because "consider deploying DNSSEC" gets ignored while "your email authentication chain is spoofable end to end" gets a ticket.

## Internal: the namespace nobody governs

Internal DNS is where the assessment actually earns its fee. Dynamic update permissions are the headline: a zone accepting unauthenticated updates lets an attacker register a name that a service principal or a GPO will trust. Test update permissions from a domain- joined and a non-domain-joined host, because the ACLs usually differ. Check WPAD and ISATAP records specifically - blocking those at the zone level is a known hardening step and its absence is a live WPAD-spoofing vector that pairs beautifully with the NTLM relay playbook.

Then read the zone as an asset inventory the client never audited: SRV records enumerating every Kerberos domain, LDAP and SIP service host; A records for management VLAN devices that should never have had names; PTR zones that leak the addressing plan. Stale records pointing at decommissioned hosts are a takeover risk if DHCP is willing to hand those names out. I have watched a test environment claim a decommissioned DC's name via dynamic update and collect kerberos tickets meant for the real one - it took an afternoon and it remains the cleanest domain-spoofing demo I have.

## Reporting angle

Structure DNS findings by blast radius, not by protocol feature: namespace-integrity findings (AXFR, takeover, dynamic update) first, channel findings (open recursion, amplification) second, hygiene last. MITRE maps the adversary use to T1071.004 (DNS as application-layer C2) and T1583/T1584 infrastructure abuse for the amplification angle; use those IDs so the client's detection team can map coverage. The single best remediation deliverable is a zone-governance table - zone, owner, update policy, TTL policy, DNSSEC state - because most DNS failures are governance failures wearing a protocol costume.

Scope and authorization. DNS queries are low impact, but active tests against resolver infrastructure (amplification simulation, cache poisoning PoCs) require explicit written approval, coordination with the client's NOC, and volume caps agreed in advance. Zone transfer and takeover PoCs only against domains confirmed in scope.