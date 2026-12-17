# FAQ

For setup, see the [install guide](install.md). For what each tier blocks,
see the [project overview](overview.md).

## Table of contents

**Getting started**

- [Choose SAFE or STRICT](#which-tier-should-i-use)
- [List formats and matching scope](overview.md#format-scope)
- [Coverage outside Germany](#im-not-in-germany--do-the-lists-still-work-for-me)

**Troubleshooting**

- [Netflix and other streaming apps](#will-this-break-netflix--prime--hbo--youtube)
- [TV reports no internet with STRICT](#the-tv-says-it-is-offline-with-strict-enabled)
- [AirPlay fails after the pairing code](#airplay-says-unable-to-connect-after-the-pairing-code)
- [Keep the LG Content Store working with STRICT](#i-want-strict-but-keep-the-lg-content-store)
- [Clock and HTTPS failures after power loss](#homebrew-channel--https-apps-fail-after-power-loss-or-cold-boot)
- [TV bypasses Pi-hole or AdGuard](#my-tv-ignores-my-pi-hole--adguard-why)

**Advanced setup and reporting**

- [IPv6 bypass](#can-ipv6-bypass-my-blocklist)
- [DNS-egress hook: resolver selection](#how-does-the-dns-egress-hook-pick-its-resolver_ip)
- [Exceptions with hosts-format lists](#do-exceptions-work-with-the-hosts-format-lists)
- [Why SAFE doesn't block all of `lge.com`](#why-doesnt-safe-block-all-of-lgecom-instead-of-individual-hosts)
- [LAN discovery and `in-addr.arpa`](#why-arent-in-addrarpa--lan-discovery-queries-blocked)
- [Report a missing domain or false positive](#why-is-a-domain-missing--how-do-i-report-a-false-positive)

## Which tier should I use?

- **SAFE** — lower-disruption ad/ACR/telemetry coverage; intended to preserve features, not universally compatible. Includes explicit historical exceptions.
- **STRICT** — SAFE plus feature-affecting services, weak/inferred candidates and anchors. Accept functional loss and broader collateral risk; it does not guarantee silence. See [scoped compatibility](overview.md#compatibility) before choosing.

Root is only required for the `/etc/hosts` install path on the TV itself.
DNS-level blocking never needs root. If you use dnsmasq, see the
[installation and upgrade notes](install.md#dnsmasq).

## Will this break Netflix / Prime / HBO / YouTube?

They worked in the historical German G1 app audit, not a test of today's enlarged lists or every TV. [The compatibility table](overview.md#compatibility) records that scope, SAFE's exceptions and the unresolved Netflix/UniFi report #21. STRICT is not guaranteed to preserve streaming.

Disney+ and other untested apps remain unverified; separate infrastructure alone does not prove compatibility.

## The TV says it is offline with STRICT enabled

If webOS shows **“No signal on Server”** or an app says **“No Internet
Connection”** while other apps still work, check whether your resolver
blocked `lgtvonline.lge.com`. [Glasshouse device research](https://github.com/rorygallagher2024/glasshouse/blob/main/docs/development/TV-RESEARCH.md#airplay-and-the-connman-probe-oled65c68la-webos-11)
identifies it as the webOS IPv4 connectivity check on one model. In an
[independent Moonfin report](https://github.com/Moonfin-Client/Smart-TV/issues/402)
on an OLED65C5PUA (webOS 25), webOS reported the TV offline and Moonfin
refused to connect even though other apps still worked. That is not proof
that the TV lost internet access or that this hostname caused the Netflix
playback error in [#21](https://github.com/furkan-bayrak/lg-tv-blocklist/issues/21).

If the TV's query log shows the hostname is blocked, temporarily allow just
`lgtvonline.lge.com` for the TV, leaving the rest of STRICT enabled. In
Pi-hole, use an exact allowlist entry. Confirm that the query is no longer
blocked, then retest the TV's network status and the affected app. Do not
allow the whole `lge.com` zone. Remove the exception if it doesn't help.

## AirPlay says "Unable to Connect" after the pairing code

**Reported with STRICT:** the first AirPlay pairing after power-on can fail
even when the clock is correct. The TV asks LG's shared SDP service to check
its MFi (Apple accessory) key. With that service blocked, the online request
fails and the TV waits about ten seconds; the sender gives up first.
This is not fixed merely by setting the clock or installing our clock hook.

**Evidence:** [issue #29](https://github.com/furkan-bayrak/lg-tv-blocklist/issues/29)
reports a UAE B4, webOS 25 `10.3.2-33`, using `ae.nextlgsdp.com`.
The reporter supplied service configuration and logs, and tested a rooted
skip-check workaround after cold boot and standby. An upstream maintainer
[reproduced the failure and tested that workaround on a G4, webOS 9.2.4](https://github.com/lewisdoesstuff/lifesgoodwithoutspying/pull/71).
The reporter has **not tested unblocking the host** as an AirPlay fix.
Neither outcome establishes compatibility on every model or region.

**Without changing the TV's credential-check behavior:** try allowing only
the actual SDP host your TV queries. For the reported UAE host, an AdGuard
Home custom exception is:

```text
@@||ae.nextlgsdp.com^
```

This allows that hostname and its descendants, not the whole `nextlgsdp.com`
zone. It also allows other services sharing that hostname: this is a privacy
tradeoff, not an AirPlay-only exception. Do not allowlist the entire SDP zone.
Use your TV's query log to identify its actual regional host rather than
copying `ae.` blindly.

- **Pi-hole / NextDNS:** add the specific hostname to the allowlist and check
  the query log to confirm it overrides the parent-zone block.
- **dnsmasq / regex filtering:** use your resolver's supported per-host
  exception or adjust the conflicting zone/regex rule; AdGuard's `@@` syntax
  is not portable. Confirm that the target resolves without opening the zone.
- **TV hosts file / layered blockers:** remove that hostname's sinkhole
  mappings from both IPv4 and IPv6 entries and from any boot-time source that
  recreates them. A router exception cannot override `/etc/hosts`, and a TV
  change cannot override your gateway or another blocker.

After DNS caches expire or are cleared, test the first code-based pairing
after a cold boot, then after standby/wake. Record the queried host and the
result. This exception is a diagnostic starting point, **not a verified fix**.
To undo it, remove the exception and restore any removed blocking entries.

**Rooted alternative while keeping SDP blocked:** LGWSS 0.12.1 and
[Glasshouse's implementation](https://github.com/rorygallagher2024/glasshouse/pull/1441)
keep a non-empty `/tmp/mfi_key_requested` directory so the daemon skips its
online MFi-key request. The B4 reporter confirmed pairing with these
workarounds; the TV still reads its existing key from secure storage.
This changes credential-check behavior and is not a DNS-list fix.
We do not install or ship a bypass hook. If you choose an upstream
implementation, follow its current installation and rollback instructions;
do not delete another tool's marker directory or assume disabling one blocker
removes blocks applied by others.

**SAFE correction:** `de.nextlgsdp.com` and `ca.nextlgsdp.com` are now STRICT-only
as a precaution for shared-service dependencies. Earlier traffic observations
did not prove telemetry-only purpose. AirPlay breakage on those DE/CA hosts
has not been demonstrated; SAFE AirPlay compatibility is not independently
tested by this project. Refresh old lists and remove stale manually imported
entries if you switch to SAFE.


## I want STRICT but keep the LG Content Store

STRICT blocks whole zones (`||lge.com^`, `||lgeapi.com^`, `||nextlgsdp.com^`, ...) because store, update, telemetry, and account services all live inside those trees. To keep the store, carve out exceptions for the specific hosts it needs.

**The trap to avoid:** do NOT use umbrella exceptions like `@@||lge.com^`. That unblocks every `*.lge.com` host — including the firmware-OTA family (`snu`, `su`, `su-ssl`, `ngfts`, `gfts`) that STRICT exists to block. And in AdGuard, `$important` on an exception beats `$important` on a block (priority: important exception > important block > normal exception > normal block), so umbrella `$important` exceptions silently kill your own blocking rules. Our lists use no `$important`, so a plain `@@` exception is enough — only add `$important` if you are fighting another list's important blocks.

**Starting point (community-testing — not yet G1-verified; trim it with your own query log):**

```text
# SDP/store comms — needed for STRICT's adblock lists: the nextlgsdp zone anchor
# (||nextlgsdp.com^) covers de.ibs.; @@||de.lgtvsdp.com^ is belt-and-braces
# since 2026-09-16 (our lists no longer block the lgtvsdp family). Domains/hosts
# users can drop the whole block:
@@||de.lgtvsdp.com^
@@||de.lgeapi.com^
@@||de.ibs.nextlgsdp.com^
@@||a.lgappstv.com^
# Add only if your query log shows the store hitting them:
# @@||qt2-ngp-gl-prv-front.lge.com^
# @@||alkas.lge.com^
# @@||aic-updr.lge.com^
# @@||snsu.lge.com^
# @@||service.lgtvcommon.com^
# Thumbnails: whitelist the EXACT lgappstv.com host from your log — never the
# lgappstv.com umbrella (it also carries ad.lgappstv.com, an ad host):
# @@||<exact-host>.lgappstv.com^
```

If webOS itself says the TV is offline, see the
[connectivity check](#the-tv-says-it-is-offline-with-strict-enabled) before
adding store exceptions.

**Region prefixes:** the `de.` hosts above are what the German G1 audit saw — if your TV is in another region, swap `de.` for your prefix (`fr.`, `uk.`, `us.`, …) and confirm the exact hostnames against your query log. The blocked zones themselves are region-agnostic in the adblock lists (`||lgeapi.com^` also covers `fr.lgeapi.com`), so only the exceptions need adjusting.

Confidence varies — that is why this is a starting point, not gospel. STRICT annotates `de.lgeapi.com` as *store/billing interplay unproven* and `de.ibs.nextlgsdp.com` as *store risk* (both are caught by their zone anchors), and `a.lgappstv.com` as *app-update function unproven*. External sources fill the rest: `lgeapi.com` is the region App Store backend (public reverse-engineering, e.g. webos-unclutter); `lgtvsdp.com` is LG's Service Delivery Platform ("responsible for Content Store communication among others" — webosbrew wiki) — our lists no longer block its apex (dropped 2026-09-16: `||lgtvsdp.com^` also covered every country's time-sync host), so `@@||de.lgtvsdp.com^` is belt-and-braces now, useful only against other lists; `nextlgsdp.com` may carry in-app billing and STRICT blocks it as a whole zone (`||nextlgsdp.com^` covers `de.ibs.nextlgsdp.com`), so those exceptions are the ones store comms rely on; `lgappstv.com` is the store CDN apex.

**Keep unrelated protection in place:** narrow store diagnostics should not automatically allow the whole OTA/ThinQ/Channels or ad/telemetry families. Their purpose annotations are not proof that every store path on every model is independent. Change only a correlated rule and record the outcome and rollback.

**ACR beacon:** the bare `cdpbeacon.lgtvcommon.com` returned NXDOMAIN in the 2026-09-12 snapshot. Cluster candidates remain weak STRICT; DNS alone does not establish migration or the original heartbeat on those twins. New SAFE promotion needs established purpose and an actual-scope blocking test, not just a traffic observation.

**How to verify on your network (AdGuard Home):**

1. Add the exceptions above as custom filtering rules (Filters → Custom filtering rules).
2. Query log → filter by the TV's IP → clear.
3. On the TV: open the store, browse, install a new app, update an app, reboot.
4. Look for blocked entries under `lge.com` / `lgeapi.com` / `nextlgsdp.com` / `lgappstv.com` / `lgtvcommon.com` that coincide with something failing — whitelist only those exact hosts.
5. Retest store behavior, then follow the [independently resolvable-canary procedure](install.md#is-it-actually-blocking): require a fresh external A answer before treating a negative local answer as blocking proof. The historical bare beacon is not a blocking canary.
6. Report your final set via the issue tracker — verified sets get folded into this recipe with credit.

## Why doesn't SAFE block all of lge.com instead of individual hosts?

Because the umbrella includes functional store/update/account services, not only telemetry. SAFE uses narrower evidence-backed decisions and explicit exceptions; see [policy and format scope](overview.md). Suffix-consuming formats still reach descendants of each listed name.

## My TV ignores my Pi-hole / AdGuard. Why?

webOS TVs ship with a local stub resolver and hardcoded fallback DNS (`8.8.8.8` / `1.1.1.1`), so they can bypass your LAN DNS. Packet captures on our G1 confirmed the stub ignoring LAN DNS. Fix it at the router, not the TV: NAT-redirect outbound port 53 to your DNS server, and block outbound 853 (DNS-over-TLS) — optionally known DoH endpoints too. On a rooted TV (webosbrew), [`examples/webos-hooks/`](../examples/webos-hooks/) has a ready-made hook that applies the port-53 redirect and the 853 drop on-device. See the README's resolver caveats.

## Can IPv6 bypass my blocklist?

Yes, when your redirect is IPv4-only. The usual setup (see [caveat 1](../README.md#the-two-caveats)) NATs outbound IPv4 port 53 to your resolver and drops 853. A TV with a global IPv6 address does not need IPv4 DNS: if your router advertises DNS servers over IPv6 (RDNSS in its router advertisements), the TV can query those directly over IPv6 and the v4 rules never see the packet. Encrypted DNS over IPv6 (853) slips through the same way.

**How to check:**

- Router admin: does your IPv6 setup advertise DNS servers (look for RDNSS, IPv6 DNS, or an "advertise DNS" option)?
- Query log: with IPv6 enabled, do the TV's queries still arrive? A TV that is clearly online but never appears in the log is the signature. The query-log step is in the [install guide](install.md#after-install).

**Cheapest fixes, router first:**

1. Point the DNS servers advertised over IPv6 at your resolver's IPv6 address, or turn the IPv6 DNS advertisement off so the TV falls back to IPv4.
2. Firewall IPv6 udp/tcp 53 and 853 outbound, allowing only your resolver (the v6 twin of the v4 rule).
3. Disable IPv6 on the LAN, if nothing else on your network needs it.

**Rooted TV:** the [`02-block-dns-egress` hook](../examples/webos-hooks/02-block-dns-egress.sh) already drops IPv6 53 and 853 where `ip6tables` works. Some kernels lack it, and the hook logs a `WARNING:` instead of filtering; check `/var/log/02-block-dns-egress.log` and the [hook caveats](../examples/webos-hooks/README.md#caveats).

**Honest note:** the fixes above depend on your router, and our own G1 could not test them: its IPv6 guard hit the no-`ip6tables` case, so the hook's v6 drops are untested on our hardware.

## How does the DNS-egress hook pick its `RESOLVER_IP`?

It tries, in order:

1. **`RESOLVER_IP` override** — if you set it (environment variable or hardcoded), that wins.
2. **The TV's configured DNS server** — `dns1` read from `com.webos.service.connectionmanager/getStatus`. This works on webOS 6.x (verified on our rooted G1). The first usable IPv4 `dns1` is used; IPv6 values and `0.0.0.0` are skipped, and disconnected interfaces omit the dns fields entirely.
3. **The default-route gateway** — the fallback, used when the API is unavailable (older firmware, boot before the network is up, `luna-send` missing).

`/etc/resolv.conf` is a dead end: it points at a localhost stub (`127.0.0.1` / `::1`) and reveals nothing about the configured DNS — that is why the hook asks connectionmanager instead.

That matters because if detection does fall back to the gateway and your router forwards DNS to your own resolver, queries still get answered — but they arrive via the router/gateway: per-device attribution is lost, and depending on the router's config they may bypass your resolver and its filtering entirely.

**Point it at your own resolver:** set `RESOLVER_IP` to your resolver's IP — hardcoded near the top of `02-block-dns-egress.sh` (most reliable, since the init environment may not pass environment variables) or as an environment variable:

```sh
RESOLVER_IP=192.168.178.53 sh /var/lib/webosbrew/init.d/02-block-dns-egress
```

**Already ran the hook this boot?** Changing `RESOLVER_IP` on a re-run does not replace the old rule — the hook only appends, so the stale DNAT rule stays first-match and keeps winning, while the success line still reports the new IP. Remove the old rules first with `sh rollback-dns-egress.sh` (it auto-detects the same resolver the hook picks; pass `RESOLVER_IP=<old-resolver>` if the rules were created with a different one), then re-run with your `RESOLVER_IP` — or hardcode it and reboot: the kernel rules are rebuilt empty at boot.

**Verify:** the hook logs the resolver it chose and where it came from — look for `resolver: <IP> (source: environment|connectionmanager|default-route gateway)` in `/var/log/02-block-dns-egress.log` (fallback `/tmp/02-block-dns-egress.log`); the success line `dnat 53 -> <IP>` carries the same IP.

## Homebrew Channel / HTTPS apps fail after power loss or cold boot

**Symptom:** after power loss or any cold boot, HTTPS downloads start failing — e.g. the Homebrew Channel cannot fetch its repo or install apps and errors out with `(0)`, or apps report TLS errors like *"certificate is not yet valid"*.

**Cause:** the TV clock is stuck at `2021-01-01`. On our rooted G1 the RTC does not survive power loss, and the TV's built-in time sync talks to LG's SDP time endpoints (`lgtvsdp.com` / `nextlgsdp.com` families) — older copies of the lists blocked the whole SDP time family, so the clock never recovered. Every strict-TLS connection is then rejected as "not yet valid".

**If you run an older copy of the lists:** re-pull them. Since 2026-09-16 the SAFE tier does not block the `<cc>.lgtvsdp.com` time hosts (the apex was removed — in adblock format it covered every country's clock host) and no longer generalises the `<cc>.nextlgsdp.com` region hosts. STRICT still blocks the whole `nextlgsdp.com` zone by design; if the time or store path still fails there (or another list blocks the time hosts), allowlist your country's hosts — replace `<cc>` with your region prefix, e.g. `de.`:

```text
@@||<cc>.lgtvsdp.com^
@@||<cc>.nextlgsdp.com^
@@||<cc>.ibs.nextlgsdp.com^
```

The bare region host (`<cc>.nextlgsdp.com`) may supply time too; the third line keeps the region store/billing path reachable. These are host-specific exceptions, not an allowlist for the entire `nextlgsdp.com` zone. In [issue #24](https://github.com/furkan-bayrak/lg-tv-blocklist/issues/24), a UAE B4 owner reports needing `ae.nextlgsdp.com` open for the clock while running STRICT. Use the hosts your TV actually queries; the Australian observations in [issue #23](https://github.com/furkan-bayrak/lg-tv-blocklist/issues/23) do not include a live-block test.

**Quick check (root/SSH):** run `date` on the TV — if it shows a 2021 date, this is the same problem.

**Fix:** install the [`04-sync-clock` hook](../examples/webos-hooks/04-sync-clock.sh) — it sets the clock at boot from the `Date:` header of a plain-HTTP request (no NTP tools needed). Install steps: [hook README](../examples/webos-hooks/README.md#the-clock-sync-hook).

**Temporary manual fix (root/SSH):** set the clock once by hand, e.g. `date -s '2026-09-16 12:00:00'` — it will reset again on the next cold boot until the hook is installed.

## Why aren't `in-addr.arpa` / LAN discovery queries blocked?

Because they never leave the LAN. Reverse lookups under `in-addr.arpa` are answered by your local resolver in milliseconds, and discovery protocols (SSDP, mDNS) are link-local multicast — adding them to a DNS blocklist would not stop a TV from enumerating the LAN, it would only break reverse name resolution for everything else using that resolver. Stopping the scan itself needs device- or network-level rules (firewall drops of discovery traffic on a rooted TV or at the router), and expect that to break discovery-dependent features like casting. If the concern is the cloud side of the feature, the STRICT entry `ueiwsp.com` (QuickSet Cloud) covers it.

## Do exceptions work with the hosts-format lists?

AdGuard Home evaluates `@@` exceptions at the engine level, but the official docs only guarantee modifier semantics (`$important`, `$badfilter`) for rule-style filters — modifiers do not work with `/etc/hosts`-style entries. Our lists use no modifiers, so a plain `@@` exception works; still, for AdGuard Home we recommend the `-adblock.txt` URL anyway, because only the adblock and dnsmasq formats give whole-zone semantics for STRICT's zone anchors.

## I'm not in Germany — do the lists still work for me?

Depends on your tier and format. In the **adblock** and **dnsmasq** formats, **STRICT is region-complete for its anchored families**: its zone anchors (`||lgeapi.com^`, `||nextlgsdp.com^`, ...) and apex entries (`||lgsmartad.com^`, ...) match every subdomain, including region-prefixed hosts like `fr.lgeapi.com` and `fr.nextlgsdp.com`. The newly reported `au.app.lgwebostv.com` and `au.elastic.lgwebostv.com` are STRICT-only exact entries, with no `lgwebostv.com` zone anchor: other countries in that family are not automatically covered. One deliberate exception since 2026-09-16: the `lgtvsdp.com` time-sync family carries no zone or apex entry in any tier, so its `<cc>.` hosts stay reachable (see the clock entry above).

**SAFE's adblock and dnsmasq lists only cover region siblings under the apexes it actually contains.** It blocks the `lgsmartad.com` family wholesale (`||lgsmartad.com^`), and it no longer blocks the `lgtvsdp.com` family. The bare regional `nextlgsdp.com` hosts are now STRICT-only, including the former SAFE `de.`/`ca.` entries (see the [AirPlay evidence](#airplay-says-unable-to-connect-after-the-pairing-code)). SAFE also has no `lgsmartplatform.com` zone anchor: its exact `de.emp.lgsmartplatform.com` entry does not cover `fr.emp.lgsmartplatform.com`.

The **domains/hosts formats are exact-name** for everyone: `de.lgeapi.com` does not block `fr.lgeapi.com`, and hosts files cannot wildcard subdomains — so those formats only cover the region prefixes present in the lists, and they are where `localize.py` matters most.

For exact-name use outside Germany, the built lists cover the known source prefixes (`de.`, `us.`, `ca.`, `au.`, `ae.` today). For anywhere else, localize them and repeat the run after every list update:

```sh
python scripts/localize.py --region fr
```

That writes `lists-regions/fr/` (all 8 non-regex lists plus `SHA256SUMS`), rewriting only entries with a known source prefix (`de.`, `us.`, `ca.`, `au.`, `ae.` today). The output header marks the result **unaudited**: most endpoints for your region were never observed in our German audit, so verify against your own query log before relying on them.

**Use your TV's real prefix.** Take it from the query log: LG does not always serve a country under its ISO code, for example `uk.`, not `gb.`. A wrong prefix rewrites nothing and blocks nothing.

**Serve the output to your blocker.** The files land on the machine that ran the script; copy the `lists-regions/<cc>/` files to wherever your blocker reads lists from, or serve the directory over HTTP from a machine on your LAN (any static file server, for example `python -m http.server`) and subscribe to that URL.

**Which path should you take?**

| Your blocker | What to do |
|---|---|
| Pi-hole / AdGuard Home | Choose the normal subscription; optional regex extends explicitly tagged families only. Re-paste updated regex rules manually; it does not cover every LG family or region endpoint. |
| Exact-name only (hosts files, plain domains, some routers) | Localize and serve the output, and repeat after every list update. |
| NextDNS | No regex and no list URLs: add zone anchors as plain denylist entries, then canary-test. |
| Rooted TV `/etc/hosts` | The localized `-hosts.txt` must be redeployed to the TV, which resets on reboot; keep your copy somewhere persistent. |

**Regex extends only explicitly tagged families.** The SAFE regex includes audited two-letter families such as `emp.lgsmartplatform.com`; it does not generalize every country-looking hostname. STRICT also includes its zone anchors. SDP regional families are deliberately never generalized through tags. These are pasted rules, not subscriptions; [refresh them manually](install.md#keeping-the-lists-up-to-date).

Both files go in Pi-hole's **Regex filters**, never an adlist. In AdGuard Home wrap each line in slashes and add it as a custom rule. SAFE adblock/dnsmasq already cover descendants of `lgsmartad.com`, including country names there; regex is not needed for that existing apex coverage. Regex supplements subscriptions because untagged, unanchored hosts have no regex line. See the canonical [format-scope table](overview.md#format-scope).

**NextDNS** can't use them at all (no regex support). For whole-family reach, add a zone anchor itself as a plain denylist entry (`lgtvcommon.com`), because subdomains are blocked automatically, with the same widening caveat as STRICT. For the full list, [`scripts/nextdns_sync.py`](../scripts/nextdns_sync.py) bulk-adds a list file to your NextDNS denylist. It dry-runs by default and only writes with `--apply`; the API key goes in the `NEXTDNS_API_KEY` environment variable. See the [install guide](install.md#nextdns).

One warning for `strict-wildcard.txt`: whole-zone blocking is new if you were on the exact-name lists, so read [keeping the Content Store](#i-want-strict-but-keep-the-lg-content-store) first. Note also that its `@@||host^` exceptions are AdGuard syntax; in Pi-hole an allowlist entry is an exact domain or its own regex.

If you have a query log for your region, it is exactly the evidence needed to extend the regional entries upstream: see [regional query logs welcome](../CONTRIBUTING.md#1-evidence-over-guesses). A prefix confirmed by a query log is added to `SOURCE_REGION_LABELS` so future `localize.py` runs rewrite it automatically.

## Why is a domain missing / how do I report a false positive?

See [CONTRIBUTING](../CONTRIBUTING.md) — the evidence bar is the point of this project. Use the issue templates. The [AU/UAE report notes](regional-reports.md) show how observed hosts are classified, how coverage differs by format, and what diagnostics a breakage report needs.
