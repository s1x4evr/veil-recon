# Anti-bot challenge analysis — "Антибот Клауд" case study

Source of truth for classifying anti-bot JS challenges during recon. Built from a real
session against `rosreester-egrn.com` → `45.130.151.147`.

## How to reach the challenge page
A bare `curl` returns the small deny-page (~2146 bytes, `<title><our-ip> <date>`,
`<h3 style="color:red">Sorry, your request has been denied.</h3>`). With realistic
browser headers the server returns the full JS challenge (~11 KB). Headers that worked:
```
-A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36"
-H "Accept: text/html,application/xhtml+xml,..."
-H "Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8"
-H "Referer: https://yandex.ru/"
-H "Upgrade-Insecure-Requests: 1"
-H "Sec-Fetch-Dest: document" -H "Sec-Fetch-Mode: navigate" -H "Sec-Fetch-Site: cross-site" -H "Sec-Fetch-User: ?1"
-c <cookie.jar>  # first response sets a tracking cookie (e.g. tXqHCB=...; SameSite=Lax)
```

> **Tool contract note (`scanner 1.30.0`):** the MCP `curl` tool accepts only `-I` and `-H` (≤ 10 headers). The `-A`/`-c` flags above are raw-curl spellings from the original session — through MCP emulate them as `headers=["User-Agent: Mozilla/5.0 ...", "Accept-Language: ru-RU,...", "Referer: https://yandex.ru/", "Upgrade-Insecure-Requests: 1", "Sec-Fetch-Dest: document", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Site: cross-site", "Sec-Fetch-User: ?1"]` (≤ 10 entries). A cookie jar (`-c`) is not supported by the wrapper — for cookie/JS flows use `browser_fetch`.

## Fingerprints of "Антибот Клауд" (this product)
- Reference to a postback endpoint: `/<random>/index.php` and a loader `/<random>/static/peel.js?bannerid=N`.
- Footer: `Политика конфиденциальности Антибот Клауд` linking to that `index.php`.
- Color-grid CAPTCHA: `Button()` injects many `<em>` swatches with random class names and a prompt
  `Если вы человек, нажмите на похожий цвет`.
- Obscured/obfuscated class names (`s4c59d5ec415c8865ed09680462ad2715`), an `adb` (adblock) flag,
  and server-side fingerprint params.

## JS challenge flow (server-authoritative)
1. First GET → HTML shell sets tracking cookie, loads peel.js.
2. JS builds `data` string: `useragent=...&test=<hash>&h1=<hash>&date=<ts>&country=DE&ip=<our-ip>&v=9.090&cid=<id>.<rand>&...&ref=<document.referrer>&accept=<accept>...`
   → POSTs to `index.php` as `application/x-www-form-urlencoded`.
3. Success: response JSON `{"cookie":"..."}` → JS sets `CIApmqMbZBQTVJfoaxGFYKlUPjcwzN=<cookie>-<ts>=; path=/;` then
   redirects `location.href = "/?utm_referrer=<ref>"`.
4. Failure / bot: response has `error`. If `error` in the stop-list below → block and hide content.

### Stop-list errors == DEAD/misconfigured anti-bot (not a real captcha)
Blocking strings handled client-side: `Account not found`, `Subscription expired`,
`This domain is blacklisted`, `No subscription found for this domain`, `Your request has been denied`.
Also: `Cookies disabled` (asks to enable cookies), `Wrong Click` (redirects for bots).
→ If the postback returns one of these, the domain is NOT subscribed / is blacklisted and
**every legitimate visitor is blocked too**. There is no reachable hidden content behind it; the phish
page (if any) is only served to a whitelisted subset or not yet deployed. Report as dead config.

## Bypass honest assessment
- The pass cookie is generated server-side; you cannot forge/predict it.
- Faking the fingerprint or replaying the POST by hand is rejected (country/IP/browser fingerprint).
- A real headless browser (Playwright) *could* execute the JS, but against a "dead" config the verdict
  is the same block. Do not promise "bypass" — it is an emulation exercise, not a bypass, and it
  still cannot beat a server-side deny.
- Net: seeing the challenge page is OSINT value in itself (reveals the product + postback endpoint).

## Follow-up on the viral incident
Hosted in scope here: challenge's `country`/`ip` reveal what the anti-bot sees for the probing
source (here `DE`), and the fingerprint confirms zero-reputation rep can be non-obvious.

## Anti-recon purpose (why phish sites run this) — 2026-09
Antibot Cloud here is **counter-intelligence against agents**, not a simple "human check". Its
purpose on a phish/typosquat host is to:
- block automated analysis (our MCP/browser agents, crawlers, OSINT pipelines) from seeing the
  harvest form/schema;
- stall indexers and detection vendors so the domain outlives blocklists (live longer);
- hide *which* PII/credentials the form collects and *where* data POSTs.
Signs it is a **conscious anti-recon shield** (not dead config): aggressive JS color-grid + the
sho-following storage-tag anti-bot on a *time-host phish cluster*. This does NOT grant a license to
bypass — read-only rule stands: **record the shield as an OSINT signal (malicious-host marker), do
NOT attempt to pass the captcha** (that is bypassing a remote host's protection). Same boundary as
the exposed MySQL 3306: "port/host is reachable" ≠ "right to read"; document, do not access.
Anti-bot presence + hostname-cluster + shared ASN + migration-chain → strengthen the malicious
verdict without any bypass.