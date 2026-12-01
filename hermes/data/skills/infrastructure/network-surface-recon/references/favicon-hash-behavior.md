# `favicon_hash` — Fingerprinting Origin IPs & Web Fronts

Tool: `favicon_hash(target="<url_or_host>")` (or `args=["<target>"]`) in `scanner 1.30.0`.

## Capabilities & Behavior
- Resolves the target with SSRF validation and IP-pinning, sends proper TLS SNI and `Host` headers, follows safe `http -> https` redirects on validated hosts, and accepts self-signed certificates.
- Computes both **Shodan MurmurHash3** (`http.favicon.hash:<hash>`) and **Censys/FOFA MD5** (`services.http.response.favicons.md5_hash: "<md5>"`).
- Works both against bare Origin IPs (`http://45.130.151.147`) and virtual hosts / CDN-fronted domains (`https://target.example`).

## Triage & Attribution Rules
1. **Check `content_type` in the response:**
   - If `content_type` is `text/html` instead of `image/*`, the server returned a default parking/error page (e.g., FASTPANEL fallback stub `-437285948` / MD5 `b7759166a0f1807b202b45f510c2172e`) rather than a site icon. Label it as a **panel/server stub fingerprint**, not the application's favicon.
2. **Cluster & Origin Pivoting:**
   - Query `shodan_ctl` / `censys_search` with the returned MurmurHash3 or MD5 hash to locate sibling hosts sharing the exact same panel or web template.
   - Always corroborate co-hosting or shared ownership with `rapiddns`, TLS certificates (`httpx`), or analytics IDs (`html_artifacts`) before asserting cluster attribution.
