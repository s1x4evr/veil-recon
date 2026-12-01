# Service identification correction — probe-first attribution

## Rule

A product's **own API surface** discloses its identity and version. A default `404` root plus a framework servlet header (e.g. `org.glassfish.jersey.servlet.ServletContainer` with a Jetty container) is **not** evidence that the target runs several separate legacy stacks.

## Worked case — `92.252.249.146` (Jitsi node), port 8080/9090

nmap reported: 8080 = GlassFish/Jersey (`ServletContainer`), 9090 = Jetty; root `/` = 404 (`Error 404 Not Found`, `SERVLET: org.glassfish.jersey.servlet.ServletContainer`).

Active probes changed the picture:

| Probe | Result | Meaning |
|---|---|---|
| `GET /about/version` | `{"name":"JVB","version":"2.3-215-gbee626bf","os":"Linux"}` | **Jitsi Videobridge REST** — the product, not a separate GlassFish |
| `GET /about/health` | empty body | health-beacon, no version leak |
| `GET /colibri/` | 404 | JVB REST only behind auth |
| root `/` | 404 Jetty default | embedded Jetty, not a separate product |

**Verdict:** 8080 = JVB REST API, 9090 = embedded Jetty — both are the standard Jitsi Videobridge stack, **not** GlassFish + a second legacy Java application. This kills the "large legacy stack = critical vector" alarm. Remaining findings: JVB version `2.3-215` is behind the current `2.3-318` (2026-09) → keep updated; the internal REST/health API is exposed to the internet → not needed outward (config issue, not a new product).

## How to apply

1. When default-404 + framework header appears, probe the component's own API paths before widening to a multi-stack/legacy theory: `/about/version`, `/about/health`, `/status`, `/colibri/`, `/info`, or framework-specific endpoints.
2. The **component name + version** from the probe decide the finding. Cross-check with `nmap -sV` / `service_fingerprint` and with vendor docs.
3. A "separate deployment" verdict needs evidence of a second, independent installation — an embedded framework server inside a product is not that.
4. Specific products: for Jitsi/JVB, the REST/health API is internal to the Jitsi stack (Jicofo/Prosody → JVB). Publishing it to the internet is a management/config issue, not a new component.

**Do not write:** "GlassFish + Jetty = legacy Java stack" from a header alone. The probe is the record.
