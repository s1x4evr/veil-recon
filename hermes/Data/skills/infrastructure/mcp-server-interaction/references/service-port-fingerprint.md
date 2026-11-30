# Service Fingerprinting an Unknown Open Port (via Scanner MCP)

Use when a port scan reports an open TCP port with an ambiguous label (e.g., `msrpc`, `unknown`, or custom high ports) and you need to determine whether a genuine service or a stateful firewall/IPS is responding.

## 1. Confirm TCP Reachability via Scanner
- Run `network(action="check", host="<target>", port=<port>)` to distinguish `reachable: true` (SYN-ACK) from `Connection refused` (RST) or `timed out` (DROP/filtered).
- Do **not** probe external targets directly from the Hermes host shell (`execute_code`); keep all network traffic inside the `scanner` container egress.
- If a firewall is stateful/flapping (`open` in one probe, `filtered` in another), space probes a few seconds apart before concluding.

## 2. Targeted Banner & Protocol Probes (via Scanner)
1. **Service version & NSE safe scripts:**
   - `nmap(profile="services", target="<target>", ports="<port>")`
   - `nmap(profile="safe", target="<target>", ports="<port>")`
   - Poll `nmap_status(job_id="<job_id>")` until finished.
2. **HTTP/HTTPS & TLS checks (if web-like):**
   - `httpx(target="<target>", ports="<port>")`
   - `curl(url="http://<target>:<port>", head_only=True)` or `curl(url="https://<target>:<port>", head_only=True)`
   - `jarm(host="<target>", port=<port>)` (for TLS-enabled ports)

## 3. Interpreting Ambiguous / Middleware Responses
- **TCP `reachable: true` + `0` bytes / timeout on `services` and `httpx`:** indicates a non-HTTP binary protocol, a listener requiring a protocol-specific handshake (e.g., STUN/TURN, custom RPC), or a perimeter IPS/middlebox accepting TCP and dropping unauthenticated payloads. Report port reachability as `CONFIRMED` and service identity as `NOT TESTABLE` unless a protocol-specific banner is captured.
- **MSRPC (`135` / dynamic high ports) behind perimeter firewalls:** if `nmap` reports `msrpc` with `OS: Windows` but RPC Endpoint Mapper (`135`) is filtered, treat the port as an exposed Windows RPC surface (`reachability: CONFIRMED`) without assuming unauthenticated code execution (`host-compromise: NOT TESTABLE`).
- **UDP ports (`naabu` `u:<port>`):** silence (`open_ports: []` in `<1s`) means `NOT TESTABLE`, never `closed`, because UDP services only reply to valid protocol datagrams.
