#!/usr/bin/env python3
import json
import os
import sys

import httpx

PORT = os.getenv("VPN_API_PORT", "8085")
TOKEN = os.getenv("VPN_API_TOKEN", "").strip()
BASE_URL = f"http://127.0.0.1:{PORT}"


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(
        "Usage: vpnctl <status|list|switch <profile.conf> [--allow-no-warp]|rotate|check>"
        )
        sys.exit(0)

    cmd = sys.argv[1]
    headers = {"Authorization": f"Bearer {TOKEN}"} if TOKEN else {}

    try:
        with httpx.Client(base_url=BASE_URL, headers=headers, timeout=30.0) as client:
            if cmd == "status":
                r = client.get("/status")
            elif cmd == "list":
                r = client.get("/profiles")
            elif cmd == "switch":
                # C2: no_WARP-профили отклоняются гейтом /switch (403) без явного флага
                args = [a for a in sys.argv[2:] if a != "--allow-no-warp"]
                allow_no_warp = len(args) != len(sys.argv) - 2
                if not args:
                    print(
                        "Error: specify profile filename, e.g. vpnctl switch 01_nl.conf "
                        "[--allow-no-warp]", file=sys.stderr,
                    )
                    sys.exit(1)
                r = client.post("/switch", json={"profile": args[0], "allow_no_warp": allow_no_warp})
            elif cmd == "rotate":
                r = client.post("/rotate")
            elif cmd == "check":
                r = client.post("/check")
            else:
                print(f"Unknown command: {cmd}", file=sys.stderr)
                sys.exit(1)

            print(json.dumps(r.json(), indent=2, ensure_ascii=False))
            if r.status_code >= 400:
                sys.exit(1)
    except (httpx.HTTPError, OSError) as e:
        print(f"Connection error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
