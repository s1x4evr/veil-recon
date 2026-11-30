# Telegram gateway patch — multi-file message refusal (`media_text_inlined_length`)

## Symptom

Sending 2+ files in one Telegram message → gateway refuses the turn:
```
gateway.session_envelope: Native admission refused: invalid_params (media_text_inlined_length) platform=telegram chat=... message=...
⚠️ Hermes refused this message (invalid_params: media_text_inlined_length), so it was not saved or answered.
```
Trigger visible in `gateway.log` right after two+ attachments are cached. Single-file messages work.

## Root cause

`gateway/session_envelope.py` `_media_clause` requires
`len(media_text_inlined) in (0, len(media_urls))` — one flag (True/False) per media item.
But telegram adapter `_merge_into_pending` (plugins/platforms/telegram/adapter.py) merges
`media_urls` + `media_types` (`extend`) yet does **not** sync `media_text_inlined`.
Each attachment arrives with one flag (`[True]` or `[False]`), so after merging N files:
`media_urls=N`, `media_types=N`, but `media_text_inlined` stays length 1 → mismatch → refused.

## Host-side patch (must run as root on the VPS; agent sandbox cannot write /opt/hermes)

Code lives in `/opt/hermes` (root-only, agent `uid=10000`, no sudo, no docker CLI in sandbox).
Apply from HOST:

```bash
docker exec -u 0 hermes python3 -c '
p = "/opt/hermes/plugins/platforms/telegram/adapter.py"
txt = open(p, encoding="utf-8").read()
old = "        existing.media_urls.extend(event.media_urls)\n        existing.media_types.extend(event.media_types)\n        if event.text:"
new = "        existing.media_urls.extend(event.media_urls)\n        existing.media_types.extend(event.media_types)\n        ex_in = getattr(existing, \"media_text_inlined\", None)\n        ev_in = getattr(event, \"media_text_inlined\", None)\n        if ex_in is not None or ev_in is not None:\n            comb = list(ex_in or []) + list(ev_in or [])\n            comb.extend([False] * max(0, len(existing.media_urls) - len(comb)))\n            existing.media_text_inlined = comb[:len(existing.media_urls)]\n        if event.text:"
assert old in txt, "NOT FOUND"
open(p, "w", encoding="utf-8").write(txt.replace(old, new, 1))
print("PATCH_OK")
' && docker exec hermes sed -n '6648,6665p' /opt/hermes/plugins/platforms/telegram/adapter.py && docker restart hermes
```

What the inserted block does: reads existing + incoming `media_text_inlined`, concatenates,
pads with `False` to reach `len(media_urls)`, truncates to that length — keeps the list
1:1 with `media_urls` so admission passes for multi-file merges.

The `sed -n` prints the patched region for visual verify, then `docker restart hermes` reloads
the gateway. Assertion `NOT FOUND` aborts before any write if the anchor text drifted
(version change) — re-check the surrounding code before force-applying.

## Verification (after restart)

Send 2+ files in one Telegram message → this time it must be accepted, answered, cached.
Check `gateway.log` for absence of the `media_text_inlined_length` refusal line.

**Status: APPLIED + VERIFIED (2026-11-18).** Patched via the host command; post-restart the
user's 2-file send (`setup-warp-split.sh` + `setup_warp_split_sh.md`) was accepted, cached under
`/opt/data/cache/documents/native-inputs/`, and the instruction + script were persisted to the
`network-surface-recon` skill (`scripts/setup-warp-split.sh` + `references/setup-warp-split-instruction.md`).
Prior refusals in gateway.log were messages 2678 (08:16) and 2689 (08:33) — both pre-patch.

## Note

This is a runtime patch to the image-layer code; `/opt/hermes` has no git repo on Docker
installs, so it is NOT tracked as a diff. If the image is rebuilt/updated, the fix is lost
and must be re-applied after `docker pull` + recreate. Keep this runbook alongside the
update/failover procedures.

## Superseded by upstream v0.23.2 (2026-11-16)

Upgrade to **v0.23.2** includes the fix natively — no runtime patch needed.
`telegram_batching.py::merge_batched_event` now does:
```python
existing.media_text_inlined = pad_inline_flags(existing) + pad_inline_flags(event)
existing.extend_media(event)
```
where `pad_inline_flags` pads flags to `len(media_urls)` with `None`, keeping
`media_text_inlined` 1:1 with `media_urls` across album merges (the admission invariant that
failed at 0.22.5). v0.23.2 also reworked inbound album/photo batching into separate
`telegram_media_group.py` (debounce, in-flight sibling wait, lane routing, caption-text split).
**Decision rule:** run 0.22.5 → old runtime patch; upgrade to ≥0.23.2 → do NOT re-apply,
image rebuild is sufficient.
