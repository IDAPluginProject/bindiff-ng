# Local Lumina compatibility checklist

Baseline ec8e7b1 dispatched only pull and push after hello. Compared with
Dazhbog docs/lumina-compat.md, src/net/handler.rs and src/protocol/lumina
parser, builder and wire modules. Packet numbers are decimal.

- [x] Hello 13, legacy OK and modern features, version rejection, guest
  and read-only handling. No authentication or license validation.
- [x] Pull 14 and push 16 preserve size and metadata, validate whole pushes
  before writing and report per-pattern codes. Frequency is returned before
  incrementing per hit. Flag 2 and read-only sessions suppress increments.
- [x] Popularity 18 caps results at 100. History 47 returns 128 revisions
  per key at most, newest first, with optional metadata and one-based
  indexes. Missing patterns map to zero.
- [x] Delete 24 requires explicit `--allow-deletes` and a writable session.
  Only hashes are supported. Flag 8 removes the latest revision per key,
  otherwise all live revisions are removed. Inspector observations remain
  archived. Any local process can connect.
- [x] Info 43 and stats 45 use synthetic identities and global counts.
- [x] Synthetic suite and isolated IDA 9.4 native push/pull.

## Evidence

```sh
PYTHONPATH=python:build/release-check/arm/lib/python3.12/site-packages PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION=python pytest -q python/tests/*lumina*.py
```

37 passed. Ruff check passed on the three modules and wire tests.
A temporary copy of tools/scripts/lumina_roundtrip.py replaced the fixed
port with an ephemeral loopback listener backed by fresh SQLite.
The standard temporary IDA profile and sandbox were used. An empty profile
could not run batch mode. Exit 0 after two independent IDA 9.4 runs,
push code 1, key a88191c1249df6fdd20af9f10b1f38dc, size 48,
marker bd87_a19b57958732 returned and applied as name and comment.

## Remaining differences and checks

- [x] IDA 9.4 exercised 18, 24 and 47 natively. See [live checks](lumina-probe.md).
- [ ] Native decoding of info 43 and stats 45 is unverified. Both passed
  using a separate IDAPython socket client inside IDA.
- [x] Wire and direct pulls require one distinct live native payload.
  Identical pushes share an observation. Conflicting names or metadata
  produce a miss (-2) without incrementing frequency. History still shows
  conflicts. Undo restores eligibility once only one distinct payload
  remains. Deleted revisions stay excluded after reopening.
- [ ] Startup backfills old native observations in insertion order.
  Deduplicated repeats cannot be recovered. Undo reveals the preceding
  revision with its original timestamp. No quality ranking or prefix
  filtering. All-zero keys remain invalid.
- [ ] Popularity omits host, basename and input fingerprint for privacy.
  Stats use live revisions as a push estimate and zero binary counts.
  Existing-key no-override pushes record no binary association.
- [ ] Compare malformed packet responses and caps. Local bounds include
  16 MiB per frame, 100000 items and 1024 name characters. Generic parse
  failures terminate the session. Admin, telemetry, cloud decompilation,
  per-user accounts and upstream replication remain outside this service.
