# V2 Phase 5 — Live collection and SIEM integration

Phase 5 stacks on Phase 4's verified intelligent onboarding commit. Stable minor-project branches are not changed.

## Collection contract

- **TCP:** explicit LF/CRLF framing or RFC 6587 octet counting. Fragmented frames and multiple frames per connection are supported; delimiter bytes are transport framing, not part of the retained message. Maximum frame size follows the configured event/batch limit. Up to 16 concurrent connections per listener, 8 collector IDs per runtime, 15-second idle connection timeout. Frames accepted into the durable queue have original UTF-8 message bytes hashed and stored. TCP pauses reads while the queue is full. No application-level sender ACK is provided; sender delivery is not guaranteed on disconnect, malformed framing or server failure.
- **UDP:** one UTF-8 datagram per event. Queue-full or storage-failed datagrams are explicitly counted as application drops; OS/network drops are not observable and UDP is best effort.
- **File tail:** UTF-8 LF/CRLF append-only regular files under the configured directory. Each nonblank chunk is preserved as exact file evidence; blank-only lines are skipped deliberately. A partial last line remains unread until LF. Each accepted chunk, source receipt and next byte checkpoint commit in the same SQLite transaction. File identity, size, trailing 256-byte anchor and chunk reread protect against ordinary replacement/truncation/mutation. Refuses to silently follow rotation, invalid or oversized lines; review the source and explicitly reset from byte zero if desired (may duplicate). Not a full history hash or adversarial file-tamper defense. Only use trusted operator-owned inputs.

All listeners are explicitly started, listen on loopback by default, and stop during app shutdown. No live collectors or cursor streams in the ephemeral hosted demo. For an isolated lab only, an administrator may set `ULPF_COLLECTOR_ALLOW_REMOTE=1` before launch and select a specific literal non-loopback IPv4 address. Wildcard binding is prohibited. Plain TCP/UDP is not encrypted or source authenticated; use an authenticated TLS-capable relay on an appropriately isolated network rather than exposing these collectors to the internet.

Input directory defaults to the database's parent / `collector-inputs`; set `ULPF_COLLECTOR_FILE_ROOT` before launch to choose a trusted directory. Create the shown directory and place or append files there. Absolute paths, traversal, links and nonregular files are rejected. File checkpoint state persists after restart, but collectors must be explicitly restarted. Status counters are process-local; accepted receipt metadata and queue jobs persist.

## API and dashboard

Navigate to **Live Collectors / SIEM**. Start TCP/UDP using port 5514 (or 0 for OS-selected port); use stop, refresh, receipt inspection, accepted/rejected/backpressure/UDP-drop counters. File input shows checkpoint position. No listener starts automatically.

| Method | Route | Purpose |
|---|---|---|
| GET | /api/v2/collectors | Availability and health counters |
| POST | /api/v2/collectors/network | Start listener (collector_id, kind, host, port, framing) |
| POST | /api/v2/collectors/file | Start file tail (collector_id, relative path, reset_checkpoint=false) |
| POST | /api/v2/collectors/{collector_id}/stop | Stop listener/tail |
| GET | /api/v2/collectors/{collector_id}/receipts | Durable source receipt/request IDs, file offsets |
| GET | /api/v2/siem/status | Outbox paths, cursor status |
| GET | /api/v2/siem/pull/{target}?after=0&limit=100 | Stable NDJSON cursor page with X-ULPF-Next-Cursor, X-ULPF-Count, X-ULPF-Has-More headers |
| POST | /api/v2/siem/spool/{target}?limit=100 | Materialize next page to local outbox (independent cursor per target) |

### SIEM integration

`ues` exports the canonical event, `ecs` and `ocsf` reuse the Phase 3 validated network decision profiles, and `splunk_hec` wraps the canonical event as a Splunk HEC JSON event envelope with epoch time and sourcetype. Raw evidence is validated against the stored receipt before export. Persistent monotonic event sequence IDs are assigned transactionally and migrate existing normalized rows. Cursor pages are capped at 100 events and 8 MiB; unsupported/corrupt records fail the request rather than silently skipping. Choose UES if a valid canonical event is outside the strict ECS/OCSF projection subset.

Pull readers advance their cursor only after their downstream receiver accepts the entire batch. A cursor belongs to one local database; reset when replacing the database. No implicit ACK is inferred from reading a page. The local spool maintains a per-target durable cursor and pending body. After a write failure or process crash, retry materializes the same filename/content; it advances only on a verified, atomically written local file. This is **local delivery**, not external SIEM indexing. Use a single ULPF app process and single spool writer; do not remove or tamper with pending spool files. Raw evidence may include sensitive logs; restrict outbox access, retention and onward transfer.

### Explicit Splunk HEC HTTP sender (source checkout)

No external network destination is called by default. To send only to an authorized HEC destination, set credentials in your environment and invoke the explicit sender. The endpoint requires HTTPS unless it is literal loopback for a local mock; HTTP redirects and proxy inheritance are disabled. Configure trusted CA certificates normally and never put tokens into source code. The script reads from local ULPF, commits its cursor only after HTTP success and HEC response code 0, and retries the same page after a rejected delivery. An HTTP acceptance is not an indexer acknowledgment; receiver deduplication on event ID is needed for at-least-once retries after a crash. This optional source-checkout command requires httpx (included in development dependencies).

Windows CMD example (replace placeholders with authorized destination and secret through a secure environment setup):

```cmd
set ULPF_HEC_URL=https://your-splunk-host.example:8088/services/collector/event
set ULPF_HEC_TOKEN=YOUR_AUTHORIZED_TOKEN
py scripts/ship_splunk_hec.py --source http://127.0.0.1:8000 --cursor-file data/hec-cursor.json --max-pages 5
```

If ULPF operator authentication is enabled, set ULPF_SOURCE_USERNAME and ULPF_SOURCE_PASSWORD. Keep cursor files separate per source database/target; a stale lock after a crash can be removed only after verifying no sender is running. The package includes the local outbox and pull connector; the explicit HEC sender runs from source.

## Verification

```bash
python -m pytest -q
python scripts/live_collectors_smoke.py
python scripts/queue_smoke.py
python scripts/interop_smoke.py
python scripts/onboarding_smoke.py
node --check ulpf/static/app.js
python scripts/browser_smoke.py
```

The synthetic stress gate uses two loopback TCP clients, 2,000 repeated supported Syslog messages, a 128-job active queue and two workers. It checks backpressure, durable acceptance, terminal completion, all raw hashes and stable cursors, then additional UDP, octet framing, file tail/restart and typed local spool pages. HEC transmission is tested with a local HTTP mock (reject, retry, accept, no duplicate page after cursor advancement), not with a live commercial instance. This is not a production performance or exactly-once network delivery claim.

References: [RFC 6587 — Transmission of Syslog Messages over TCP](https://www.rfc-editor.org/rfc/rfc6587); [Splunk HEC event format](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.4/get-data-with-http-event-collector/format-events-for-http-event-collector). No external implementation code reused.
