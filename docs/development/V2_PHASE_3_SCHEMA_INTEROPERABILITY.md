# ULPF V2 Phase 3 — Parser coverage and schema interoperability

Stacked on V2 Phase 2 (`feature/v2-async-ingestion`, commit `f3d60f4f3537cfbca1372251bcde6f540811852b`).
The stable minor-project release and canonical UES v0.1 API are unchanged. Phase 3 adds output projections, not a replacement schema or SIEM.

## Supported source profiles

| Adapter | Supported slice | Rejected / out of scope |
|---|---|---|
| FortiGate, Cisco ASA, Palo Alto, RFC5424, CEF | Existing fixture-backed network decision adapters; CEF parser 1.1.0 understands escaped header pipes/backslashes and extension escapes, rejects duplicate keys and header collisions | Other vendor versions and event families are not implied |
| AWS VPC Flow Logs | Default version 2 14-field OK traffic records, explicit ACCEPT/REJECT, IPv4/IPv6, TCP/UDP/ICMP/ICMPv6; UTC timestamp derived from end seconds | Custom field order/version; non-OK or missing endpoints; unsupported protocol |
| IBM LEEF | 1.0 tab attributes; 2.0 single-character or hexadecimal delimiter; explicit devTime (epoch seconds/milliseconds or timezone-aware ISO), action/act and network endpoints | Custom date formats, ambiguous/duplicate actions, missing timestamp, arbitrary LEEF event types |
| RFC3164 | BSD syslog header with structured key=value network decision body and explicit timestamp including year + timezone | Header-only local timestamps; no inferred year/timezone or receipt-time substitution |
| Suricata EVE JSON | Alert object with explicit final verdict.action pass/drop, IP endpoints and supported transport | Alert action alone is not a final packet verdict; other EVE event classes are not mapped |

All four additions use versioned manifests, deterministic markers, independent parsers, YAML mappings and two synthetic positive fixtures. Highest-confidence match takes precedence; an equal top confidence is explicitly quarantined as AMBIGUOUS_SOURCE rather than chosen by name. Confidence is a rule-ranking score, not a calibrated probability. Raw evidence and detection attempts remain available. Derived timestamp/action and flattened nested JSON fields are preserved alongside original vendor fields in the parsed record; the raw payload is authoritative.

Existing demo corpus remains intact. Use the **Nine-source interoperability batch** on Ingestion or `datasets/v2_phase3_network_decisions.log` (18 synthetic events; one ALLOW and one DENY per adapter).

## Versioned output profiles

| UES | ECS 8.17.0 aligned subset | OCSF 1.3.0 aligned subset |
|---|---|---|
| @timestamp | @timestamp (UTC RFC3339) | time (integer Unix milliseconds; original precision retained) |
| source/destination | source/destination | src_endpoint/dst_endpoint |
| event.action ALLOW/DENY | event.action allow/deny; event.type allowed/denied | action_id 1/2 using security_control profile |
| event category/type | event.category network, event.kind event | category_uid 4, class_uid 4001, activity_id 0, type_uid 400100 (unknown lifecycle stage) |
| network.transport | network.transport | connection_info.protocol_num/name for supported protocols |
| observer | observer | metadata.product |
| raw.payload | event.original | raw_data |
| ID/hash, provenance, extensions, source taxonomy | custom ulpf object | unmapped.ulpf |
| original severity | ulpf.original_event | severity_id 0 (Unknown), original severity in unmapped.ulpf |

The **ULPF network-decision profile v1.0.0** is explicitly narrower than either standard. It requires network connection ALLOW/DENY and both IPs. It does not infer event outcome, lifecycle stage, threat findings, numeric severity, missing ports, or identities. A Suricata alert with explicit final verdict is projected as a network decision (the original alert remains available); this is not an IDS findings mapping. No full ECS/OCSF certification or external SIEM connector is claimed.

Checked-in JSON Schemas use Draft 2020-12 and are validated locally with jsonschema. Ingestion validates against the strict typed UES contract after mapping, including IDs, IP, timezone, range, confidence and SHA-256. Independent JSON Schema revalidation runs at persisted-event inspection and projection boundaries, avoiding duplicate interpreted validation on the ingestion hot path. Integer casts refuse booleans/fractional values. Export validates each UES, target shape, cross-field consistency, original hash, and checks the independent raw receipt. Inspector calculates current schema status instead of hard-coding PASS. Export failure does not change stored UES or quarantine records. A self-consistently altered database is not made tamper-proof by hashing; immutable external integrity anchoring remains future work.

## APIs and demo

- `GET /api/v2/interoperability` — supported target versions and scope.
- `GET /api/v2/events/{event_id}/project/ecs` or `.../ocsf` — validated single-event preview.
- `GET /api/v2/export/ecs/ndjson?limit=1000` or `.../ocsf/ndjson` — first N stored events in ingestion order (maximum 1,000); materialized validation before serving any bytes. Error 422 names the offending event and reason, not the raw content; no silent drops or partial NDJSON. Unknown target/event: 404.
- `GET /api/v1/export/ndjson` — unchanged canonical export.
- Explorer offers Export UES, Export ECS, Export OCSF. Exports contain raw evidence; use only in an authorized environment.

Run the branch against a separate local database/plugin workspace. For Windows, from a separate V2 clone:
```cmd
py -m pip install -r requirements.txt
py -m pytest -q
py scripts/interop_smoke.py
py scripts/queue_smoke.py
py -m uvicorn ulpf.api:app --host 127.0.0.1 --port 8000
```
No cloud requests or AI calls are required during parsing/validation. Offline packaging pins jsonschema; Windows package rebuilding/verification is still required for a new distributable. Existing portable runtime copies only missing built-ins, so CEF 1.1.0 may need a reviewed manual plugin upgrade in an existing customized plugin workspace; a clean branch workspace loads 1.1.0.

## Reference specifications (implementation independently written)

- [AWS VPC Flow Log records](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html)
- [IBM LEEF overview](https://www.ibm.com/docs/en/dsm?topic=overview-log-event-extended-format-leef)
- [RFC 3164](https://www.rfc-editor.org/rfc/rfc3164)
- [Suricata EVE JSON format](https://docs.suricata.io/en/suricata-8.0.4/output/eve/eve-json-format.html)
- [Elastic ECS 8.17 event fields](https://www.elastic.co/guide/en/ecs/8.17/ecs-event.html)
- [OCSF 1.3.0 network activity definition](https://github.com/ocsf/ocsf-schema/blob/1.3.0/events/network/network_activity.json)
- [OCSF 1.3.0 security control profile](https://github.com/ocsf/ocsf-schema/blob/1.3.0/profiles/security_control.json)

See [Phase 3 QA report](../../reports/v2_phase3_qa.md) and [HTTP acceptance evidence](../../reports/v2_phase3_http_smoke.json).
