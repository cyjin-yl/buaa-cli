# Postgraduate timetable

`buaa timetable-pg parse` parses an operator-supplied GSMIS response offline.
`buaa timetable session [--online]` performs one bounded GSMIS session read.
Both emit timetable JSON (`timetable_pg` or `timetable_pg_terms`), and ICS
generation is delegated to the same offline timetable engine used by
`buaa timetable ics`, so floating local times, CRLF, folding and UIDs have
one implementation.

## Offline parser

`buaa timetable-pg parse` reads one JSON object from stdin and never touches
the network:

| `operation` | Required fields | Behavior |
| --- | --- | --- |
| `terms` | `response` | Parses a `kfdxnxqcx.do` body into `timetable_pg_terms`. |
| `timetable` | `response`, `term` | Parses a `loadXskbData.do` body for the selected `term` and emits `timetable_pg` with a `calendar`. |

`response` is the exact raw body text, not a re-serialized JSON value.
`content_type` is optional and is copied unchanged into a fallback result;
missing or `null` means unknown and is never inferred from the endpoint.

## Session read operations

`buaa timetable session [--online]` takes one explicit in-memory CAS sign-on
to GSMIS, loads the wdkbapp application document, initializes the
student context with `initXsxx.do`, then performs exactly one read selected
by `read.operation`:

| `read.operation` | Endpoint | Wire shape | Output type |
| --- | --- | --- | --- |
| `xskb` | `POST .../wdkbapp/bykb/loadXskbData.do` | form `ZC=&XNXQDM={term}&XH=&XQDM=` | `timetable_pg` |
| `terms` | `POST .../wdkbapp/modules/xskcb/kfdxnxqcx.do` | POST with no body; success code `0`; rows are `datas.kfdxnxqcx.rows` and `totalSize` must equal the row count | `timetable_pg_terms` |

`xskb` requires `read.xnxqdm` (four ASCII digits followed by `1`, `2` or `3`,
the terminal parser's term rule) and refuses any other spelling before
credential or transport work. `terms` accepts no `xnxqdm` field.
Both operations share one body bound (8 MiB), one governor lease, one
transmitted cookie, no retry, no refresh, no caching and no writes.

`schema` declares this under `commands.timetable.session`: `read` requires
`operation` and `enabled`, admits `operation` `xskb` or `terms`, requires
`xnxqdm` only for `xskb`, and documents `read_url`/`read_method` and
`terms_read_url`/`terms_read_method` separately.

### Parsed shapes

- `xskb`: `type: "timetable_pg"`, `term`, `course_count`,
  `schedule_row_count`, `semester_start`, `weeks`, `weeks_basis`
  (`maximum_zcbh_length_not_an_official_semester_length`), `normalized`, and
  `calendar` (`type: "timetable_ics"`).
- `terms`: `type: "timetable_pg_terms"` and `terms[]` with `code`, `name`
  and `default`. `default` marks the newest declared term. Entries are
  emitted in the parser's canonical order (descending term code),
  independent of the response row order; that order is not a claim about how
  the service ranks terms.

Every session result carries provenance: `service: "gsmis"`,
`source: "network"` or `"disabled"`, `network_performed`, and
`write_operations_performed: false`.

## Admission and screening

`xskb` and `terms` responses pass the same admission. The operation is bound
before parsing, so a term-list body can never be presented as a timetable and
the reverse.

| Observation | Result |
| --- | --- |
| Body echoes the username, password, transmitted cookie or a cookie issued by the same response, raw or only after JSON decoding | `result: "sensitive_response_withheld"`, `fallback_reason: "credential_echo"`, no body bytes |
| Body cannot be screened completely (an escaped literal no decoder accepts, an unreviewable `Set-Cookie` declaration set) | `result: "sensitive_response_withheld"`, `fallback_reason: "response_safety_unreviewed"` |
| Challenge header or an active challenge body | `result: "sensitive_response_withheld"`, `fallback_reason: "challenge_requires_human"`, `challenge_required: true` |
| Recognized login denial (`登录失效`, `请重新登录`, `未登录`) | `result: "session_expired"`, evidence withheld, no rows and no terms |
| Non-2xx status with screened bytes | `result: "degraded"`, `fallback_reason: "http_status_unsafe_response"`, byte-exact `raw_response_base64`/`raw_response_sha256`/`body_byte_length` |
| Non-UTF-8 body | `result: "degraded"`, `fallback_reason: "utf8_decode_failed"` |
| Parse failure (invalid JSON, non-zero GSMIS code, wrong shape, `totalSize` mismatch, invalid or duplicate term, term mismatch, missing period schedule, …) | `result: "fallback"` with the exact bytes and the unmodified `content_type` (or `null`) |

Withheld results keep only reviewed metadata: `http_status`,
`raw_evidence_withheld: true`, a MIME essence without parameters, the body
length and the body SHA-256. A response that echoes session material is never
base64-exported.

## Backends

The native transport is the default. The Camoufox backend implements only the
`xskb` read; `read.operation` `terms` with `backend: "camoufox"` is refused as
`unsupported` (exit 3) before any governor lease, browser process or request.
The helper's input contract also demands the exact `xskb` read shape.

## Observation boundaries

- **One term per session.** An `xskb` read is bound to the explicitly
  selected `XNXQDM`. Rows whose declared term differs from the request are a
  `term_mismatch` fallback, never silently relabeled. A session therefore
  observes at most the one term it requested; it cannot enumerate or read
  other terms' timetables.
- **`weeks` is not a semester length.** It is the maximum `ZCBH` bitmap
  length in the response. ICS UIDs bind the source term, class, weekday,
  periods and scheme, so changing those identity fields changes the derived
  UID; bitmap changes and row reordering do not.
- **The `terms` read is a declaration list, not access.** It reports the
  terms the account declares. It does not establish that the account can read
  any of those terms' timetables, and no service-wide term access is claimed.
  In this repository state the term endpoint and its success-code contract
  come from the reviewed `timetable_pg` protocol boundary; no live session
  receipt for the `terms` read exists, so treat its live behavior as
  unverified. The `xskb` transcript remains the only live-verified read.
- **Read-only.** Every session performs one read. It sends no submission,
  performs no enrollment change and writes nothing; credentials are stdin-only
  and a disabled read performs no I/O.

## Verification

Offline coverage: `src/timetable.rs` session tests (both operations admitted,
unknown operation refused, backend limit, shared admission for parsed,
cookie-echo, malformed and denied term bodies) and
`tests/timetable_terms_offline.rs` (CLI-level term parsing, degraded evidence,
session admission and schema declaration). No live `terms` read was made.
