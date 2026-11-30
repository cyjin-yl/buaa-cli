# Physics selection preview, replay and offline commit

`buaa physics-experiment` reads one JSON object from stdin. It performs no
network access: there is no admitted physics service contract, transport,
credential field or session state. Every operation is a deterministic local
computation over caller-supplied input.

```
buaa physics-experiment [--online]
```

`--online` is accepted for command-shape compatibility but changes nothing.
The module never sends a request, and every result carries
`network_request_performed: false`.

## Capability

```json
{"operation":"physics-select","action":"capability"}
```

Returns the support matrix. `online_execution_enabled` is `false`, `authentication`
and `selection_submission` are `unsupported`, `withdrawal` is `unsupported` and
`commit` is `caller_owned_ledger_admission_only`, with
`service_identity: "unverified"` and `postcondition: "unknown"`.
`options`, `submit`, `captcha`, `resume`, `login`, `verify_session`,
`logout_preview`, `logout` and `withdraw` still return `result: "unsupported"`
with `requests_sent: 0`.

## Selection identity

A selection is a JSON object with closed domains:

| field | domain |
| --- | --- |
| `type` | `0` or `1` |
| `eid_prefix` | 1–32 ASCII letters |
| `week` | exactly two ASCII digits |
| `experiment` | exactly four ASCII digits |
| `weekday` | exactly one ASCII digit |
| `period` | `"1"`, `"2"` or `"3"` |
| `direction` | `"select"` (default) or `"drop"` |

Positional sequences, duplicate members and unknown members are refused. A
number is only admitted where the field is numeric; a JSON string, float,
boolean or null is not a numeric selection field. `direction` is a plain
string: an object or array is not a direction.

## Preview

```json
{"operation":"physics-select","action":"preview",
 "selection":{"type":0,"eid_prefix":"exp","week":"01","experiment":"1011",
              "weekday":"1","period":"2","direction":"select"}}
```

The result is `result: "preview"` with a `preview` member:

- `preview_digest` is the immutable identity of the typed intent.
  A `select` preview keeps the historical derivation
  `sha256("physics-offline-preview-v2\n<path>\n<body>\n")` over the declared
  legacy page convention `elect.php?type=<type>&step=3&eid=<prefix><week>` and
  the form body `Result=<experiment><week><weekday><period>`. That convention
  is operator-supplied evidence only; it is not an admitted, observed or
  executed endpoint.
- A `drop` preview binds the same typed identity under its own domain,
  `sha256("physics-offline-drop-preview-v1\n<type>|<prefix>|<week>|<experiment>|<weekday>|<period>\n")`.
  No withdrawal wire shape is known, so a drop preview declares no `method`,
  `relative_path`, `body` or `content_type`; it carries
  `wire_shape: "unverified"` instead.
- Both directions carry `executable: false`,
  `confirmation_authorizes_network: false`, `service_identity: "unverified"`
  and `weekday_numbering: "unverified"`.

The digest is stable for identical input, so a caller may persist it and
submit it later; it does not authorize anything by itself.

## Replay

```json
{"operation":"physics-select","action":"replay","kind":"groups|verdict",
 "data":"<base64 HTML fixture>","content_type":"text/html; charset=utf-8"}
```

Replay runs operator-supplied fixture bytes through the shared non-executing
HTML admission helpers. A parsed reduction is `result: "parsed"`; a body that
cannot be reduced is `result: "degraded"` with a `fallback_reason`. A fixture
carrying credential, session, challenge or unreviewed material keeps only its
length and digest: `raw_evidence.raw_withheld` is `true`, `data` is null, and
neither the original bytes nor parsed fields are echoed. This is fixture
evidence, not an enrollment or selection verdict: `online_acceptance` and
`enrollment_verified` stay `false`.

## Offline commit

```json
{"operation":"physics-select","action":"commit",
 "preview":{"selection":{...},"preview_digest":"<64 lowercase hex>"},
 "target":{...},
 "previous_ledger":["<64 lowercase hex>", "..."],
 "reconfirm":false}
```

The saved-preview binding and the typed target are supplied separately. The
commit:

1. re-validates both selections against the closed domains above;
2. refuses a `target` that differs from `preview.selection`
   (`identity_mismatch`);
3. re-derives the preview digest from `target` alone and refuses a mismatch
   against `preview.preview_digest` (`digest_mismatch`). The saved digest is
   never trusted without re-derivation;
4. derives the idempotency key
   `sha256(json([type, eid_prefix, week, experiment, weekday, period, direction, confirmed_digest]))`;
5. refuses the key when the caller-owned `previous_ledger` already contains it
   (`duplicate_submission`), unless `reconfirm` is `true`, in which case the
   same key is returned with `reconfirmed: true`. Duplicate admission is the
   caller's explicit acknowledgement, not evidence that an earlier attempt
   succeeded.

A ledger entry and the saved digest must each be exactly 64 lowercase
hexadecimal characters; anything else is `invalid_input`. Refusals are
`invalid_input` (missing binding, malformed digest or ledger),
`identity_mismatch` and `digest_mismatch` (both exit status 2 at the CLI) and
`duplicate_submission` (exit status 9).

An admitted commit returns, for a `select` or a `drop` alike:

```json
{"result":"commit_admitted","commit_scope":"caller_owned_ledger_admission_only",
 "direction":"select|drop","target":{...},"confirmed_digest":"<hex>",
 "idempotency_key":"<hex>","reconfirmed":false,
 "remote_request":false,"commit_success":null,
 "postcondition":"unknown","service_identity":"unverified",
 "wire_shape":"unverified","network_request_performed":false,
 "requests_sent":0,"evidence_basis":"..."}
```

The caller owns ledger persistence and must store the returned key atomically
before any future enabled commit, including after an uncertain outcome. The
admission is local: no remote request is sent, `commit_success` stays null, the
postcondition stays unknown and `service_identity` stays unverified. A `drop`
commit declares no wire body, so no withdrawal request is fabricated.

## Bounds and reconciliation

Every request is at most 4 MiB, so the caller-supplied `previous_ledger` is
bounded by the same limit. Attribute reconciliation between the original and
the annotated provenance parse does not use a hash map: both attribute sets are
collected as `(qualified name, value)` vectors, sorted by qualified name, and
compared pairwise. The result is independent of DOM attribute order, a
duplicate qualified name in either set is refused, and an attribute present on
only one side is a divergent set rather than a partial match. Every ambiguity
on that path stays `Err(())` (an unreviewed response), never a disclosure.

## Unverified boundary

The module has no authenticated physics service binding, no endpoint, no
method contract for submission or withdrawal, and no observable postcondition.
The declared `select` path and body are a legacy page convention recorded for
the preview only. A drop's wire shape is unknown. Nothing in this module
establishes that a selection or withdrawal reached any service, so no receipt
claims success; all mutation-shaped results that have no admitted contract
remain `unsupported`.
