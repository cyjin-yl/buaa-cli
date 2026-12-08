# Library seats: read contract and reservation previews

`buaa libbook` reads seat availability from `booking.lib.buaa.edu.cn` with an
operator-supplied token. It is read-only toward the service.

## Reads

| Operation | What it returns |
| --- | --- |
| `libraries` | Libraries open on a `day` |
| `areas` | Reading areas in one library for a `day` |
| `area` | One area's seat map |
| `seats` | Seats free for an `area_id`/`day`/`start`/`end` slot |
| `bookings` | The caller's own bookings, paged |

Each read is one HTTPS POST to a fixed `/v4/...` path carrying only the listed
fields, under the shared request governor, with no redirect, no retry and a
pinned intermediate certificate. The caller's token is sent only as a
sensitive `bearer` header and is never echoed.

## Reservation intents and request previews

The public app's JavaScript establishes the write shapes. A slot confirmation
is `POST /v4/space/confirm` and a study-seat confirmation is
`POST /v4/space/studyConfirm`; both use AES-128-CBC/PKCS7 `{aesjson}`.
Cancellation is `POST /v4/space/cancel` or `/v4/space/studyCancel` with `{id}`.
The slot object keeps the browser's property order, including the empty
`segment`. The AES key is the Beijing date `YYYYMMDD` followed by its reverse;
the IV is fixed by the app. The CLI reproduces that wrapper offline and never
transmits it.

```sh
printf '%s' '{"operation":"reserve","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00","seat_id":"S-9"}}' \
  | buaa libbook reserve
```

`buaa libbook reserve|cancel` validates a typed intent (area, day, slot bounds,
`seat_id` for both operations, and `reservation_id` for a cancel), derives a
64-hex idempotency key over those fields, and admits it into a caller-owned
ledger. The receipt also contains `request_preview` with the method, URL,
header placeholders, encrypted or plain body, body SHA-256 and `sent: false`.
The receipt reports `remote_request: false`, `write_operations_performed:
false`, `remote_postcondition: "unknown"`,
`required_gate: "live_library_token_and_seat_availability_recheck"` and a
`not_claimed` list (no seat reserved, no seat held, no remote confirmation).

`--online` changes nothing on this path: the intent never opens a transport.
A repeated key is refused unless `reconfirm: true`. Closing the loop needs a
live token, a seat availability recheck at booking time and a reviewed sender.
The request wrapper is reconstructed; remote acceptance and postconditions are
not.

## Seat action previews

`buaa libbook preview` reconstructs the other recovered call sites without
sending them:

```sh
printf '%s' '{"operation":"signin","id":"B1","query":"q"}' | buaa libbook preview
```

| Operation | Endpoint | Body |
| --- | --- | --- |
| `signin` | `/v4/space/signin` | AES `{query?,id,points?}` |
| `studySign` | `/v4/space/studySign` | AES `{seat_id,points?}` |
| `leave` | `/v4/space/leave` | AES `{query?,id,points?}` |
| `checkout` | `/v4/space/checkout` | AES `{query?,id,points?}` |
| `collect` | `/v4/member/collectseat` | plain `{space_id}` |
| `uncollect` | `/v4/member/uncollectseat` | plain `{space_id}` |

The three occupancy actions share one call site: the QR dialog posts the
booking's `query`, the booking id and, when the deployment requires seat
points, `{lat,lng,time}`. The object keeps the browser's property order before
encryption. `studySign` uses the recovered appointment-list call site.

## Full frontend endpoint allowlist

The complete retained public app contains 51 uniquely wrapped endpoints. The
CLI enumerates them in `buaa schema` under `libbook.preview.endpoints` and
admits previews only for that allowlist. Use ordered field pairs so the
AES plaintext preserves the browser's insertion order; plain JSON output is
normalized:

```sh
printf '%s' '{"operation":"endpoint","endpoint":"v4_space_unwait","fields":[["seat_id","S-9"],["wait_id","W-1"]]}' \
  | buaa libbook preview
```

The endpoint id, method and encryption flag come from the recovered wrapper.
Unknown endpoints, empty field lists, object-form fields, nested object/array
values and credentials are refused. All previews are offline, with `sent:false`.
JavaScript-compatible number spelling applies to AES plaintext and typed
action bodies; plain endpoint JSON is normalized by `serde_json`.
