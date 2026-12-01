# Library seats: read contract and reservation intents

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

## Reservation intents

**No source establishes a seat-reservation endpoint, request body or
postcondition.** The module header states it plainly ("never logs in,
refreshes credentials, reserves a seat or cancels a booking"), and the POST
verb on the read paths carries query fields only. So a booking is never
transmitted. Instead:

```sh
printf '%s' '{"operation":"reserve","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00"}}' \
  | buaa libbook reserve
```

`buaa libbook reserve|cancel` validates a typed intent (area, day, slot bounds,
plus `seat_id` and `reservation_id` for a cancel), derives a 64-hex
idempotency key over those fields, and admits it into a caller-owned ledger.
The receipt reports `remote_request: false`, `write_operations_performed:
false`, `remote_postcondition: "unknown"`,
`required_gate: "live_library_token_and_seat_availability_recheck"` and a
`not_claimed` list (no seat reserved, no seat held, no remote confirmation).

`--online` changes nothing on this path: the intent never opens a transport.
A repeated key is refused unless `reconfirm: true`. Closing the loop needs a
live token, a seat availability recheck at booking time and a reviewed write
contract, none of which exists today.
