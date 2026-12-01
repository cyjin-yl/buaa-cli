# Seminar rooms: read contract and reservation intents

`buaa venue` reads seminar-room data from `cgyy.buaa.edu.cn` with an
operator-supplied access token. It is read-only toward the service.

## Reads

| Operation | What it returns |
| --- | --- |
| `venues` | The venue and site catalogue |
| `orders` | The caller's own order pages, paged |
| `day` | One day's slot availability for an exact `venue_site_id` |
| `codes` | A code-table lookup by `code_key` |

Every request is one signed HTTPS GET to a fixed path under
`/venue-zhjs-server`, under the shared request governor, with no redirect, no
retry and no cookie adoption. A response that issues a session cookie has its
body withheld; a challenge or `401` is reported rather than retried.

Offline, reads return `unsupported` with `reason: "offline"` and perform no
I/O.

## Reservation intents

**No source establishes a reservation endpoint, request body or
postcondition for this platform.** The module header says so explicitly
("no login, refresh or writes"), and nothing in the repository adds one. So a
reservation is never transmitted. Instead:

```sh
printf '%s' '{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30"}}' \
  | buaa venue reserve
```

`buaa venue reserve|cancel` validates a typed intent (site, date, `HH:MM` slot
bounds, and the reservation identity for a cancel), derives a 64-hex
idempotency key over exactly those fields, and admits it into a caller-owned
ledger. The receipt says so plainly:

- `remote_request: false`, `network_requests_performed: false`,
  `write_operations_performed: false`
- `remote_postcondition: "unknown"`
- `required_gate: "live_venue_session_token_and_slot_recheck"`
- `not_claimed`: no reservation created, no slot held, no payment, no remote
  confirmation

`--online` is accepted and changes nothing: the intent path never opens a
transport. A key already present in `previous_ledger` is refused unless
`reconfirm: true` is supplied, so replaying a command cannot double-admit an
intent. The caller owns ledger persistence.

Closing the loop needs a live venue session token, a slot recheck at
invitation time and a reviewed write contract — none of which exists today.
