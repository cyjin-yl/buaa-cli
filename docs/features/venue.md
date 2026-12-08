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

## Reservation intents and signed previews

The public app's `emitAjax` signs every request and posts writes as
`application/x-www-form-urlencoded`. Reserve is
`POST /api/reservation/order/submit`; cancel is
`POST /api/orders/cancel/batch_space`. The CLI reproduces the `app-key`,
timestamp, MD5 signature and form body. It never transmits them.

```sh
printf '%s' '{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30","space_id":"12","time_id":"34"}}' \
  | buaa venue reserve
```

`buaa venue reserve|cancel` validates a typed intent (site, date, `HH:MM` slot
bounds, frontend `space_id`/`time_id`, and the reservation identity for a
cancel), derives a 64-hex idempotency key, and admits it into a caller-owned
ledger. The receipt's `request_preview` carries the signed form with
`sent: false`. It also says:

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

`buaa venue preview` reconstructs all 34 recovered `emitAjax` endpoints. GET
previews append `nocache=<timestamp>` and sign the query string; POST previews
sign the form body. Dynamic paths such as `/api/orders/code/<id>` and
`/delFile/<id>` are admitted by their recovered prefix. Use ordered `fields`
when the form's property order matters. Field names are form-encoded and
duplicates are refused; non-empty `data` objects are refused so duplicate keys
cannot collapse before admission. Credential-shaped names are refused case-insensitively
(`paySecret`, card number, access token, password, cookie and aliases). Dynamic
suffixes accept one closed path segment, including dotted keys, but traversal,
encoded dots and extra segments are refused. Reservation intents reject
read-only payload members and include `week_start_date` in their idempotency
key. No request is sent; remote acceptance and postconditions remain unverified.
