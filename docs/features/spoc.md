# SPOC: public surface, course-inventory intents and request previews

`buaa spoc` inspects the public surface of `spoc.buaa.edu.cn`. It never
authenticates, never executes JavaScript and never emits page bodies, field
names or values.

## Public surface

| Operation | What it returns |
| --- | --- |
| `surface [root\|entry]` | Status, MIME, byte length, SHA-256, `<title>`, form action and field count, declared script hints |
| `script` | Metadata for one declared app bundle, after the current entry bytes declare that exact URL |

Both are governed, cookie-free reads under the shared governor. A non-200, a
non-`text/html` (or non-JS) body, or an oversized body yields a refusal rather
than partial data.

## Course-inventory intents

The acceptance text asks for an *authorized course inventory*. **No source
establishes a SPOC session contract, inventory endpoint or payload**: SPOC is
not a CAS relying party, the `newSpoc` cookie's role in authentication is
unknown, and the only known `courseapi/v3` paths belong to the classroom
host, not SPOC. So no inventory read is attempted.

```sh
printf '%s' '{"course_id":"C-101","term":"20261"}' | buaa spoc inventory
```

`buaa spoc inventory` validates a typed intent (course identity, optional
teaching-class identity, optional term code), derives a 64-hex idempotency key
over exactly those fields, and admits it into a caller-owned ledger. The
receipt reports `remote_request: false`, `network_requests_performed: false`,
`write_operations_performed: false`, `remote_postcondition: "unknown"`,
`required_gate: "authorized_spoc_session_contract"`, and a `not_claimed` list
that names what this is not: no authenticated session, no course inventory
read, no course list, no material download, no attendance, no course
completion.

An absent optional field and an explicit `null` produce the same key.
`--online` is accepted and changes nothing; a repeated key is refused unless
`reconfirm: true` is supplied.

## Dynamic-form request previews

The retained public app bundle establishes SPOC's generic `incoRequest`
wrapper. `buaa spoc preview` reconstructs it for a caller-supplied operation
without authenticating or sending anything:

```sh
printf '%s' '{"operation":"insert","sqlid":"sql-1","data":{"id":"abc"}}' \
  | buaa spoc preview
```

Supported operations are `insert`, `update`, `delete`, `queryOne`, `queryList`
and `queryByPage`. Multi-member bodies require ordered `fields`; the `data`
object compatibility form accepts at most one member. Credential-shaped names
are refused case-insensitively. Ordered values are scalar; nested objects and
arrays are refused rather than silently normalizing their property order.
The preview contains the fixed `/spocnewht/inco/ht/...`
URL, `Token`/`RoleCode` header placeholders, and the frontend's
AES-128-CBC/ZeroPadding `{param}` body with its SHA-256. `sent`,
`remote_request`, `network_requests_performed` and
`write_operations_performed` are all false.

This is a request-shape reconstruction, not a session or business contract.
The specific inventory `sqlid`, field meanings, authorization and remote
postcondition remain unverified. A 2026-12-08 authorized browser observation
reached the SSO CAPTCHA and stopped without a second attempt; no authenticated
inventory XHR or write was captured.

## Full direct endpoint allowlist

The retained app bundle contains 371 unique request configurations: 359 direct
JSON requests, 5 `selfRequest` forms and 7 inco wrappers. `buaa spoc preview`
accepts a direct form in addition to the inco form:

```sh
printf '%s' '{"path":"/component/getSsyx","method":"GET","fields":[["yxdm","01"]]}' \
  | buaa spoc preview
```

`buaa schema` lists every endpoint under `spoc.preview.endpoints`. Direct GET
previews build a query string, direct POST previews build JSON, and
`selfRequest` previews build a form body. Ordered field pairs preserve the
caller's property order. Direct POST `body` is the exact JSON string emitted,
and its SHA-256 binds those bytes. Non-empty `data` objects are refused; the
compatibility form is accepted only when empty. The recovered
`queryZdylmInfo` endpoint requires exactly one closed `sslmid` value.
Unknown path/method pairs, duplicate fields,
credential-shaped names, nested objects and arrays are refused. Direct JSON
hashes are computed from the exact ordered body emitted; nothing is transmitted.
