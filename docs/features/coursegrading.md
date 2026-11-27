# CourseGrading submissions

`buaa coursegrading preview` reads a local source file and returns a receipt
containing `course_id`, `assignment_id`, `problem_id`, `local_file`,
`byte_count` and `sha256`. Supply the three identifiers and the local path as a
JSON object on stdin. Use a caller-owned regular file in a caller-owned directory
with neither group nor world write permission. The file and directory traversal
must be free of symlinks. The maximum file size is 16 MiB.

`buaa coursegrading submit` prepares a multipart candidate offline. The stdin
object requires `preview`, the complete saved receipt, and `target`, an object
containing the three independently confirmed identifiers. Optional fields are
`previous_ledger`, an array of prior idempotency keys, and `reconfirm`, a boolean
that defaults to `false`. The operation refuses an identity mismatch before it
opens the file. It verifies the current receipt and checks the bytes used to
build the multipart candidate. Preserve the preview given to the operator and
derive the target from the confirmed intent. Both inputs are caller-controlled,
so rewriting both would constitute a new intent.

An admitted candidate contains `multipart`, `idempotency_key` and
`submission_postcondition: "not_submitted"`. The idempotency key binds the
course, assignment and problem identifiers and the file SHA-256. An existing
entry requires explicit `reconfirm: true` even when the bytes still match. Any
future remote caller must reserve the key atomically in its durable ledger
before sending and keep the reservation through an uncertain outcome. Migrate
the older flat `submit` input by supplying the saved `preview` and confirmed
`target` objects.
Multipart output contains base64 of the source file, so treat it as source data.

## Evidence and postconditions

| State | Evidence required |
| --- | --- |
| `unknown` | Observation missing, unparseable, ambiguous, unmatched or from an earlier attempt |
| `not_submitted` | The current invocation sent no submission request |
| `submitted_unconfirmed` | Sending is independently established and the verdict is pending |
| `accepted` | Exactly one authoritative acceptance matches the target, ledger key and current attempt |
| `rejected` | Exactly one authoritative rejection matches the target, ledger key and current attempt |

The classifier accepts typed observations from trusted Rust code. Authentication
and source interpretation belong to the future live adapter. An attempt identifier
must distinguish reconfirmed duplicate attempts, which share a ledger key.
`buaa coursegrading status` reads caller-supplied `body_base64` with optional
`content_type`. It reports `unknown` for the submission postcondition, including
when the judging response reports that a run finished. HTTP 200, judge codes and
result HTML establish no submission verdict.

## HTTPS evidence and remaining observations

The recorded HTTPS probe received a 20,573-byte HTML response. It retained
metadata and the body digest while withholding the raw body because the response
issued a session cookie. Retain that behavior. An issued cookie may be reflected
in the page, and there is no reviewed CourseGrading login-field projection to
export. A read with a reviewed structured parser can admit screened projected
fields while withholding original bytes. For a response that issues a cookie,
this probe therefore exposes only sanitized response metadata. A body containing
a screened marker is withheld whether or not the response issues a cookie. A
challenge-free response that issues no cookie may, if the body passes the
screen (`!sensitive_echo(body)`), include
the original bytes as `raw_base64`. The HTTP-only source remains refused.

A separately authorized observation must establish a TLS-validated authenticated
session path, the platform's assignment and problem identifiers, the secure
submission method and fields, and an authoritative response or readback that
identifies the result of a specific attempt. The offline identifiers and
multipart candidate describe local intent and bytes. The current CLI performs
no authenticated request or submission for this capability.
