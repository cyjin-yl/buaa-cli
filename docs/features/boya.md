# Boya reads and mutation preview

`buaa boya` accepts JSON on stdin. The `preview_write` operation runs offline.
For example, this input previews an intent to enrol in course `42`.

```json
{
  "operation": "preview_write",
  "payload": {
    "intent": {
      "operation": "select",
      "course_id": "42",
      "owner_present": true
    }
  }
}
```

Use `select` for enrolment, `cancel` for dropping a course, and `check_in` for
attendance. `course_id` is the canonical decimal string for the unsigned
64-bit `id` reported by Boya. Send the operation names as JSON strings and put
only `intent` in `payload`. The request requires an explicit boolean
`owner_present`. A value of `false` returns `owner_presence_required`.

The blocked preview records the admitted operation, numeric course ID, asserted
presence, and the missing operation data in `unknown_operation_data`. The
endpoint, HTTP method, payload contract, idempotency contract, and postcondition
contract all remain unknown. A preview always has `committable: false`,
`confirmation_available: false`, and `write_performed: false`. The CLI issues
no commit handle and exposes no commit command.

## Enrollment reconciliation

On an authorized `chosen` or `semester_courses` read, include a numeric
`reconcile_course_id` in `payload` for `buaa boya --online`, or in `read` for
`buaa boya session --online`. The caller selects the read scope. For `chosen`,
the query's `startDate` and `endDate` must cover the course being checked.

The read envelope gains `reconciliation` with `course_id` and `enrollment`.
For `chosen`, a valid window has calendar dates in `YYYY-MM-DD` form with
`startDate` on or before `endDate`. The receipt includes those dates in
`reconciliation.window`. Within that window a complete chosen list reports
`enrolled` when it contains the exact course ID and `not_enrolled` when the ID
is absent. An invalid window or an incomplete, ambiguous, or degraded read
reports `unknown`, even when earlier admitted rows contain the ID. The semester
course listing always reports `unknown` and has no reconciliation window.
Enrollment establishes neither attendance nor whether a specific mutation
caused the observed state. A reconciliation annotation containing a screened
credential produces the `sensitive_response_withheld` fallback.

The read's `complete`, `incomplete_reason`, and `pagination` fields retain
their existing meanings. Semester pagination includes the requested bounds,
pages fetched, declared totals, and the facts from each admitted page. Chosen
is a whole-list read and has no page count. Transport or admission failures
that produce no read envelope keep the original error.

An authorized chosen whole-list read and a seven-page semester traversal have
been observed. Owner-present enrolment, dropping, and check-in still require
authoritative operation contracts and live postcondition evidence.
