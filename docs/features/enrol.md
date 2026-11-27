# Course selection and withdrawal

`buaa schema` describes the JSON accepted by `buaa enrol`. The command defaults to offline. Set `application` to `ieas` for historical IEAS operations or `yjsxk` for the modern postgraduate selected-course reader. Each application owns its identifiers and sessions. A matching term code across applications does not establish that the records or session refer to the same account or course.

## Historical IEAS

Send `operation: "preview"` for an `enrol` intent or `operation: "drop_preview"` for a `withdraw` intent. Supply an opaque `session_ref` for the local preview and a token for the enrol preview. The typed intent contains `term`, `page_xnxq`, `course_id`, `serial`, `rwh`, `action` and `category`. Use only synthetic values when exercising the offline contract.

For `term: "2026-2027-1"`, the local input is `page_xnxq: "20261"`, formed from the start year and season. The academic years must be consecutive and the season must be `1`, `2` or `3`. A course ID of `CS101` and serial `3` require `rwh: "2026-2027-1-CS101-3"`. The historical reference derives `pageXnxq` from both years plus the season, such as `2026-20271`. The offline command refuses that spelling and any mismatched term code. The deployed IEAS term identity remains unverified.

For `operation: "commit"`, submit the same typed intent, session reference and any preview token or base override, with the returned digest in `confirmation`. The digest binds the typed intent, derived fields, session reference and parsed base URL. Supply the caller's prior `idempotency_key` values in `previous_ledger`. A matching key requires a nonblank `reconfirmation` string and returns the same key. The caller owns ledger persistence.

Each preview and admitted commit names `ieas` in `application_scope` and marks identifiers and sessions as non-interchangeable. The preview's `expected_selected` describes the requested end state. An admitted commit records `postcondition: "unknown"`, `remote_request: false` and `commit_success: null`, including on reconfirmation. A caller cannot supply an observed postcondition. Current strict-HTTPS IEAS binding, authenticated account and authoritative selected-state readback remain unverified, so enrolment and withdrawal requests stay blocked.

## Modern yjsxk

The selected-course reader takes `application: "yjsxk"`, `operation: "selected"`, `authorized: true` and the exact five-digit `xnxqdm` on stdin. It requires `--online` and either protected stdin `session_cookie` or an explicit `cas` sign-on input. IEAS `rwh` and `session_ref` belong only to IEAS. Modern class, term and selected-row identifiers are distinct fields with distinct roles.

An authorized browser observation saw the HTTPS application entry redirect to HTTP after CAS consumed the ticket. The HTTPS selected endpoint returned 401 without an application session. The CLI keeps credential-bearing requests on HTTPS. Its CAS path and authenticated deployment read remain unverified. A selected-course response does not establish account identity, list completeness or a write postcondition. The reader exposes no enrolment, withdrawal or polling operation.
