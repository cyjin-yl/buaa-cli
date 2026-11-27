# Classroom check-in

`buaa checkin` reads a JSON object from stdin. The `commands.checkin` entry in `buaa schema` describes the operation and payload fields. Provide credentials and session material only through protected stdin.

| Operation | Behavior |
| --- | --- |
| `login` | With `--online`, makes one CAS sign-on attempt using `payload.username` and `payload.password`. The application must finish the handoff with exactly one admissible `loginName`. |
| `courses` | With `--online` and an explicit `payload.session`, reads `semesters`, `today` with a `YYYYMMDD` date, or `courses` with a semester code. Select the read with `payload.kind`. |
| `lesson` | With `--online`, `payload.session`, and `payload.course_id`, reads the course sign detail. |
| `preview` | Locally checks the supplied session, current lesson, time format, and typed `sign_current_lesson` intent. The intent must assert owner presence and name the same schedule entry as the lesson. Copy the exact phrase from `response.confirmation.phrase`. |
| `commit` | Checks the exact phrase and the owner-presence assertions in both the payload and the intent. After the gate passes, the local account-and-lesson reservation is consumed once. The result is `unsupported` with `reason: submission_disabled`, `submission_attempted: false`, and `write_performed: false`. |
| `postcondition` | With `--online`, `payload.session`, `payload.course_id`, and `payload.course_sched_id`, reads the course sign detail again. |
| `login_name` | Returns `unsupported` because a private session sink is unavailable. |

## Attendance evidence

`postcondition` reports `postcondition: signStatus_1` only when a successful schedule read contains exactly one row with the requested `courseSchedId` and string `signStatus` equal to `"1"`. A read that cannot establish that state cannot confirm attendance. An ambiguous, absent, or unsigned row yields `reason: postcondition_unknown`.

The offline regression models a submit acknowledgment with business code `101` followed by a successful schedule read with `signStatus: "1"` for the requested lesson. The acknowledgment yields `upstream_error`, and the signed schedule establishes attendance. The current `commit` operation performs no attendance submission.

## CAS handoff

The retained ticket-callback observation records a successful CAS sign-on. The relying-party redirect carried a service ticket to the registered iClass entry. The client followed that callback once and returned the ticket. The application answered without a redirect carrying `loginName`, so the CLI could not establish a bound session.

The CLI reports this as `result: blocked` with `reason: handoff_contract_mismatch` and a sanitized `handoff_detail` describing the server response. Credential rejection uses `auth_latched`, and a CAPTCHA uses `challenge_requires_human`. The CLI makes no automatic retry. The callback observation is recorded in `acceptance.json` under `live_ticket_callback_follow_2026_11_19`.
