# Marks, GPA and change monitoring

`buaa marks gpa` calculates credit-weighted GPA from a supplied course list or a complete graduate GSMIS marks result. Supply the published policy as a table or formula with its `id` and `source`. Courses below the policy's passing threshold are excluded from GPA. GPA is `null` when there are no counted credits.

Save a comparison baseline with `buaa marks baseline save <absolute-path>`, passing the policy and complete result in the `marks_session` field on stdin. The baseline is a local `gpa_baseline` document stored at mode `0600`. Use `buaa marks baseline show <absolute-path>` to read it. Saving identical content preserves the original `saved_at_unix_ms`.

## Comparing observations

Pass one JSON object to `buaa marks monitor` on stdin. Use the following fields.

| Field | Value |
| --- | --- |
| `baseline` | The entire document returned by `marks baseline show` for a saved session. |
| `marks_session` | The new complete `marks session` output with the same `requested_xnxqdm` as the baseline. `null` means all terms. |
| `policy` | The current published policy, including its ID and source. |
| `observed_at_unix_ms` | The caller-recorded time of the new observation in Unix milliseconds. |

The command compares that timestamp with the baseline's save time. Before 900,000 milliseconds have elapsed, it returns `too_soon` and `remaining_ms` as a successful result. At the floor or later, it reports `policy_changed` if the policy ID or normalized scoring rules changed. That result carries no course changes or GPA delta. Otherwise it reports `grade_changed` or `unchanged`, with `diff.added`, `diff.removed`, `diff.changed` and `diff.gpa`. The GPA delta is `null` when either GPA is unavailable. Monitoring is local and read-only. Repeated comparisons use the same save time until the baseline changes, so this result does not enforce a rolling interval between observations.

A complete observation with zero projected rows is `complete_empty`. This describes what the queried source returned for that scope. The source has not established why a complete result is empty or whether grades exist elsewhere. Incomplete results, read failures, scope mismatches, and timestamps earlier than the baseline are invalid for comparison.

The recorded graduate GSMIS observation was complete and empty. A live multi-page graduate result, the undergraduate source contract, and an official grade-point policy remain unverified. The offline command evaluates supplied observations. Automatic collection is still open.
