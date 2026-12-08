## 1.0.1 — 2026-11-11

- recording: governed live transport with a caller-supplied `governed_transport` contract, reviewed host allowlist and bounded re-reads; digest-bound playlist admission before the reviewed decoder
- recording: replay/live playback and native subtitle delivery with platform-native local subtitle JSON normalization
- coursegrading: confirmed idempotent submission contract — re-read of the on-disk source, digest-drift refusal, multipart build from a second validated read, and caller-ledger idempotency with explicit reconfirmation; zero remote requests
- os-lab: explicit authorized SSH/git workflow operation — a caller-claimed authorization scope over the seven reviewed boundaries returns an ordered decision table with `verified` always false offline
- enrol: confirmed idempotent commit operation — the typed intent is re-validated, the preview digest re-derived offline, and the idempotency key admitted through the caller-owned ledger; `remote_request=false` and the enrollment postcondition stay unknown
- verification: the operator-supplied campus credential was verified live through one deliberate CAS authentication with a bounded classrooms read (`result=ok`, no write performed)
- release: package 1.0.1 with the confirmed-offline mutation contracts and live credential evidence

## 0.2.0 — 2026-11-07

- session: preserve `service` query parameter through relative form action resolution (RFC 3986 drops it; CAS needs it to issue tickets)
- session: stop masking real error codes behind `authentication_unconfirmed`; pass through original code and message for diagnosis
- smart: live-verified classrooms and library with owner credentials (`result: ok`, `network_performed: true`)
- ihome: live-verified with owner credentials (`entry_count: 20`)
- timetable: CAS login succeeds; GSMIS data endpoint returns 403 (server-side)
- boya: CAS login succeeds; upstream business error (server-side)
- privacy: Smart/Timetable issued-cookie guards screen complete name=value pairs, JSON escapes, numeric projections, and MIME metadata
- privacy: timetable unified IssuedCookie entries cover quoted/unquoted complete pairs; empty deletion cookies excluded
- net: bounded same-origin transcript redirects with per-hop challenge/robots review and selected-lesson identity binding
- governance: closed #19 as duplicate of #17 (skills-fs); closed #145 (physics-reference scoped); closed #142 (smart verified); closed #134 (ihome verified)
- governance: closed PRs #131–#163 (heads already on main); merged #164 and #165
- release: package 0.2.0 with the verified CAS and response-admission fixes

# Changelog

## 1.2.0 — 2026-12-09

- venue, libbook and SPOC: complete offline endpoint allowlists with
  frontend-derived request previews — 34 signed venue endpoints, 51 library
  endpoints and 371 SPOC request configurations. GET query, POST form, JSON
  and AES wrappers are reconstructed without transmitting a request.
- libbook: slot and study-seat reservation previews, plus sign-in, studySign,
  leave, checkout, collect and uncollect previews from their recovered call sites.
- venue: method-aware `emitAjax` signing, including `nocache` GET queries,
  dynamic paths and secret-field refusal.
- SPOC: direct JSON and `selfRequest` form previews alongside the inco
  AES/ZeroPadding wrapper; the full endpoint table is published in `schema`.
- capabilities: offline flows for lesson export, native classroom slides,
  coursegrading, os-lab, enrol, evaluation, physics, announcements,
  timetable and contribution lifecycle; pinned WE Learn revisions and
  deduplicated help output.
- reads: bounded marks, smart exams, yjsxk, judge, finance and agenda slices,
  plus one offline search index over capabilities, documentation and catalogs.
- release gates: workspace formatting and `clippy --all-targets -- -D warnings`
  are clean.

## Unreleased

- ihome: add an offline preview allowlist for 62 public-frontend request
  configurations, including dynamic appeal paths and notice-annex download.
- previews: reject case-insensitive credential aliases, duplicate fields and
  unsafe dynamic path suffixes; bind direct-preview hashes to the exact
  ordered bytes emitted and serialize numbers like JavaScript `JSON.stringify`.
- timetable: admit the expected identity echo in both internal-only GSMIS
  context documents. The application document is checked for
  status/MIME/non-emptiness and dropped, and `initXsxx` is consumed only by
  the student-context check, so neither is ever exported and both normally
  embed the authenticated student's XH — the same identity the live-verified
  Camoufox backend already exempts. Password, cookie, retired-cookie and
  transmitted-header material stay refused at both steps, and the exported
  read keeps its own strict username screen; the former asymmetry made the
  native page step refuse a document the browser backend reads live.
- timetable: native transport live-verified for term 20261 after that
  correction — `result=parsed`, 30 schedule rows, 274 calendar events,
  semester start 2026-09-07, matching the 2026-11-08 Camoufox read; one
  deliberate attempt, no retry, governor settled with no pending outcome.
- camoufox: enter the credential through `Page.insertText` (`locator.fill`)
  instead of a synthesized key sequence. Camoufox's autoShift patch wraps a
  Shift-requiring character with a synthetic Shift keydown, an await and a
  cleanup keyup whose failure (`NS_ERROR_NOT_INITIALIZED`) masks the original
  keydown error; `insertText` emits no key events, so the pointer click, the
  exact readback and the real Enter submit are unchanged. Live verification
  is pending an owner-authorized attempt once the sign-on service stops
  deferring.
- timetable: admit only the term shape the terminal GSMIS parser accepts
  (four ASCII digits followed by 1, 2 or 3) so an unparsable term is refused
  before any credential or transport work; the native session and the
  Camoufox helper share the rule and the session schema publishes it.
- timetable-pg: point the offline parser's schema at the governed live
  session that emits its types, and record that the term-list endpoint is not
  yet reachable online.
- enrol: correct the `command_output.result` enum to the receipt the commit
  operation actually emits (`enrol_commit_admitted`), which the schema
  previously misspelled.
- session: classify a relying party's own HTTP 500 at the ticket exchange as
  `relying_party_error` (settled as the observed status, never a credential
  rejection), and an iClass redirect to the application port without the
  reviewed single `loginName` handoff as `handoff_contract_mismatch` instead
  of blaming the caller with `invalid_input`. A 500 from the sign-on service
  itself stays unconfirmed; oversized or control-bearing handoff values stay
  input refusals.
- evaluation: add `submit_confirmed`, an offline confirmed-submission contract
  that re-validates the typed intent, re-derives the immutable preview digest
  (same formula as `prepare`), refuses digest drift, and admits the derived
  idempotency key (bound to the preview identity and the confirmed digest)
  through the caller-owned durable ledger, where a duplicate needs explicit
  reconfirmation. It accepts no session cookie, sends no request
  and reports `remote_request=false`, `submission_success=null` and
  `evaluation_postcondition_known=false`; the online submit stays blocked.
- shuttle: add an explicit `shuttle session --online` native candidate with
  zeroizing protected-stdin credentials, exact typed intent, a reviewed
  HTTP-declared CAS callback upgraded to HTTPS before transmission, and one
  authentication lease spanning CAS plus one fixed read-only page. The first
  live attempt did not establish a session and was not retried.
- shuttle: admit ordinary responses that issue cookies only after screening
  raw bytes, streaming decoded JSON (including duplicate members), retained
  MIME metadata and final text/numeric projections against every issued
  spelling, including whitespace-compacted text. Preserve untrimmed, quoted
  and normalized-pair carriers in the shared bounded zeroizing guard; refuse
  malformed or unreviewable declarations and never adopt or retransmit them.
- shuttle: recognize the exact upstream missing-authentication script response
  as `authentication_required` rather than a CSRF parse failure, retain its
  safe original bytes and settle the online request as a credential rejection
  without executing page script or attempting authentication.
- timetable: initialize the current GSMIS student context before the selected
  term's read through the current `wdkbapp` application document; preserve
  same-session cookie replacement at both steps and refuse missing context,
  malformed responses, expired credentials and deferred requests.
- timetable: retain complete context-request Cookie headers in the bounded
  echo guard across cookie rotation, screen decoded context strings, and omit
  the fragment from the browser-bound Referer.
- timetable: add an explicit `backend="camoufox"` that runs the real SSO guard
  and current GSMIS read in one fresh strict-TLS browser context, without
  exporting cookies or storage state; real CLI verification produced 30
  schedule rows and 274 independently validated ICS events.
- session: retain the original admission failure category instead of hiding
  it behind a generic verdict; publish `network_error` and
  `authentication_unconfirmed` in the CLI error contract.
- session: classify an SSO `/login` HTTP 401 after the credential POST as
  `auth_latched`, so callers do not mistake a sign-on rejection for an
  unconfirmed relying-party handoff.
- verification: the explicit Camofox CLI backend is live-verified for the
  current timetable and ICS; historical native failures remain documented and
  are not relabeled as accepted.
- verification: Boya's chosen whole-list read and current semester-course
  pagination are live-verified; the native traversal completed 7 pages and 137
  unique entries. Earlier token-landing/business failures remain historical;
  mutations and their postconditions remain unverified.

- Withhold Boya original ciphertext when the decrypted body cannot be screened,
  and re-screen retained pagination records against values issued by later
  pages. Screen organization query keys `token`/`id_token` and the query
  portion of nested fragment routes.
- Apply the directory/listing safety gate on successful announcement parses
  and refuse non-HTML transportation surfaces; keep admitted page originals
  when an unadvertised ordinal is refused. Withhold raw fallback bytes that
  carry credential constructs in inert or script text.
- Screen escaped JSON strings and member names in organization, timetable and
  drive response admission; require object roots for evaluated commands and
  electricity meter bindings; refuse HTML-declared bodies that also parse as
  JSON and pair chart arrays only within one declaration.
- Preserve retained iHome pages against later-issued cookie values, including
  cache admission. Reject looping YGY pagers, ignore inert markup in ASE dates,
  and require a real viewer call for IAI original-PDF declarations.
- Reject non-finite physics results, keep tiny uncertainties representable,
  and make local catalog pagination continue past stale FTS rows while opening
  identity files non-blocking and verifying phrases without reopening paths.

- Refuse credential-shaped organization titles, category labels, member names
  and decoded URL parameters before output or cache persistence. Allow harmless
  login navigation outside directory groups only for a successful structured
  projection; raw fallback and real authentication/challenge controls remain
  subject to the complete-document safety screen. Preserve `source_refused`
  as a distinct public error with exit 3.
- Screen nested organization targets at every URL level, including relative
  credential queries and URL user information. Preserve harmless empty query
  values instead of recursively rejecting the enclosing URL.
- Inspect every repeated credential assignment before publishing a report,
  including a secret that follows a harmless placeholder on the same line.
- Reject repeated rights attestations throughout WE Learn practice requests
  and positional arrays for typed material searches and fetches. Make evaluation
  input schemas independent of their embedding location.
- Return invalid GPA baseline comparisons as top-level errors without a
  successful calculation, and reject course weeks outside 1 through 104 before
  calendar generation instead of truncating oversized integers.
- Reconcile Boya page totals before claiming completeness; preserve screened
  source payloads when page/list validation stops and keep prior records when
  a later response is rejected. These are offline contract repairs, not new
  authenticated service observations.
- Admit reviewed Boya responses that issue cookies while screening raw and
  decoded output against authentication secrets and all issued values across
  the invocation. Keep those values in bounded zeroizing memory without
  adopting or forwarding them; malformed or exhausted history still refuses.
- Screen escaped response strings when strict JSON admission fails, including
  duplicate keys. Withhold undecodable escaped strings with
  `response_safety_unreviewed`; preserve exact harmless duplicate-key bodies.
- Clarify that archive transport refuses redirects before reading their
  bodies; the command does not export a fetched redirect body.

- Add `governor review-outcome-plan` / `review-outcome-commit --offline` for
  the operator's deliberate, offline resolution of one unknown request
  outcome. The preview reports the retained state SHA-256, pending kind,
  latch, failure count and retained waits anchored to the persisted
  observation timestamp; the commit requires an exact intent plus one
  explicit settlement, preserves the original bytes as
  `outcome-review-<sha>.json` before the atomic rewrite, and advances the
  failure backoff only on `network_failure`. The commands are declared in the
  published governor schema.
- Add `timetable session [--online]`: one explicit in-memory CAS login to
  GSMIS followed by exactly one `loadXskbData.do` read under the existing
  Authentication lease. Strict object input, `operation=xskb`, five-digit
  `xnxqdm`; a disabled read performs no I/O; the issued cookie is consumed
  once and never persisted.
- Add `boya session [--online]`: one explicit in-memory CAS login to bykc
  yielding the handoff token via `take_service_credential`, then exactly one
  prepared `sscv` read reusing `BoyaClient::prepare`/`execute`. The token is
  consumed once and never persisted; `preview_write` stays blocked and the
  `login` schema text now describes the implemented contract.

- Separate historical IEAS preview/list from the modern yjsxk existing-session
  selected-record reader. Keep native source roles and unknown account,
  completeness and postcondition facts explicit; no login or academic write.
  Retire the synthetic IEAS postcondition emitter and refuse verification
  before transport while its authoritative contract is missing.
- Add fixed-primary Gitea contribution discovery with provider-specific stdin
  credentials, native empty-terminal pagination, single-fetch comments and
  conservative reconciliation of every linked-PR signal. Screen reversible
  token and complete Authorization-header echoes before projection.
- Bind Aerospace retrieval to two individually reviewed immutable README and
  LICENSE objects. Keep every other entry excluded, reject duplicate practice
  attestations at every JSON depth, and never label a rejected blob verified.
- Retain issued-cookie privacy guards across fresh and cached iHome pages.
  Bounded nested-document inspection refuses exhaustion without losing
  independently observed authentication, challenge or cooldown facts.
- Admit the native transcript no-data response only under its exact reviewed
  object envelope; positional arrays, duplicate fields and trailing documents
  refuse. Publish disjoint normal-track and no-data output schemas without
  promoting the caller's requested GUID into an upstream declaration.
- Remove obsolete default-off directory/viewer proof features and examples
  after their production cutover; retain unconditional admission fixes and
  permanent test-only isolation and transport seams.
- Preserve exact Git-valid control-bearing source names in department metadata
  under unchanged recursive object proof. Keep operator retrieval paths strict;
  one source name outside that input policy no longer degrades the whole tree.
- Resolve department branches through their commit's tree declaration before
  requesting the immutable recursive tree; keep strict root/subtree proof and
  separate untouched historical originals. Admit only exact root public-account
  member positions in object-shaped commit responses; other credentials and
  non-Commit surfaces remain strict. Preserve originating Surface through
  shared learning/Aerospace degraded inventory, search and fetch evidence.
  Native proof covers all nine fixed inventories and selected MIT maintainer
  documentation, with independent whole-original/cache/schema checks and the
  full offline suite. Other material permissions are not granted.
- Preserve iHome landing-page challenge-control cues independently of the first
  form diagnostic, so an unrelated quirk cannot mask a later OTP/label cue.
  Refuse unreviewed cues without claiming a confirmed CAPTCHA; leave other CAS
  landing policies unchanged. Limit the missing-MIME empty-body exception to
  ASCII whitespace. Seven native strict-TLS synthetic cases preserve both
  refusal-before-business-read and normal reviewed-HTML/control behavior.
- Review every followed iHome authentication redirect body before another hop
  or terminal token consumption. Refuse nonempty bodies without reviewed HTML
  MIME; preserve empty/ASCII-whitespace redirects, header/deferral precedence
  and other CAS profiles. Strict-TLS regression and six native synthetic
  scenarios cover challenge stops, unconfirmed MIME and one-read controls.
- Accept Boya ciphertext wrapped in a JSON string as well as raw base64.
  Unwrap only the quoted form into zeroizing storage; retain original wire
  bytes, length and digest for safe fallback, with existing privacy checks.
  Offline/native proof does not establish current campus compatibility.
- Add `ihome session [--online]`: one explicitly authorized, in-memory CAS
  login followed by one list page or detail under the existing Authentication
  lease. Validate typed intent and read before I/O; narrowly upgrade only the
  reviewed callback to HTTPS and consume the terminal fragment without fetching
  it. No persistence, session cache, refresh, retry or business mutation.
  Withhold final credential echoes, including username/password, current and
  retired cookies, complete authentication Cookie headers and MIME parameters.
  Retain headers in bounded, invocation-only zeroizing storage without copying
  the selected snapshot; exhaustion refuses before sending. Decode UTF-16
  surrogate pairs during original-response screening. Publish independently
  valid session/run output schemas instead of unresolved external references.
  Strict-TLS regressions, direct native/schema proof and the full offline suite
  passed; current transport preflight failed before TLS/HTTP, so no real
  credentials were submitted and campus compatibility remains unverified.
- Preserve iHome records without inventing titles. Require the source-shaped
  positive business envelope (`code=20000`, `success=true`) for list/detail;
  negative or unknown envelopes retain safe original evidence instead of
  becoming empty results. Existing authentication/challenge/echo refusals keep
  precedence, and missing required collections do not become empty arrays.
- Bind iHome traversal to declared page/count/total/last-page facts. Lazy page
  acquisition stops on anomalies, duplicate IDs, changing totals or a declared
  terminal page; anomalous/interrupted traversals retain valid records without
  advancing an incremental cursor. A full final page can now be complete.
- Correct legacy iHome token-read provenance: a caller token does not prove
  acquisition or current lifetime. Current
  idle-window fields are null rather than an asserted schedule, and no reviewed
  modern attachment-download contract or complete attachment inventory is
  claimed. Remove the obsolete local-hour output and clock helpers. Synthetic
  offline/native proof does not establish current campus compatibility.
- Add `smart session [--online]`: one explicitly authorized, in-memory CAS
  login for classrooms or library followed by one selected read, under the
  existing Authentication lease. Validate intent/query before opening I/O;
  never persist, refresh or retry authentication. Remove the obsolete
  caller-supplied library CAS login while retaining ordinary cookie/token reads.
- Confine each CAS profile to its reviewed origins and password target;
  consume the library's terminal CAS once without requesting its credential URL.
  Refuse 307/308 credential replay, stop on header/body challenges or deferral,
  and distinguish unconfirmed protocol responses from credential rejection.
  Retain pending outcomes when safety-state persistence fails.
- Screen final Smart output against the password, issued token/CAS, complete
  transmitted cookie header, and current/retired cookies of every scope.
  Cookie-history exhaustion stops the flow instead of forgetting a credential.
  Enforce object-only session input at envelope/read/query boundaries. Strict-TLS
  loopback and native CLI proof passed; campus compatibility remains unverified.
- Resolve each learning-material branch through its commit's tree declaration,
  then request and verify the immutable recursive tree. Preserve strict root
  and subtree Git-object checks, reject a different valid tree substituted for
  the requested object, and retain malformed commit declarations as safe
  degraded evidence without following response-supplied URLs. Commit and tree
  requests share the existing cache, cookie refusal and HTTP safety path.
- Include the exact Git `mode` in learning-material inventory/search entries,
  so a caller can construct the already-required tree/blob/mode/size-bound fetch
  solely from the published inventory. Publish the two new resolution/binding
  fallback reasons in the output schemas.
- Fix WE Learn and Aerospace practice input schemas to expose the actual
  `oneOf` request contract rather than a nested command wrapper. Remove the
  incidental schema-shape assertions that had been changed to accept that
  broken nesting; runtime answer-material and local-only safeguards remain.
- Merge duplicate capability `evidence` keys so dated offline observations no
  longer hide the earlier safety evidence and unverified limits.
- Represent the evaluation dispatcher's Legacy command as an empty struct
  variant, enforcing its published no-extra-fields contract instead of
  accepting extra keys through serde's unit-variant behavior. Valid Legacy
  requests remain unsupported; malformed requests are rejected before dispatch.
- Admit two retained operator-asserted offline history sources in
  `announcements history`: the literal Math HTTP root with an optional
  `news`/`notices` root view, and the GBK-decoded legacy Materials root
  listing and `call_board_detail` article under explicit `encoding: gb2312`.
  Both keep original/derived bytes distinct and bind retrieval by SHA-256 of
  the supplied bytes; a pinned `encoding_rs =0.8.35` is added for the GBK
  decode. Admission stays literal-only: no protocol, port, path or host
  aliases, and `root_view`/`encoding` fields are rejected for sources they do
  not describe. No live fetch is added.
- Harden organizations directory admission: screen sensitive markers in all
  raw response header names and values (not only retained fields), refuse
  marker-bearing 304s before validator mutation, and classify a fresh 200
  that recovers over an Unknown-admission legacy entry as a new capture, not
  a revalidation. `decode_numeric_entities` now preserves malformed and
  invalid-scalar references literally. A temporary feature-gated synthetic
  proof suite covering transport, persistence, admission, robots and
  governor behavior passes 6 cases / 57 subcases offline.

- Add source-bound original-PDF retrieval for Chemistry's current
  `/xwzx/xyxw.htm` board and `/info/1013/` article contract, without reviving
  the older undergraduate-teaching routes. Resolve only an active owned
  viewer's literal reviewed same-host PDF URL, not derived preview names.
  Keep directory/root/listing/article discovery cache-first and refresh only
  the selected immutable document; admit fresh PDF MIME before cache equality.
  Return original bytes, hashes and separate provenance, not extracted text,
  publisher-signature or document-safety certification. SCSE retains its
  existing input shape and PDF framing policy; SEPE documents are not added.
  These changes have no new live-service acceptance claim.
- Document the write-capable, repository-scoped Gitea deploy key, the lack of
  server-side `main` protection, and the untested downstream `main` update.
- Record that restoring Git refs and importing GitHub metadata does not prove
  recovery of any Gitea-only issues, comments or approvals from the missing
  former repository.
- State explicitly that all Gitea branches and tags are eligible for public
  GitHub synchronization, including drafts, and that approvals and checks
  belong to the host on which they were recorded.
- Restore the private Gitea repository as the development primary, retain its
  previous backups and frozen refs, and keep GitHub as a checked non-force
  downstream. One manual run of the existing daily synchronization succeeded;
  the next scheduled run has not yet been observed.
- Require the offline CI image's UID1000 passwd home to match the canonical
  `/home/ezra` Cargo-lock directory before admitting a build. A mounted file
  at that path alone does not establish which lock the wrapper will acquire.
- Keep the shared HTML challenge assessment honest about truncated sources. A
  retained prefix that cannot show the document-wide stylesheet or charset
  context no longer confirms a challenge control; the whole body is scanned
  once for those facts, with an unclosed tag or an unresolved character
  reference keeping the uncertainty. The scan is linear, so a body that
  repeats one attribute name cannot stall request settlement.
- For the nine fixed-credential readers that do not maintain a cookie jar,
  withhold content from responses with any `Set-Cookie` header rather than
  guessing whether an opaque value is a session credential. This conservative
  rule also refuses benign preference-cookie responses; it does not adopt or
  refresh the cookie, retry, or classify its issuance as a challenge. iHome
  never caches a new refused body; historical entries without retained cookie
  headers cannot be independently classified by this change.
- Extend submitted-credential echo checks to standard and URL-safe base64,
  padded or unpadded, and to decoded percent/form fields. These checks are not
  a claim to recognize every possible transformation of a credential.
- Retain each affected request's shared lease through response admission and
  settle it once afterward, preserving independently observed denial,
  challenge, cooldown and body-failure facts. Some focused synthetic consumers
  passed; comprehensive proof across all affected readers remains pending.
- Preserve literal JSON safety facts in iHome, refuse Smart's reserved raw-value
  marker before generic JSON projection, and retain electricity source scalar
  types instead of treating marker objects as numbers or identifiers.
- Require an enrol Session to distinguish absent, present and unknown cookie
  issuance and credential-echo facts before admitting network output. A
  synthetic Session is not proof that a production transport checks them.
- Keep learning-material cache entries that predate cookie admission as
  unreviewed originals instead of replaying or automatically refetching them.
  Atomic cache publication and collision-safe rejected evidence passed focused
  synthetic regressions and scoped source review; fsync-failure behavior was
  not exercised.
- Treat a literal Boya `token: null` as an empty response field rather than an
  issued credential; keep non-null tokens and other credential fields withheld.
  Focused synthetic encrypted-response regressions passed.
- Refuse submitted evaluation-cookie values rendered as JSON numbers and
  shuttle CSRF values encoded in visible text; keep ordinary synthetic
  responses available. Decode whole mixed-encoding candidates before form
  field splitting, retaining literal separators and plus-sign interpretations.
  Focused post-fix synthetic regressions passed; the mixed-separator pre-fix
  run was blocked by the shared heavy-work slot.
- Withhold submitted credentials that reappear after Boya decryption or JSON
  scalar normalization in Checkin, Drive and Smart. Preserve missing-versus-null
  source fields and independent refusal metadata; avoid re-encoding credentials
  that cannot fit in a numeric value. Synthetic regressions passed; these are
  not authenticated service observations.
- For physical-experiment replay, use bounded native-parser provenance before
  admitting originals where consumed character references could split private
  vocabulary. Inspect tokens that the tree builder discards, withhold unreviewed
  nested `srcdoc`, and enforce work limits before the first DOM parse. Ambiguous
  provenance or exhausted bounds withhold evidence; offline replay does not
  verify an enrollment.

- Treat an explicit ihome authentication refusal as a refusal rather than an
  empty listing, and latch it on the original lease. A body that echoes the
  submitted bearer token is refused, withheld and never cached, while an
  independently observed cached HTTP rejection still latches. A refusal is
  recognised only when the message is the refusal itself, so an ordinary
  business sentence that mentions one no longer disarms the account.
- Keep the physics experiment admission from inventing privacy facts: only
  real character references are stripped, a seat count separated from its
  continuation by replaced-widget text stays refused, a trailing media-type
  separator without a parameter is invalid, and a confirmed sensitive control
  keeps its own reason beside unrelated fallback text.
- The candidate lock file lists reqwest's rustls dependencies and OpenSSL. An
  earlier source snapshot passed a locked offline build; later source changes
  still require their own verification.

- Clarify that the classroom callback HTTP 500, ticket lifetime and playback
  authorization remain unresolved. Withdraw an unverified change that lowered
  configured governor intervals inside the authentication redirect chain and
  broadened sign-on cookie delivery; retain the existing account-safety rules.

- Archive bounded CAS login and guard observations separately from hypotheses.
  Preserve the observed parent-form/visible-frame roles and six-field request
  order, but do not infer ticket expiration or a password verdict from HTTP
  500. Document the observer's missing timestamps, incomplete request coverage
  and lack of a validated CLI selected-lesson session. Record safe capture
  boundaries without publishing authentication bodies or session material.
- Clarify that the classroom callback HTTP 500 and the deployed ticket
  lifetime remain unresolved. Later ad hoc observations did not use the
  shared governor or isolate one candidate factor, so their redirects and
  errors do not establish the cause of the CLI failure.
- Correct the gateway usage record: one authorized, governed read-only
  observation succeeded on 2026-10-21 without sending credentials. Login,
  logout and the account-specific AC identity remain unverified.
- Add offline `recordings subtitles export` for caller-authorized normalized
  cues. Write a new private SRT/WebVTT file atomically without replacing an
  existing target; keep source, rights and native-track association unverified.
- Move the build and test lane to the internal Gitea instance and stop
  running CI on GitHub. The installed `gitea-primary` operator took the
  repository over as a native one with the supported migration path and
  retained the previous pull mirror as a timestamped backup instead of
  deleting it; the repository is registered for the non-force per-ref
  fast-forward sync. The lane stays manual and admitted by exact source SHA,
  keeps the canonical global build gate and one compiler job, and builds from
  a source tree the operator prepared in its protected context: the
  credential helper reads the credential file locally rather than brokering
  it, so the build job never runs it and never mounts a credential. The lane
  uses Cargo's offline mode rather than claiming kernel-level network
  isolation. No successful internal CI run is claimed.
- Replace the canonical crates.io registry with a mainland mirror that the
  build network can actually reach. Declaring the mirror under a separate
  source name left the lock file resolving against the upstream registry
  that does not answer here, and the offline resolution failed even though
  the mirror namespace already held every locked archive. With the canonical
  source replaced, the locked set resolves offline from the existing cache
  without downloading a byte.
- Record the merged exact-head safety/CLI verification separately from the
  single governed classroom CAS callback 500. Authentication and
  dependent online acceptance remain incomplete; retain the consumed arm,
  safety latch and historical failures without automatic retry.
- Match native CSS literal bounds, infinite Hypot/Log/Round domains and HSL /
  Display-P3 channel precision. The real login-form consumer now matches all
  1,940 bounded Chromium FormData observations, including signed zero, NaN,
  infinities, large angles and conversion rounding boundaries.
- Observe admitted HTML page challenges even after redirects or unexpected
  login responses, without admitting their credential forms. Report the
  actual durably settled safety latch instead of predicting it from HTTP
  challenge facts; preserve the original governor policy and exclusive lease.
  Do not let non-submitting image/form receipts veto credential admission.
- Detect page-wide active challenges even when a credential form cannot be
  admitted. Both credential-free readers retain one bounded DOM parse and a
  shared production settlement path; expose the challenge observation outside
  the nullable form result without weakening Retry-After or latch handling.
- Preserve native CSS rounding with infinite intervals, signed zero and
  negative interval magnitudes. Handle same/opposite-sign infinite modulus
  divisors before Euclidean adjustment instead of corrupting valid colors.
- Keep bounded cookie-octet admission for URL-shaped values, which already
  permit colons and slashes. Login diagnostics reuse sanitized inspection
  facts and retain the shared governor lease through source parsing.
- Clarify announcement-document input and college-source argument errors, and
  distinguish malformed timed-input offsets from offsets exceeding 24 hours.
  Unsupported school-8 major errors list the supported catalog majors.
- Report marks baseline ownership/permissions validation refusals as
  `permission` (exit 5), while retaining `invalid_input` (exit 2) for malformed input.
- Require explicit intervals for dimensional CSS `round`, preserve aligned
  values and signed-zero rounding/modulo results, and distinguish comments
  from the real whitespace required around additive math operators.
- Refuse source login forms with active document bases, selected-submitter
  method/action/encoding overrides, unsupported body encodings, or table-parser
  form associations the static sink cannot retain. Preserve ordinary cell and
  caption forms and explicit external controls without inventing owners.
- Preserve math-domain NaN results, one-argument hypot magnitude and signed
  zero; enforce native sign-token boundaries and outer-only EOF completion.
  Limit option disabledness inherited from optgroup to its actual HTML parent.
- Preserve absolute CSS mathematical color channels with typed iterative
  evaluation and nested component delimiters; cover native constants and
  non-finite results, and clip Lab-family lightness before conversion.
  Refuse XHTML rather than apply HTML parsing rules, and refuse unsupported
  declarative shadow trees before initial/final/probe document admission.
- Accept modern numeric HSL/HWB channels, preserve HWB white/black ratios above
  100%, and retain Chromium-observed HSL clipping. Refuse nonempty hard-wrap
  textareas for interaction review rather than inventing layout-dependent
  submission line breaks.
- Submit hidden `_charset_` entries as UTF-8, prune expired cookies before
  replacement/eviction, preserve default and distant-bound decimal range ties,
  retain document ID blockers under foreign script/style, and include noscript
  text only in directionality analysis, not challenge/prose scanning.
- Keep classroom login parsing aligned with HTML namespaces and Chromium FormData:
  foreign template/noscript local-name lookalikes cannot suppress live HTML
  controls, range decimal conversion and tiny-step fallback preserve submitted
  values, dirname companions retain order and direction, credential-name
  collisions fail closed, and implicit labels ignore inert template decoys.
- Add `recordings session inspect --online` for explicitly authorized,
  credential-free login-page investigation through the existing governor.
  Report the first refused control's bounded structural metadata, never field
  values or authentication HTML; do not POST credentials, store sessions,
  implicitly resume or clear the safety latch.
- Accept ordinary successful source-form fields without a name, type, value,
  CSS or `inert` allowlist. Preserve their order, duplicate noncredential names
  and values; override only the unique credential values. Keep action/method
  outside the field namespace and remove fabricated protocol defaults. Retain
  explicit form ownership, disabled/first-legend rules, challenge refusal and
  the pinned credential destination; do not read local files or execute scripts.
- Resolve form and label references through the first document element with
  the referenced ID. Detect associated challenge labels without exposing text
  or claiming a confirmed CAPTCHA; do not invent listbox selections or submit
  obsolete checked radios, including when a later checked radio is disabled.
- Honor valid Max-Age cookie deletion despite invalid Expires in either
  attribute order. Redact unrecognized redirect paths in attempt receipts so
  path/matrix-parameter credentials cannot be persisted.
- Detect challenge labels on button text and button-like input values without
  exposing their contents, including NBSP and repeated whitespace in input
  captions. Parse Expires using RFC 6265 cookie-date rules, and replace unknown
  query keys or bare query tokens with fixed receipt labels.
- Honor negative Max-Age deletion without signed-integer magnitude limits while
  retaining positive lifetime bounds. Emit only fixed protocol control names
  or `redacted`, and redact all cookie names in successful output while keeping
  original scoped cookies available privately for actual requests.
- Expose only boolean own-`inert` and reviewed-protocol-value-match facts for
  the first refused control; these diagnostics never return field contents
  or determine ordinary-field admission.
- Project inspection MIME metadata to fixed recognized labels or null, rather
  than echoing syntactically valid but source-controlled subtypes or parameters.
- Require explicit HTML MIME admission before parsing an initial login
  form or posting credentials; retain only safe fallback metadata for absent
  or non-HTML types even when their body contains form-like markup.
- Scan final-response controls and associated labels without requiring the
  initial credential/execution form. Refuse secondary challenges, remaining
  password controls and analysis errors before application confirmation.
- Replace stale cookies with valid empty values and preserve those empty
  values through scoped request headers and private session reloads.
- Key cookie replacement/deletion by name, effective domain and Path rather
  than the host-only flag; refuse ambiguous duplicate identities on reload.
  Keep the final-page password veto independent of disabled submission state,
  and classify auxiliary challenge cues as review-only label evidence.
- Scan HTML lesson-probe responses for challenges and residual password
  controls before selected-lesson admission; require operator review for the
  `one-time-code` cue without labeling it a confirmed CAPTCHA.
- Preserve browser initial input value sanitization, including range values,
  CSS colors, text/email/URL line breaks, invalid numeric/date/time values and
  textarea CRLF. Order same-name cookies by path specificity without losing
  creation order on replacement. Keep Chromium-confirmed datalist form entries.
- Preserve CSS Color 4 `hwb()`, `lab()`/`lch()`, `oklab()`/`oklch()` and supported
  `color()` spaces; adapt D50 XYZ from the original components before sRGB
  conversion.
- Preserve the authentication safety latch on refused 2xx responses with
  `Retry-After`, validate declared JSON before final admission, and match
  decimal range boundaries plus CSS Color 4 chroma, missing-component,
  whitespace and signed Display-P3 semantics.
- Preserve confirmed response-header challenge classification through final
  MIME/body parser failures and HTML identity-probe interaction review.
- Remove valid CSS comments before color tokenization and reject malformed
  cookie-date numeric tokens rather than accepting digit prefixes.
- Resolve form ownership and successful-control/radio ordering in document tree
  order after parser reparenting; refuse multiple matching LOGIN submitters.
- Keep radio source-checkedness separate from tree-order serialization, preserve
  CSS EOF comments on supported function/hex values, and choose the lower range
  step strictly below a midpoint.
- Preserve hidden-value newlines, reject malformed CSS colors with excess
  components, and make text-only admission vetoes cover all reviewed challenge
  markers without promoting text evidence to a confirmed interactive challenge.
- Reject whitespace between CSS color function names and `(`, accept
  case-insensitive hue units, and catch response markers split across active
  inline text nodes as review-only vetoes.
- Exclude inert template/code descendants from credential form selection and
  payload fields while scanning active challenge controls across all page forms.
  Use parsed active text for final/probe challenge vetoes, excluding inert
  source payloads; reject malformed CSS `none%` alpha.
- Apply the same active-text review to initial login HTML before password POST;
  inspection separates review-required text from confirmed active controls.
- Refuse execution values or selected option values originating in template
  fragments, while retaining option text fallback from active nodes. Normalize
  every urlencoded field name/value to CRLF at the wire boundary, and preserve
  range step-base, URL/date/time initial value rules.
- Enforce Secure/HttpOnly and host-only Path prefix rules for `__Secure-`,
  `__Host-`, `__Http-` and `__Host-Http-` cookies across setter and private
  storage; preserve valid quoted cookie values and replacements.
- Bound parsed login DOM element count/depth and aggregate label/button text
  subtree scans so hostile input cannot retain the shared authentication lease
  in unbounded ancestry/subtree walks.
- Harden multi-hop session scheduling and recording-media integrity after
  independent review: persist response safety facts before body/cookie
  processing, retain the configured completion-to-next-request gap, validate
  a fresh selected-lesson response, strictly bind ranges and complete media,
  and publish/reuse only owner-private verified files. The isolated offline
  and native gate passes 432 library plus 19 CLI cases; current original-runtime
  online smoke and live/dual-player synchronization remain separate gates.
- Preserve successful media responses' Retry-After, reject explicitly mismatched
  lesson-probe tenants, and store versioned classroom Cookie scope, Path and
  expiry metadata. Filter stored cookies for each actual request URL; legacy
  flattened session files require deliberate authentication, not silent migration.
- Honor Cookie Max-Age over Expires independently of attribute order, including
  empty-value deletion. A hidden CAPTCHA container alone remains distinct
  from an active input; challenge-marked interactions still stop the flow.
- Include external HTML form associations and unnamed controls in the
  pre-password safety scan. Retain stored-cookie expiry through governor waits
  and reject an expired credential immediately before transmission, releasing
  the unused lease without changing existing safety facts.
- Require unique, correctly typed username/password controls before a credential
  POST; same-name added controls cannot inherit the credential-field exemption.
- Honor disabled fieldsets and their first-legend exception when admitting
  credential controls and scanning for additional login interactions.
- Check the observed 429 cooldown's absolute deadline and its retention after
  body failure, rather than requiring a later remaining-time snapshot to retain
  the full thirty minutes. Keep the production cooldown floor unchanged.
- Distinguish an unreviewed login interaction from a confirmed CAPTCHA or
  challenge. Both remain blocked before password submission; classification
  alone never bypasses the account safety latch.
- Classify a CAPTCHA from response challenge headers or an active, enabled
  challenge control—not arbitrary response-body keywords. Hidden/disabled
  challenge markup still cannot establish a session and is not misreported as
  an interactive challenge.
- Normalize CSS `!important` on `display`, `visibility`, and
  `content-visibility` before recognizing hidden challenge controls. Strip CSS
  comments before declaration/property parsing and accept whitespace-separated
  priority syntax; retain the ordinary unreviewed-interaction refusal.
- Add governed classroom session acquisition (`recordings session --offline` to
  arm one attempt, `--online` to run it) with a protected-stdin credential, a
  reviewed single sign-on service and host-scoped cookies, a private
  owner-only session file referenced by a non-secret account fingerprint, and
  `recordings subtitles --online` accepting that reference instead of a
  pasted cookie. Rejections and challenges latch and are never bypassed; a
  cookie only reaches the hosts its own declared domain allows, and the
  sign-on credential never leaves the sign-on host.
- Add governed classroom recording-media acquisition (`recordings media
  --online`): the lesson facts, the recording asset and the media bytes come
  from the platform's own reviewed endpoints and the exact URL it declares,
  under the shared governor with an explicit digest scope, with the session
  cookie never sent to the recording host. The native-track binding is the
  platform's lesson identity, the declared recording asset and the observed
  duration cover; a resource-identity match is not claimed when the native
  track declares none.
- Admit the native classroom transcript by its response body rather than the
  transport's content label, because the platform serves that envelope with
  an HTML content type. The labelling drift is reported in the receipt, and an
  HTML sign-in page still fails the envelope admission and is refused without
  being retained.
- Re-verify fifteen college source surfaces online with `--refresh` through
  the production shared governor, recording fresh HTTP status, byte counts and
  body digests. Retain the HSS network failure, the EE certificate-name
  refusal, and the twelve surfaces left unattempted behind a latched
  account-safety state.
- Explicitly release governor flock leases in the acquiring process so inherited descriptors cannot extend completed operations; retain request-body/persistence lifetime, latches, pacing and unknown-outcome barriers. Isolate the sandbox regression through exec and add an inherited-descriptor/policy regression. Record the default-parallel offline gate and authorized original-runtime boot migration without resetting account history or granting authentication.
- Revalidate the current native subtitle importer against all 2,455 cues of a retained authorized original and its independent pre-implementation oracle. Preserve missing media identity and separate this offline whole-track proof from fresh service access. Record the bounded full-window VLC glyph observation and its inconclusive paused-toggle control; local replay delivery is no longer described as unimplemented.
- Allow local replay to compare the opened media's length and SHA-256 against
  an adjacent private acquisition receipt before player launch. Reject
  receipt-bound media already hard-linked at admission before reading it and
  refuse mismatched receipts without falling back; a local receipt does not
  authenticate the remote source, rights or media immutability.
- Add bounded local `recordings replay` for installed mpv/VLC with explicit authorization, initial seek, subtitle selection and controlled child exit. Normal A/V output is the default; headless outputs are explicit. Add strict SRT/WebVTT export without changing native subtitle JSON/digest semantics. Receipts distinguish submission, observed process exit and unverified rendering; remote media/live streams remain unsupported.
- Correct online evidence: missing local governor directories do not prove historical nonexistence or cross-runtime continuity. Exclude account network identifiers and response digests from the current public manifest without claiming historical erasure.
- Harden the shared public HTML fallback boundary with admitted UTF-8/status/MIME/size/base checks and structural DOM attribute admission for authentication, password, CSRF, CAPTCHA and challenge pages; BME, FLD and HSS selector fallbacks now require that admission while source-admission and article-binding errors stay outside raw serialization. HSS preview metadata is lexically bounded and cannot authorize an embedded document, while HSS page selection requires explicit source ordinals and retains admitted listing bytes across downstream ordinal failures. Native build/tests, cache-only proof and online verification remain pending.
- Harden `buaa-cli report` with a deny-unknown-fields request, sanitized missing-`gh`/logged-out guidance, stdin-only Issue bodies and canonical positive Issue URL admission. Invalid or uncertain writers now return an explicit `unknown_outcome`/reconciliation-required state without automatic retry; synthetic regressions are prepared, while runtime verification remains pending.
- Add directory-bound Software-college notices (`college=soft`, `category=tzgg`) through the declared HTTPS homepage section and selected notice board. Reuse the source-ordered `nymain/notice-list` parser, direct dotted dates, declared `/info/1095/` articles and scoped `v_news_content` paragraphs; preserve attachment/image/table omissions as `partial_text`, reject unadvertised pages and foreign/query/credential URLs, and keep both source-declaration retrieval records. No automatic traversal, attachment download, history completion or campus write is implied.
- Add the directory-bound Physics college notices adapter (`college=physics`, category `tzgg`) for `physics.buaa.edu.cn`. Preserve the directory's exact HTTP identity and deliberate separate HTTPS observation; bind only the root-declared `index/tzgg.htm` board, source-advertised pagination, category-1252 originals, ISO dates and article-owned title/publication/body selectors. Reject foreign/query/credential/noncanonical paths and ambiguous layouts; keep attachment bytes, automatic traversal, history completion and campus writes out of scope.
- Add directory/root/list-bound Chemistry-college news (`college=sce`, category `xyxw`) for the root-declared `xwzx/xyxw.htm` board. Preserve exact listed HTTP identity and deliberate HTTPS observation, source row order and direct ISO dates; select only retained pager-declared board paths. Bind article title/date/body to the observed `.c-content`/`v_news_content` layout, keep image-bearing text partial and image-only bodies unavailable, and reject foreign/query/credential/unreviewed routes before transport. Add the shared Sce cache profile, CLI help/schema/dispatch and bounded synthetic parser tests; no image or attachment download, guessed route, history or all-college claim.
- Add exact-directory-bound Space and Earth sciences announcements (`college-source sse`, `college=sse`, category `tzgg`) from the root-declared `xwdt/gsgg/tzgg.htm` board. Preserve the literal HTTP directory identity and deliberate separate HTTPS observation, source-ordered `nymain/notice-list` rows, dotted dates, direct excerpts, advertised-page-only pagination and canonical `/info/1078/` originals. Scope article extraction to the direct `art-main` header/body, retain unfetched JSP attachment hints and report images/tables as partial content. Reject foreign, credentialed, queried, undeclared or guessed URLs before transport; no attachment download, OCR, history completion, campus write or protocol alias.
- Add directory-bound Economics and Management College announcements (`college=sem`, `category=tzgg`) with the root-declared `/xwdt/tzgg.htm` board, source-advertised pagination, split month/day-year dates and canonical `/info/1024/` article binding. Preserve the exact listed HTTP member and deliberate separate HTTPS observation; keep WeChat/external links as unfetched hints, retain article attachments/viewers as `partial_text`/`attachment_only`, and reject foreign/query/undeclared routes before transport. Add bounded SEM source admission, surface snapshots, CLI help/schema wiring and synthetic listing/article/URL tests; no guessed routes, attachment downloads, history completion or campus writes.

- Add exact-directory/root/list-bound Foreign-languages-college notices (`college=fld`, `category=zxtz`) for the root-declared `xwzx/zxtz.htm` board. Preserve the directory's literal HTTP member and deliberate separate HTTPS observation, source title attributes/order/dates, selected source-advertised page ordinals and canonical `/info/1011/` article declarations. Parse the reviewed `ljkm23` article title/header/body and retain source-declared PDF/preview paths as unfetched embedded-document metadata; selector drift returns base64 HTML with a machine-readable fallback reason. Foreign/query/credential routes fail closed; no attachment download, OCR or inferred route is claimed.



- Add the directory-bound Mechanical Engineering and Automation source (`college=me`) with exact `http://www.me.buaa.edu.cn/` attribution and a separate HTTPS candidate. Public reconnaissance identifies the source-declared `xyxw.htm` (学院新闻, `/info/1126/`) and `xszx.htm` (学术资讯, `/info/1128/`) boards, but the HTTPS certificate/host validation is currently blocked; `college-source me root|notices` and ME list/article reads therefore fail closed with `unsupported` before transport. Plain HTTP fallback, guessed pagination/article reads and TLS bypasses remain disabled.


- Add directory/root/list-bound 无人系统研究院 notices (`college=wrj`, `category=tzgg`): bind the exact official-directory HTTP identity and separately selected HTTPS root, require the root-declared `xwgg/tzgg.htm` board, preserve source-ordered direct title/date rows, and read only board-declared category-1008 articles. Use the reviewed Visual SiteBuilder selectors (`txt-list`/`line1`, `art-itro`, scoped `v_news_content`), source-advertised pagination and shared date/title filters; keep attachments, images and table text as unfetched/partial content. Foreign, query-bearing, credential-bearing, noncanonical and undeclared URLs fail before transport; no guessed routes, complete history, attachment download, OCR, campus write or deployment claim.

- Add directory-bound 仪器科学与光电工程学院 notices (`college=yqgdxy`, `category=tzgg`) with root-declared `/tzgg.htm`, source-advertised pagination, canonical `/info/1053/` article binding, exact HTTP-directory identity preserved beside HTTPS observation, and bounded source-order/date/body extraction. Foreign, query-bearing, HTTP-alias and undeclared targets fail before transport; links and attachments remain metadata-only.

- Add directory-bound 航空科学与工程学院 announcements (`college=ase`, `category=tzgg`) over the source-declared `/zhxw/tzgg.htm` board. Preserve the official directory's literal/resolved `http://www.ase.buaa.edu.cn/` identity alongside a deliberate canonical `https://ase.buaa.edu.cn/` observation; parse source-ordered `txtList` rows, split `MM-DD`/year dates, advertised pagination and declared `/info/1052/` or `/info/1285/` articles. Keep images, tables and attachment bytes unfetched and report degraded article text as `partial_text`; reject unadvertised, foreign, query-bearing and noncanonical URLs before transport.

- Add exact-directory-bound Astronautics-college source metadata (`college-source sa root`) with root/robots-only HTTPS admission. Public HTTP reconnaissance identifies the college's declared notice paths, but the selected HTTPS endpoint is currently blocked by certificate-host mismatch; preserve the exact HTTP directory identity and keep the adapter surface-only rather than falling back to HTTP, guessing routes or claiming notice/article coverage.

- Add directory-bound Humanities and Social Sciences college notices (`college=hss`) while preserving the exact literal HTTP directory identity as metadata and using only a separate HTTPS candidate for transport. Bind the root-declared `xwzx1/tzgg.htm` board, preserve source-ordered ISO-date rows, resolve only its advertised second page, and follow only declared `/info/1103/<id>.htm` originals after a validated HTTPS response. Image/PDF-only originals are reported as source-declared `embedded_document` metadata with unfetched attachment hints; no plaintext HTTP egress, asset download, OCR, history or campus-write claim.

- Add directory/root-bound BME information announcements (`college=bme`, `category=information`) using the root-declared `newsList.aspx?catID=13` portal. Preserve source category order, bracketed dates, full title attributes and visible anchor excerpts; follow only exact numeric `catID=13&subcatID=<digits>&curID=<digits>` article declarations. Extract scoped article paragraphs and bounded flat tables while retaining unfetched image/document hints as `partial_text`; reject credentials, foreign/query variants and ASP.NET postback pagination. Keep the official directory's literal HTTP identity and deliberate HTTPS observation separate, with no all-college/history or campus-write claim.

- Add directory/root/list-bound 医学科学与工程学院 notices (`college=ygy`, `category=yggg`) from the root-declared `tzgg/yggg.htm` board. Preserve the exact listed HTTP directory identity and separate HTTPS observation, source-ordered `list1` rows, direct summaries, source-advertised numbered pages and canonical `/info/1004/` articles. The listing exposes month/day without a year, so canonical dates stay null rather than inferred; article text is scoped to the original `content-detail/v_news_content` body and attachments/images/tables remain unfetched partial content.

- Add directory/root/list-bound 网络空间安全学院 notices (`college=cst`, `category=tzgg`) at the reviewed HTTPS board `index/tzgg.htm`. Preserve the exact official-directory HTTP identity (`http://cst.buaa.edu.cn`) and deliberate HTTPS observation, source row order, split month/day-year dates, title/excerpt separation and one-page source declaration. Read only board-declared category-1102 articles with direct `art-tit` publication metadata and `vsb_content/v_news_content` paragraphs; reject foreign/query/credential URLs, undeclared articles and unreviewed later pages. Attachments remain unfetched hints; history, complete crawl and campus writes are not claimed.

- Add the directory-bound Electronic Information Engineering source (`college=ee`, `category=tzgg`) as a bounded adapter owned by `announcements/ee.rs`: the reviewed `/index/tzgg.htm` board, its `pb_sys_common` pagination selector and the canonical `/info/1062/` article contract stay metadata only, while exact literal/resolved `http://www.ee.buaa.edu.cn/` attribution and the deliberate HTTPS candidate are preserved. Certificate/SAN validation blocks that candidate, so `college-source ee root|notices`, listing and article dispatch validate their reviewed inputs and then fail closed with `unsupported` before any request; no EE bytes are asserted and no shared IAI or governed transport is engaged. Plain HTTP fallback, guessed routes and unverified content are excluded.

- Add `scripts/cargo-locked` for a single UID-wide Cargo process lock across worktrees, including formatter/test/package commands. Derive the lock from the passwd home and reject sibling-worktree target directories; native two-worktree contention and target-rejection smoke checks passed.
- A successful Cargo exit is not artifact proof: when native help/schema disagrees with the selected source, fresh worktree-owned artifacts are required.

- Add directory/root/list-bound Artificial Intelligence college announcements (`college=iai`, `category=tzgg`) from the root-declared `index/tzgg.htm` board. Preserve the directory's exact HTTP identity and deliberate HTTPS observation, source-ordered `listText` rows with `YYYY-MM-DD` dates, selected canonical `/info/1024/` articles and source-declared PDF/image viewer content as `embedded_document` without fabricated text. No reviewed later-page declaration exists, so a later `page` selector, unreviewed articles and URLs remain unavailable.
- Admit announcement/discovery HTML once before parsing; preserve admitted originals on board, ordinal, layout and undeclared-article errors without caching invalid MIME, UTF-8 or active-base sources. Add a credential-free public Rust workflow whose verification runs with loopback only; dependency/toolchain acquisition is separate and private CI remains inactive.
- Harden the shared official-directory producer's active identity text, ancestor-hidden flags, exact MIME/base admission and layout-failure retention. Read aviation listing rows through their own desktop `div.r > a` link and `div.title` heading, and bind article reads to the single desktop source form with its direct `div.title` heading and its own `发布时间：` date span; a missing or unparseable date stays null.
- Express the existing cache revalidation allow-list as one negated disjunction, preserving its status/attribution rules while satisfying the declared Rust toolchain's strict clippy gate.
- Keep the created local export file descriptor alive through hash verification and failure cleanup; pin the same inode lifetime in the replacement/symlink regression so inode reuse cannot misidentify a replacement as owned.
- Keep aviation listing dates bound to a row's own year plus exactly two month/day texts: a missing part or an extra month/day copy leaves the date null instead of borrowing a neighbouring value, and inclusive `since`/`until` filters drop undated entries.

- Update the directory-bound Automation-college adapter to the current root-declared `/xwdt/gggs/tzgg.htm` board (`college=dept3`, `category=tzgg`, page 1 only). Reuse the shared `nymain/notice-list` parser for five source-ordered rows, dotted dates and direct excerpts; admit only board-declared `/info/1093/` and `/info/1014/` originals, whose `art-main`/`v_news_content` layout is parsed with bounded paragraph/table extraction. Preserve the exact HTTP directory identity separately from HTTPS, retain external listing references without fetching them, and keep images/attachments degraded rather than reconstructed. The previous `/xwzx/xygg.htm`/1302 contract is historical only; no automatic page traversal, authentication or campus write is implied.
- Validate fresh SCSE PDF MIME before immutable byte equality, reusing the cached-output rule without copying the body or changing missing-MIME allowance, PDF framing, 304 handling, source-declared target namespace or shared governor. A real isolated loopback regression reproduces identical bytes with fresh HTML MIME incorrectly revalidated before the fix; afterward rejection preserves the whole retained body/header/fetch/revalidation facts, and a separate valid-MIME refresh succeeds. Fourteen affected consumers and a whole-equal cached 406,588-byte native read pass without campus requests. This local fix is unreviewed, not a publisher/security certificate or current remote 200/304 observation.
- Keep the SCSE document input boundary strict when adding optional Sepe selectors: explicit `null` can no longer disappear into an absent field. The real cached CLI reproduces acceptance 0 before the correction and rejects 2 afterward; an isolated non-null input regression passes without account I/O. Source-advertised binding and legacy fieldless PDF reads are retained.
- Add a bounded Sepe DOCX-labelled original read path to `announcements document`: explicit retained file ordinal, cache-only directory/root/list/article declarations, exact read-only JSP query shape, immutable bytes, fresh MIME/size admission before cache equality and ZIP-header/end framing. No arbitrary target, inferred ID, automatic traversal, Word-package certification, text extraction or safety scan. The first actual target is refused at MIME/nonempty admission and remains uncached; exact response MIME/body are unavailable, so no whitelist relaxation, retry or working-remote-original claim. Five Sepe, ten existing SCSE and one existing SPOC freshness case pass; the changed legacy SCSE dispatch reads its 406,588-byte cached PDF with no GET. Same governor/floors/history, no authentication/campus write/review/deployment claim.
- Interpret the real archived Materials HTTP root offline with explicit GB2312 admission, bounded non-executing helper binding and PHP-notice scoping. Preserve all seven source declarations, mixed-inline labels, anchor ordinals, literal href versus declared target, raw/derived hashes and unknown dates/publisher. Earlier two selected bindings are not the complete list; the complete original oracle matches retained native output. Share SCSE lexical rules without changing live routes/governor policy. Six new root cases and four affected viewer consumers pass; no GET, runtime navigation, complete-history, approval or deployment claim.
- Interpret one real archived Materials PHP notice through fully offline `announcements history`, explicit article/GB2312 admission, original-versus-derived byte hashes, source-ordered body text and separately retained unlabelled footer date. No invented paragraphs/grid, publication-date promotion, decoding fallback or live query route. The private whole-original oracle and six new edge cases pass; affected existing UTF-8 imports remain equal. Project the distinct 2004 root/notice captures without replacing the empty exact modern-board query or claiming complete history, source authenticity, independent approval or deployment. Add pinned compatible encoding dependency and complete redistribution notices; decoding itself issues no request.
- Add fully offline `announcements history` article imports through explicit `kind:"article"` for exact canonical Mse 1061/1058, H3i 1141 and Beijing 1014 source assertions; absent kind keeps existing listings. Reuse borrowed original header/body/table guards without a fake HTTP response or current-source attribution. Three retained current originals preserve all paragraphs, captions/rows/cells/spans, original byte hashes and unknown capture dates; this is compatibility, not historical archive observation or authenticity approval. Eight native refusals and 1,024/1,025 combined-block boundaries pass, as do 24 focused cases and whole current cache-output comparisons. No new GET/governor change, file/image download, complete-history or unreviewed-stack deployment claim.
- Preserve Beijing's three original flat tables as source-ordered 161-row/793-cell records and only its three declared span strings, alongside all 795 unchanged paragraphs and original header/retrieval facts. Existing paragraph text was already complete; this adds structure, not missing-text recovery. Reuse unchanged Mse/H3i extraction and its 1,024 combined paragraph/row budget; migrate the existing consumer boundary to 1,024/1,025 combined blocks. Four focused cases and actual cached whole-original comparison pass. Zero new GETs/governor changes; local unreviewed stack, not complete college/history/attachment coverage or deployment.
- Preserve H3i original flat-table captions/rows/cells, including source text outside paragraph wrappers, using the same bounded extraction/rendering as Mse. Actual cached original retains 181 paragraphs plus two tables/42 rows/84 cells, privately matching every original cell and unchanged header/retrieval facts; no invented paragraphs, cells, spans or grid/interleaving. Table-only text is readable; nested/unowned/overflow fails and images/attachments stay partial/unfetched. One red/green consumer regression and 12 focused affected cases pass; actual Mse 339-row/2,331-cell source comparison remains equal. Zero new GETs/governor changes; local unreviewed stack only, no complete history/all-college or deployment claim.
- Add exact-directory-bound Aerospace-college fixed source probing (`college-source ase root`), preserving its literal HTTP member and separate HTTPS selection without a host alias, upgrade or guessed notice route. The one actual governed invocation exits 7 without a completed response or retained original; retain shared network_failures 2 and reserved backoff, no retry/fallback. Real offline cache miss is not working root/notice metadata; notices/articles/history remain blocked, with independent review and external integration unavailable.
- Extend offline operator-asserted historical listing imports to the already observed IC, aviation student/public, Beijing, Shenyuan, H3i, Zfai and Iiif source contracts. Reuse all seven existing parsers without changing current listing logic; preserve source dates/order/relative links and distinguish aviation board labels. Admit only exact known listing stems, with H3i fixed-page-only, not roots/articles/unreviewed boards or live-fetch permission. Eight retained current originals yield 65 records equal to cache-only current output; archive-era identity and response headers remain unverified. No campus request, governor change, complete-history or deployment claim.
- Extend fully offline operator-asserted announcement history to reviewed Materials/Energy listing snapshots, preserving canonical HTTP/HTTPS source strings, relative links, ordered headings/excerpts/dotted dates and exact supplied-byte SHA-256. Reuse the existing listing and shared HTML admission instead of inventing a response, source contract or historical directory authority. Reject active base changes and nonlisting/foreign source assertions; keep missing dates unknown and capture/publication dates distinct. Historical layout/identity and archive headers remain unverified, not fetched or complete history; no campus request or governor mutation.
- Add exact-directory-bound Astronautics-college fixed root observation (`college-source sa root`) without inferring a notice route, HTTP upgrade or host alias. The actual first robots transport request failed before a root observation; retain the shared failure/backoff and explicit notice/original blocker instead of retrying or claiming working coverage. Offline cache misses and unsupported source modes remain fail-closed; no campus mutation or deployment claim.
- Add directory/root/list-bound Energy-college notices (`college=sepe`, `category=gggs`) with actual nine-row listing, three-row date selection and 55-paragraph original proof. Preserve the exact declared HTTP member and separate HTTPS observation; reuse the existing Mse listing/date and shared paragraph parsers. Retain source-declared sibling JSP file links within `art-main` as three unfetched hints, so the observed original remains `partial_text`. Share the existing SCSE active-file hint admission without changing its document scope. Undeclared originals, unadvertised pages and foreign/noncanonical URLs fail before transport; no guessed route, download, history completion, campus write or deployment claim.
- Require both separately declared literal and resolved directory roots instead of incorrectly requiring one string to equal both. Preserve existing exact pairs, hidden/ambiguous/nonliteral refusals and raw provenance without normalization or aliases. Add actual directory-bound Reliability-college root metadata (`college-source rse root`) through the same governor; two governed originals and cache reuse verified. The selected HTTPS root is 69-byte HTML with no notice-board declaration, so Rse notices/originals remain explicitly blocked—not guessed routes, a list/article adapter, protocol equivalence or complete coverage.
- Read source-ordered Materials-college flat table captions, rows and cells separately from article paragraphs, including cells without paragraph wrappers. Preserve original `th` header facts and only explicitly declared `rowspan`/`colspan` strings; never infer cells, expand spans or reconstruct a visual grid. Actual cache-only extraction privately matches all 339 rows/2,331 cells and reports `full_text` without changing original retrieval facts or sending another campus request. Ordinary table-only text is readable; empty/nontext bodies, nested/unowned layouts and overflow fail closed. Paragraphs plus table rows share the existing 1,024-block budget; images and attachment contents remain partial/unfetched. Earlier PR106 partial-table receipts retain their original-head scope.
- Exclude inactive directory groups, headings, member declarations and inline script/style/template/noscript label payloads from official college attribution. Reuse the existing active-text DOM walk in the common HTML module, preserving literal HTTP identities, explicit hidden-anchor records and every announcement caller's text behavior. Actual cached directory/Mse reads keep 50 entries and the same 6/3/1 source facts; no new campus request.
- Reject conflicting active source declarations for the same announcement page ordinal instead of choosing a destination by DOM order. Deduplicate identical destinations while retaining every source's existing pagination selector and URL admission. A synthetic regression reproduces the first-page selection before the fix; the corrected shared helper rejects the ambiguity without inferring or fetching a replacement page. No new campus observation, source alias, cache-mode or governor policy change.
- Preserve shared network-failure history when a cache re-load fails after the public-source request lease is acquired but before HTTP is sent. Reuse the existing no-request completion path instead of reporting success; keep the reserved request gap, cache error and durable completion. A real isolated loopback regression reproduces the erased failure streak before the fix, then proves zero extra request for the cache error and a second actual network failure's increased backoff afterward. No production-state migration/reset or governor policy, identity, latch, floor or retry change.
- Add exact-directory/root/list-bound Materials-college public notices (`college=mse`, `category=gggs`). Preserve the directory's literal/resolved HTTP member and explicitly separate HTTPS observation, not an alias, silent upgrade or protocol-equivalence claim. Retain direct source headings, unsorted order, dotted dates and paragraph excerpts under the existing 8-KiB paragraph bound; reject ambiguous dates and over-budget excerpts without truncation. Follow only scoped advertised ordinals and selected-page-declared canonical 1061/1058 originals. Preserve the original article heading/date/paragraphs, distinct from listing teasers; report nonparagraph table text, images and attachment contents as missing with `partial_text`. Keep table-only/empty-body refusal, shared governor and body limits unchanged; no full-table/all-college/history/attachment, campus-write or unmerged-stack deployment claim.
- Add exact-directory/root/list-bound 国际前沿交叉科学研究院 notices (`college=iiif`, `category=tzgg`), source-ordered visible headings, unambiguous ISO dates, scoped source-advertised ordinals and declared canonical `/info/1186/` article reads. Use the original direct `[发表时间]：` header and unique source body; preserve untranscribed images as `partial_text`, not invented full text, while pure-image/empty bodies retain the shared text refusal. Keep the same governor, private originals and body budgets; no linked-material/image download, OCR, complete history or unmerged-stack deployment claim.
- Keep Zfai dates unknown when its reviewed month-day or year slot is duplicated, rather than silently taking the first value and changing inclusive date-filter membership. A fresh stateless source check identified the concrete ambiguity; a synthetic consumer regression reproduced red and passed after the correction, without another campus observation or changing retained original facts.
- Add exact-directory/root/list-bound Sino-French Aviation information announcements (`college=zfai`, `category=xxgg1`): source-ordered titles and distinct excerpts, split month-day/year dates, source-advertised page ordinals and declared canonical articles with original-only header/body facts. Select the reviewed `pagebar` explicitly in the shared ordinal parser while preserving every legacy `pb_sys_common` caller. Keep originals private and the existing governor/body budgets unchanged; later-page live observations, full history and other-attachment retrieval remain incomplete.
- Add exact-directory/root/list-bound International Innovation recruitment announcements (`college=h3i`, `category=cpgg`), preserving the official literal `index.htm` root, source row order and split month-day/year dates. Read only declared canonical articles with original header-owned title/publication facts and unique table/body scope. Missing dates stay null; undeclared targets, later pages and ambiguous layouts fail closed. Actual original observation and cache-only text proof remain distinct; shared governor/body budgets and owner-controlled write boundaries are unchanged.
- Add exact-directory/root/list-bound Shenyuan college notices (`college=shenyuan`), canonical source-view rows, split day/year-month dates and selected canonical article reads. Preserve unfetched dynamic JSP links and distinct original/article headings; scope date/body extraction to the actual direct header and unique source body. Reuse the shared governor and existing body budgets; no hidden-member alias, guessed permalink, source-script execution, new campus write, all-college or history completion claim.
- Add exact-directory/root/list-bound Beijing college notices (`college=beijing`), source dot-date filters and canonical declared article reads. Parse the actual unique article/header/body structure and Chinese publication caption, retaining table-cell paragraphs without promoting sidebar headings or body dates. Keep source originals/personal text private, source discovery cache-first and selected-only refresh on the same governor; all-college/history/attachment coverage remains incomplete.
- Raise the shared text paragraph ceiling from 512 to 1,024 after a legitimate 795-paragraph table notice exceeded it; retain 2 MiB HTML and 8 KiB per-paragraph bounds. Synthetic 1,024/1,025 consumer proof fails before the change and passes afterward. No per-source exception, silent truncation or account-safety relaxation.
- Require one non-hidden directory member's exact literal and resolved root in shared IC/aviation admission; reject normalized aliases without a second source-specific convention.
- Bind IC article extraction to one source body container. Reject ambiguous bodies instead of combining responsive prose or guessing a desktop selector; preserve the retained policy's original paragraphs, attachments, heading/date and cache metadata.
- Add official-directory/root/list-bound aviation college notices (`college=aviation`): separate student/public boards, exact source day/month dates, date/title filters and declared own-site article paragraphs. Exclude duplicate responsive rows/prose and body dates from publication metadata; preserve unfetched external links and private originals. Reuse common college admission and explicitly scoped paragraph extraction without a new governor or account identity. Keep external-body, all-college/faculty/history and other-attachment coverage incomplete.
- Add source-bound `spoc script` metadata reads and explicit `spoc surface root|entry` selection. Retain one actual public app bundle in the private immutable cache with byte/hash/offline proof; keep entry discovery cache-first and selected-only refresh under the existing governor. Exclude foreign/inert/unreviewed declarations and validate fresh response MIME before immutable comparison, so identical bytes cannot conceal wrong MIME or alter retained revalidation facts. Never execute or publish script/configuration bytes. Authenticated SPOC/course/media contracts remain blocked.
- Add directory/root/list-bound integrated-circuit college notice reads (`college=ic`), source-advertised pagination and policy article heading/date/body parsing with metadata-only source discovery. Keep source discovery cache-first and selected refresh on the existing shared governor; fail closed on undeclared/foreign/untyped/base-changed sources. Preserve typed original HTML on layout drift for offline correction while still reporting an error. Shared attachment hints exclude inert context and script/style label text without dropping active image-only links. All-college/faculty/history/attachment download coverage remains incomplete.
- Record a governed exact 1997 homepage Memento replay with matching date/original attribution, independently verified immutable bytes and offline cache reuse, plus a bounded 1997 CDX date search. Retain unknown publication dates, null CDX resource hashes and incomplete-history scope; preserve earlier failed observations. No new remote permission, original-host fetch, nearest-capture fallback or account-safety change.
- Add explicit local-only governor boot-history plan/commit, bound to exact old state bytes and current boot. Preserve complete private history before atomic migration, carry full remaining waits with no elapsed-time credit, retain raised policy/latches/failure history, preserve saturated deadlines and disarm authentication. Unknown outcomes, corrupt/missing history and stale/altered previews remain fail-closed; no reset, automatic recovery, path override or campus request.
- Add source-bound `announcements document` retrieval for an explicitly declared computer-college original PDF, with exact original bytes/base64/SHA-256, distinct article/document provenance, immutable private caching and conditional document refresh. Never infer originals from previews, execute viewer scripts, follow foreign/query routes, or fetch other attachments implicitly. Framing checks do not claim document safety or publisher authentication.
- Add the independently observed computer-college notices source (`college=scse`), source-advertised pagination, English article dates and source-scoped HTTP history assertions. Exclude executable/fallback markup from article prose; report image/PDF previews and opaque JSP attachment links without inventing text, OCR or fetching those assets. This CMS contract does not apply to other college boards.
- Migrate the retired announcements source to `news.buaa.edu.cn`, with category/date/title filtering, explicitly advertised page selection, article paragraphs and attachment-link hints. Cache-first reads and conditional refresh retain the shared governor; no per-college crawl or attachment download is implied. Historical replay remains offline, operator-asserted and byte-bound, including paged listing sources and optional `asserted_by`.
- Make announcements offline-miss proof hermetic; the CLI cache test accepts a real cache hit or unavailable without reading mutable `HOME`, clearing caches or relying on unrelated cache entries.
- Add offline `credits school6` reference checks for the CS 2020 category thresholds and operator-attested English/cross-major/humanities witnesses. Stable course identities count once across attempts; witnesses do not add credit again; category deficits remain explicit even with 150 total credits. Source is a pinned community reference, not verified official policy, and graduation eligibility is never certified. Existing School-8 `credits calculate` is preserved.
- Bind CDX resume cursors to the exact query scope (url, from, to, limit) that minted them; cross-scope and never-issued cursors are rejected before a request. The cursor-scope registry evicts deterministically at its 256-entry cap so a full registry keeps recording new bindings. Loopback regressions cover same-scope continuation, cross-scope and unknown-cursor rejection, binding persistence across client instances, and cap eviction.
- Require an explicit operator provenance assertion for `announcements history` (base64 HTML plus `source_url` matching the official listing URL and an optional capture timestamp); the output echoes the assertion as `operator_asserted`, marks archive headers unverified, and binds the supplied bytes by SHA-256. Raw bytes alone can no longer be labelled as the official historical snapshot.
- Add the local `timed-input` command: exact decimal-second schedules, flushed NDJSON, explicit raw pipes, dry-run, whole-input validation and sanitized structured errors.
- Bind the `marks` structured diff to the baseline's normalized policy content, not only `policy.id`: a baseline saved under the same id with a changed band/formula is now rejected as `invalid_input` instead of re-scoring unchanged courses under a silently different scale.
- Report the normal SRun offline usage state as `online: false` (with `online_ip: null`) instead of folding a parseable non-ok `error` into `unavailable`; the machine schema already defined `online` as a plain boolean, and the pinned SRun reference treats `error == "ok"` as the online signal.
- Add machine-readable `capabilities` and `schema`; preserve all 74 reviewed catalog entries and the complete non-VPN acceptance scope without claiming pending services work.
- Add a Linux same-UID process-shared request governor with permanent lease locking, boot-time deadlines, conservative pacing, durable authentication permission, Retry-After, and fail-closed unknown outcomes.
- Reject malformed Retry-After HTTP-date year widths and use checked timestamp arithmetic to prevent profile-dependent overflow; preserve existing status-specific fallback behavior.
- Apply RFC 9110's 50-year cutoff to the full RFC 850 Retry-After timestamp, including century rollover, using one wall-clock sample for cutoff and deadline translation.
- Verify the initial offline process contention, crash/outcome persistence, independent background pacing, and CLI I/O classification before any campus transport was added.
- Add a public credential-free devcontainer recipe with digest-pinned official Rust/Node 22 images, checksum-verified OMP 18.2.6, non-root runtime and a shared private HOME volume. Full image build is explicitly unverified where no in-container builder is available.
- Add cache-first CDX lookup and exact Memento replay capture through the shared governor, with robots policy, conditional revalidation, immutable hashes, scoped missing history and explicit network opt-in. At that initial implementation checkpoint live archive availability was not verified; later bounded observations are recorded separately above.
- Include and validate internal CDX `urlkey` with resume-key queries to avoid the documented pagination-skip mode; keep the field private to the wire contract.
- Preserve compound HTTP cooldown/challenge/body-failure facts atomically, and validate provenance before any immutable cache commit. End-to-end loopback regressions reproduce both failure modes and pass after fixes.
- Add cache-first, create-new Fengrubei v1.0.3 release retrieval pinned by tag commit, size and SHA-256, with separately governed robots/redirect/asset requests.
- Preserve upstream LPPL provenance and explicit community-format/font caveats; never unpack, execute, compile, overwrite or relicense the downloaded archive.
- Add cache-first redacted gateway usage and fixed TLS login/logout flows with stdin-only credentials, exact typed intent and a separately armed one-shot authentication lease.
- Add the original governed SRun BX1 client with XEncode's pinned-reference `A + (B ^ C) + D` wrapping formula and synthetic known-answer vectors; exclude HTTP AC discovery, network probing, retries, credential files, raw response diagnostics and security-notice bypasses. Live campus compatibility remains unverified.
- Split gateway logout into immutable offline planning and exact typed online commit with private idempotency receipts; repeated successful plan hashes do not resend the mutation.
- Bind every gateway logout plan to a fresh operation ID, serialize same-account commits across processes, retain durable unknown-outcome barriers, and add typed offline-only operator review that never asserts remote disconnect or retries.
- Add operator-authorized, read-only local recording-catalog phrase search with query/catalog-bound cursors, nullable timing, and separate declared source/derived hashes. No remote media retrieval or rights verification is implied.
- Resolve bounded ancestry with explicit missing/cycle/resource-limit states; revisit shared ancestors when a shorter path provides more remaining depth. Real SQLite and CLI regressions cover the corrected behavior.
- Preserve the full signed 64-bit SQLite segment-rowid domain in recording search and keyset cursors; no ID value is reserved as the first-page sentinel.
- Add cache-first authoritative BUAA teaching/research organization directory lookup with fixed official egress, robots handling, conditional refresh and exact missing/non-HTTP/hidden source facts.
- Record a three-request governed official observation and a sanitized six-category, 50-entry evidence snapshot without committing raw HTML or claiming broader completeness.
- Distinguish attributed archived 4xx/5xx Memento responses from current Archive service failures before governor latch/cooldown policy; preserve valid error captures in the immutable cache.
- Reject GPA credit arithmetic overflow, unsupported graduation-credit majors and conflicting duplicate course identities; persist baselines atomically as `0600` files under validated owner-controlled directories.
