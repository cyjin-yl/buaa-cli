//! Cross-process, fail-closed request scheduling. This module never sends requests.
//!
//! Every client for the same operating-system identity must use the same directory
//! and retain a [`RequestLease`] throughout the actual I/O. The default directory
//! comes from the effective user's passwd home, independent of HOME, XDG, and
//! the current worktree. State replacement never replaces the permanent lock.
//! Scheduling uses Linux CLOCK_BOOTTIME, including time spent suspended, with a
//! persisted boot ID. UTC changes cannot shorten accepted reservations. A reboot
//! or boot-ID mismatch fails closed, including explicit resume; offline operator
//! review is required rather than silently resetting potentially live cooldowns.
//! Cooperating same-user clients are assumed; the account owner or root can remove
//! state or bypass this library. Filesystem locking and fsync must
//! have local-filesystem semantics. No credential or account identifier is stored.
//!


use chrono::{Datelike, Timelike};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const MIN_INTERVAL_MS: u64 = 1_000;
pub(crate) const MIN_BACKGROUND_MS: u64 = 3_000;
const MISSING_RETRY_AFTER_MS: u64 = 30 * 60 * 1_000;
const MAX_STATE_BYTES: u64 = 16 * 1_024;
const LOCK_NAME: &str = "governor.lock";
const STATE_NAME: &str = "state.json";
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
/// Scheduling limits. Constructors reject values below the safety minimums.
/// A directory remembers the greatest limits ever requested; reopening it with
/// defaults cannot lower an existing policy.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    request_interval_ms: u64,
    background_interval_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            request_interval_ms: MIN_INTERVAL_MS,
            background_interval_ms: MIN_BACKGROUND_MS,
        }
    }
}

impl Limits {
    /// Raise the request and background gaps. Neither may go below the safety
    /// minimums (`MIN_INTERVAL_MS` and `MIN_BACKGROUND_MS`).
    pub fn new(request_interval: Duration, background_interval: Duration) -> Result<Self, String> {
        if request_interval < Duration::from_millis(MIN_INTERVAL_MS)
            || background_interval < Duration::from_millis(MIN_BACKGROUND_MS)
        {
            return Err("governor limits cannot be lower than the safety minimums".into());
        }
        let request_interval_ms = duration_ms(request_interval)?;
        let background_interval_ms = duration_ms(background_interval)?;
        Ok(Self {
            request_interval_ms,
            background_interval_ms,
        })
    }
}

/// All kinds share one global in-flight lock and request gap.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    Interactive,
    BackgroundPoll,
    Authentication,
}

/// An observed result, supplied by the caller after its request completes.
/// HTTP Retry-After accepts nonnegative seconds or an IMF-fixdate HTTP date.
/// Header values are parsed in memory and are never saved or included in errors.
#[derive(Clone, Copy, Debug)]
pub enum Outcome<'a> {
    Success,
    /// An independently confirmed account safety observation, not a claim that
    /// this request received a challenge or encountered a network failure.
    SafetyObserved,
    Http {
        status: u16,
        retry_after: Option<&'a str>,
        /// An independently observed application-level challenge.
        challenge: bool,
        /// Response headers arrived but the network body did not complete.
        network_failure: bool,
    },
    NetworkFailure,
    CredentialRejected,
    CaptchaRequired,
    AccountLocked,
}

/// Explicit acknowledgement that a human deliberately authorized resuming.
/// Do not manufacture this in a timer, retry loop, or automatic login flow.
#[derive(Clone, Copy, Debug)]
pub enum ResumeAuthorization {
    ExplicitUserRequest,
}

/// Credential-free scheduling information. Deadlines are Linux CLOCK_BOOTTIME
/// milliseconds, valid only within this boot; wait durations are a snapshot.
#[derive(Clone, Debug)]
pub struct Status {
    pub next_request_boottime_ms: u64,
    pub next_background_boottime_ms: u64,
    pub cooldown_until_boottime_ms: u64,
    pub request_wait: Duration,
    pub background_wait: Duration,
    pub cooldown_wait: Duration,
    pub request_interval: Duration,
    pub background_interval: Duration,
    pub authentication_armed: bool,
    pub safety_latched: bool,
    pub consecutive_network_failures: u32,
}

/// A directory-pinned governor. Existing state fails rather than waiting when
/// another process holds a lease. Only a fresh lock's creator waits to complete
/// first initialization. No timers or automatic request retries are provided.
pub struct Governor {
    directory: File,
    boot_id: String,
}

/// Exclusive request permission. Keep this value alive across the complete I/O,
/// then call [`RequestLease::finish`]. Dropping or crashing before finish leaves
/// a durable unfinished request that requires offline operator review.
/// Authentication permission is consumed before this value is returned.
#[must_use = "retain the lease throughout request I/O and record its outcome"]
pub struct RequestLease<'a> {
    governor: &'a Governor,
    _lock: GovernorLock,
    state: State,
    kind: RequestKind,
}

/// A request slot reserved while the current lease remains pending. The
/// caller may sleep for `request_wait` without releasing the account lock;
/// `cooldown_wait` means a durable server cooldown was observed and the
/// current attempt must stop instead of retrying.
pub(crate) struct FollowupReservation {
    pub(crate) request_wait: Duration,
    pub(crate) cooldown_wait: Duration,
}

/// A follow-up check was refused because the governor could not safely admit
/// it. This is never a network error.
#[derive(Debug)]
pub(crate) enum FollowupError {
    Governor(String),
}

impl From<String> for FollowupError {
    fn from(error: String) -> Self {
        Self::Governor(error)
    }
}

struct GovernorLock {
    file: File,
    owner_pid: u32,
}

impl GovernorLock {
    fn held(file: File) -> Self {
        Self {
            file,
            owner_pid: std::process::id(),
        }
    }
}

impl Drop for GovernorLock {
    fn drop(&mut self) {
        // Closing alone leaves flock held while an unrelated fork/exec child
        // still has a copy. Only the acquiring process may release our lock;
        // a fork child's destructor must not unlock its parent's live request.
        if std::process::id() == self.owner_pid {
            let _ = FileExt::unlock(&self.file);
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    boot_id: String,
    request_interval_ms: u64,
    background_interval_ms: u64,
    next_request_ms: u64,
    next_background_ms: u64,
    cooldown_until_ms: u64,
    last_observed_ms: u64,
    network_failures: u32,
    authentication_armed: bool,
    safety_latched: bool,
    pending: Option<RequestKind>,
}

/// A local-only preview. Its digest binds the exact retained state and new boot,
/// not an authorization to send requests or consume authentication permission.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct BootReviewPlan {
    schema_version: u32,
    #[serde(rename = "type")]
    kind: String,
    plan_hash: String,
    state_sha256: String,
    previous_boot_id: String,
    current_boot_id: String,
    request_interval_ms: u64,
    background_interval_ms: u64,
    request_wait_ms: u64,
    background_wait_ms: u64,
    cooldown_wait_ms: u64,
    safety_latched: bool,
    authentication_was_armed: bool,
    authentication_armed_after_commit: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BootReviewCommit {
    plan: BootReviewPlan,
    intent: String,
}

fn retained_wait(until: u64, last_observed: u64) -> u64 {
    // Saturation means an unrepresentable deadline, not elapsed time. Preserve
    // that fail-closed sentinel across every boot rather than subtracting it.
    if until == u64::MAX {
        u64::MAX
    } else {
        until.saturating_sub(last_observed)
    }
}

fn rebased_deadline(now: u64, wait: u64) -> Result<u64, String> {
    if wait == u64::MAX {
        Ok(u64::MAX)
    } else {
        deadline(now, wait)
    }
}

fn review_governor() -> Result<Governor, crate::net::Error> {
    let unavailable = || crate::net::Error::new("unavailable", "governor history is unavailable");
    let home = identity_home().map_err(|_| unavailable())?;
    let _home = open_directory(&home, false, false).map_err(|_| unavailable())?;
    Ok(Governor {
        // Unlike normal initialization, review never creates missing history.
        directory: open_directory(&home.join(".buaa-cli-governor"), false, true)
            .map_err(|_| unavailable())?,
        boot_id: current_boot_id().map_err(|_| unavailable())?,
    })
}

/// Inspect existing governor history without creating state, taking a request
/// lease, or performing network I/O. This snapshot is not request permission.
pub fn diagnostic_status() -> Value {
    match review_governor() {
        Ok(governor) => governor.diagnostic_snapshot(),
        Err(_) => diagnostic_result("history_unavailable", "inspect_local_history"),
    }
}

fn diagnostic_result(result: &str, next_action: &str) -> Value {
    json!({
        "schema_version": 1,
        "type": "governor_status",
        "result": result,
        "next_action": next_action,
        "network_performed": false,
        "state_changed": false,
        "request_permission": false
    })
}

/// Preview a deliberate, offline migration of known pre-reboot history.
/// Normal initialization/status/resume still reject mismatched boot identities.
pub fn boot_review_plan() -> Result<Value, crate::net::Error> {
    let governor = review_governor()?;
    let (lock, _) = governor
        .open_lock(false)
        .map_err(|_| boot_review_safety())?;
    let _lock = lock_exclusive(lock).map_err(|_| boot_review_busy())?;
    let (state, bytes) = governor.load_record().map_err(|_| boot_review_safety())?;
    let plan = governor.review_plan(&state, &bytes)?;
    serde_json::to_value(plan).map_err(|_| boot_review_safety())
}

/// Commit exactly the reviewed local plan. No HTTP client, automatic recovery,
/// elapsed-time credit, latch clearing, or authentication grant exists here.
pub fn boot_review_commit(input: &str) -> Result<Value, crate::net::Error> {
    if input.len() > MAX_STATE_BYTES as usize {
        return Err(crate::net::Error::new(
            "invalid_input",
            "boot review input exceeds its limit",
        ));
    }
    let commit: BootReviewCommit = serde_json::from_str(input)
        .map_err(|_| crate::net::Error::new("invalid_input", "invalid boot review input"))?;
    if commit.intent != format!("MIGRATE GOVERNOR BOOT {}", commit.plan.plan_hash) {
        return Err(crate::net::Error::new(
            "permission",
            "exact boot review intent is required",
        ));
    }
    review_governor()?.commit_review(commit)
}


/// Offline review of one unknown request outcome.
///
/// A process that dies inside an admitted request leaves `pending` set, and the
/// durable design then refuses every later request until an operator records
/// what actually happened. This preview/commit pair is that operator path: the
/// preview states the exact retained bytes, the commit requires an intent that
/// binds their hash and one explicitly chosen settlement. Nothing is inferred
/// from the clock, and the original bytes are preserved before the rewrite.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct OutcomeReviewPlan {
    schema_version: u32,
    #[serde(rename = "type")]
    kind: String,
    state_sha256: String,
    pending: String,
    safety_latched: bool,
    network_failures: u32,
    request_wait_ms: u64,
    cooldown_wait_ms: u64,
    instruction: String,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Settlement {
    /// The request completed successfully; clear the failure streak.
    Success,
    /// Local preflight refused the request: nothing was transmitted.
    NoRequestSent,
    /// The request was transmitted and the transport failed.
    NetworkFailure,
    /// The service answered with a credential rejection.
    CredentialRejected,
    /// The service answered with an interactive challenge.
    CaptchaRequired,
    /// The service directed a cooldown via Retry-After or an unlabeled 429.
    /// The value is a *relative* wait in milliseconds, applied from the
    /// state's own clock domain — never an absolute deadline, which would
    /// silently cross clock domains after a reboot.
    Cooldown { wait_ms: u64 },
    /// The request was answered but none of the listed effects applied
    /// (e.g. a fully consumed 404/500, a safety observation, or an account
    /// lock before death). State-identical to `no_request_sent`; recorded
    /// truthfully rather than mislabeled.
    RequestAnswered,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutcomeReviewCommit {
    plan: OutcomeReviewPlan,
    settlement: Settlement,
    intent: String,
}

fn outcome_review_plan(state: &State, bytes: &[u8], _now: u64) -> Result<OutcomeReviewPlan, crate::net::Error> {
    let pending = state.pending.ok_or_else(|| {
        crate::net::Error::new("conflict", "no request outcome is pending review")
    })?;
    Ok(OutcomeReviewPlan {
        schema_version: 1,
        kind: "governor_outcome_review_plan".into(),
        state_sha256: format!("{:x}", Sha256::digest(bytes)),
        pending: match pending {
            RequestKind::Authentication => "authentication".into(),
            _ => "request".into(),
        },
        safety_latched: state.safety_latched,
        network_failures: state.network_failures,
        // Anchor retained waits to the persisted observation timestamp, like
        // the boot review plan. Anchoring to `now` would let the plan drift
        // between preview and commit and permanently refuse a valid commit.
        request_wait_ms: retained_wait(state.next_request_ms, state.last_observed_ms),
        cooldown_wait_ms: retained_wait(state.cooldown_until_ms, state.last_observed_ms),
        instruction: "review the retained evidence, then commit with intent \"REVIEW GOVERNOR OUTCOME <state_sha256>\" and one explicit settlement".into(),
    })
}

pub fn review_outcome_plan() -> Result<Value, crate::net::Error> {
    let governor = review_governor()?;
    review_outcome_plan_at(&governor)
}

fn review_outcome_plan_at(governor: &Governor) -> Result<Value, crate::net::Error> {
    let (lock, _) = governor.open_lock(false).map_err(|_| boot_review_safety())?;
    let _lock = lock_exclusive(lock).map_err(|_| boot_review_busy())?;
    let (state, bytes) = governor.load_record().map_err(|_| boot_review_safety())?;
    serde_json::to_value(outcome_review_plan(&state, &bytes, 0)?)
        .map_err(|_| boot_review_safety())
}

pub fn review_outcome_commit(input: &str) -> Result<Value, crate::net::Error> {
    let governor = review_governor()?;
    review_outcome_commit_at(&governor, input)
}

fn review_outcome_commit_at(governor: &Governor, input: &str) -> Result<Value, crate::net::Error> {
    if input.len() > MAX_STATE_BYTES as usize {
        return Err(crate::net::Error::new("invalid_input", "outcome review input exceeds its limit"));
    }
    let commit: OutcomeReviewCommit = serde_json::from_str(input)
        .map_err(|_| crate::net::Error::new("invalid_input", "invalid outcome review input"))?;
    if commit.intent != format!("REVIEW GOVERNOR OUTCOME {}", commit.plan.state_sha256) {
        return Err(crate::net::Error::new("permission", "exact outcome review intent is required"));
    }
    let (lock, _) = governor.open_lock(false).map_err(|_| boot_review_safety())?;
    let _lock = lock_exclusive(lock).map_err(|_| boot_review_busy())?;
    let (mut state, bytes) = governor.load_record().map_err(|_| boot_review_safety())?;
    let expected = outcome_review_plan(&state, &bytes, 0)?;
    if expected != commit.plan {
        return Err(boot_review_busy());
    }
    governor.preserve_outcome_history(&expected.state_sha256, &bytes)?;
    // Keep one clock domain. When the pending state survived a reboot, its
    // deadlines live in the dead boot's BOOTTIME domain; injecting `now` (the
    // new boot's uptime) would cross clocks and corrupt every retained wait.
    // In the same boot `now` is correct; on a foreign boot the state's own
    // last_observed_ms is the only coherent reference — the later boot
    // review then rebases the preserved waits onto the live clock.
    let same_boot = state.boot_id == governor.boot_id;
    let clock = if same_boot {
        now_ms().map_err(|_| boot_review_safety())?
    } else {
        state.last_observed_ms
    };
    // Reserve the post-completion request gap every real finish performs.
    state.next_request_ms = state
        .next_request_ms
        .max(deadline(clock, state.request_interval_ms).map_err(|_| boot_review_safety())?);
    // A killed background poll also owes its background interval, matching
    // prepare_finish's BackgroundPoll branch.
    if state.pending == Some(RequestKind::BackgroundPoll) {
        state.next_background_ms = state
            .next_background_ms
            .max(deadline(clock, state.background_interval_ms).map_err(|_| boot_review_safety())?);
    }
    match commit.settlement {
        Settlement::Success => state.network_failures = 0,
        Settlement::NetworkFailure => {
            state.network_failures = state.network_failures.saturating_add(1).min(6);
            let base = (30_000_u64 << (state.network_failures - 1)).min(720_000);
            state.cooldown_until_ms = state
                .cooldown_until_ms
                .max(deadline(clock, base).map_err(|_| boot_review_safety())?);
        }
        Settlement::CredentialRejected | Settlement::CaptchaRequired => {}
        Settlement::NoRequestSent => {}
        Settlement::Cooldown { wait_ms } => {
            state.cooldown_until_ms = state
                .cooldown_until_ms
                .max(deadline(clock, wait_ms).map_err(|_| boot_review_safety())?);
        }
        Settlement::RequestAnswered => {}
    }
    state.pending = None;
    if same_boot {
        state.last_observed_ms = clock;
    }
    governor.save(&state, false).map_err(|_| {
        crate::net::Error::new(
            "unavailable",
            "governor outcome review persistence is indeterminate; inspect retained history before further action",
        )
    })?;
    Ok(json!({
        "schema_version": 1,
        "type": "governor_outcome_review",
        "result": "recorded",
        "settlement": commit.settlement,
        "state_sha256": expected.state_sha256,
        "history_preserved": true,
        "network_request_performed": false
    }))
}

fn boot_review_safety() -> crate::net::Error {
    crate::net::Error::new(
        "safety_latched",
        "governor history cannot be safely migrated",
    )
}

fn boot_review_busy() -> crate::net::Error {
    crate::net::Error::new(
        "conflict",
        "governor history is locked or the review plan is stale",
    )
}

pub fn boot_review_schema() -> Value {
    let hash = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    let milliseconds = json!({"type":"integer","minimum":0,"maximum":u64::MAX});
    let plan = json!({
        "type":"object","additionalProperties":false,
        "required":["schema_version","type","plan_hash","state_sha256","previous_boot_id","current_boot_id","request_interval_ms","background_interval_ms","request_wait_ms","background_wait_ms","cooldown_wait_ms","safety_latched","authentication_was_armed","authentication_armed_after_commit"],
        "properties":{
            "schema_version":{"const":1},"type":{"const":"governor_boot_review_plan"},
            "plan_hash":hash,"state_sha256":hash,
            "previous_boot_id":{"type":"string","format":"uuid"},
            "current_boot_id":{"type":"string","format":"uuid"},
            "request_interval_ms":{"type":"integer","minimum":MIN_INTERVAL_MS,"maximum":u64::MAX},
            "background_interval_ms":{"type":"integer","minimum":MIN_BACKGROUND_MS,"maximum":u64::MAX},
            "request_wait_ms":milliseconds,"background_wait_ms":milliseconds,"cooldown_wait_ms":milliseconds,
            "safety_latched":{"type":"boolean"},"authentication_was_armed":{"type":"boolean"},
            "authentication_armed_after_commit":{"const":false}
        }
    });
    json!({
        "commands":["status","boot-review-plan","boot-review-commit --offline","review-outcome-plan","review-outcome-commit --offline"],
        "status_stdout_schema":{
            "type":"object","additionalProperties":false,
            "required":["schema_version","type","result","next_action","network_performed","state_changed","request_permission"],
            "properties":{
                "schema_version":{"const":1},"type":{"const":"governor_status"},
                "result":{"enum":["history_unavailable","busy","unknown_outcome","boot_review_required","clock_unavailable","cooldown","request_gap","no_known_interactive_wait"]},
                "next_action":{"type":"string"},"network_performed":{"const":false},"state_changed":{"const":false},"request_permission":{"const":false},
                "boot_matches":{"type":"boolean"},
                "request_wait_ms":milliseconds,"background_wait_ms":milliseconds,"cooldown_wait_ms":milliseconds,
                "retained_request_wait_ms":milliseconds,"retained_background_wait_ms":milliseconds,"retained_cooldown_wait_ms":milliseconds
            }
        },
        "network_access":false,"max_input_bytes":MAX_STATE_BYTES,
        "plan_stdout_schema":plan,
        "outcome_review":{
            "commands":["review-outcome-plan","review-outcome-commit --offline"],
            "network_access":false,"max_input_bytes":MAX_STATE_BYTES,
            "plan_stdout_schema":{
                "type":"object","additionalProperties":false,
                "required":["schema_version","type","state_sha256","pending","safety_latched","network_failures","request_wait_ms","cooldown_wait_ms","instruction"],
                "properties":{
                    "schema_version":{"const":1},"type":{"const":"governor_outcome_review_plan"},
                    "state_sha256":hash,"pending":{"enum":["request","authentication"]},
                    "safety_latched":{"type":"boolean"},"network_failures":{"type":"integer","minimum":0,"maximum":6},
                    "request_wait_ms":milliseconds,"cooldown_wait_ms":milliseconds,
                    "instruction":{"type":"string"}
                }
            },
            "commit_stdin_schema":{
                "type":"object","additionalProperties":false,"required":["plan","settlement","intent"],
                "properties":{
                    "plan":{
                        "type":"object","additionalProperties":false,
                        "required":["schema_version","type","state_sha256","pending","safety_latched","network_failures","request_wait_ms","cooldown_wait_ms","instruction"],
                        "properties":{
                            "schema_version":{"const":1},"type":{"const":"governor_outcome_review_plan"},
                            "state_sha256":hash,"pending":{"enum":["request","authentication"]},
                            "safety_latched":{"type":"boolean"},"network_failures":{"type":"integer","minimum":0,"maximum":6},
                            "request_wait_ms":milliseconds,"cooldown_wait_ms":milliseconds,
                            "instruction":{"type":"string"}
                        }
                    },
                    "settlement":{"oneOf":[
                        {"const":"success"},{"const":"no_request_sent"},{"const":"network_failure"},
                        {"const":"credential_rejected"},{"const":"captcha_required"},{"const":"request_answered"},
                        {"type":"object","additionalProperties":false,"required":["cooldown"],
                         "properties":{"cooldown":{"type":"object","additionalProperties":false,"required":["wait_ms"],
                          "properties":{"wait_ms":{"type":"integer","minimum":0,"maximum":u64::MAX}}}}}
                    ]},
                    "intent":{"type":"string","pattern":"^REVIEW GOVERNOR OUTCOME [0-9a-f]{64}$"}
                }
            },
            "commit_stdout_schema":{
                "type":"object","additionalProperties":false,
                "required":["schema_version","type","result","settlement","state_sha256","history_preserved","network_request_performed"],
                "properties":{
                    "schema_version":{"const":1},"type":{"const":"governor_outcome_review"},
                    "result":{"const":"recorded"},
                    "settlement":{"oneOf":[
                        {"const":"success"},{"const":"no_request_sent"},{"const":"network_failure"},
                        {"const":"credential_rejected"},{"const":"captcha_required"},{"const":"request_answered"},
                        {"type":"object"}
                    ]},
                    "state_sha256":hash,"history_preserved":{"const":true},"network_request_performed":{"const":false}
                }
            },
            "semantics":"Exact retained-state SHA-256 and intent are rechecked under the permanent lock. Retained waits anchor to the persisted observation timestamp so the preview cannot drift against its own commit. Original bytes are preserved before atomic replacement. The operator records what actually happened; nothing is inferred from the clock."
        },
        "commit_stdin_schema":{
            "type":"object","additionalProperties":false,"required":["plan","intent"],
            "properties":{"plan":plan,"intent":{"type":"string","pattern":"^MIGRATE GOVERNOR BOOT [0-9a-f]{64}$"}}
        },
        "commit_stdout_schema":{
            "type":"object","additionalProperties":false,
            "required":["schema_version","type","plan_hash","state_before_sha256","history_preserved","network_access","requests_sent","authentication_armed","safety_latched","request_interval_ms","background_interval_ms","reserved_request_wait_ms","reserved_background_wait_ms","reserved_cooldown_wait_ms"],
            "properties":{
                "schema_version":{"const":1},"type":{"const":"governor_boot_review_receipt"},
                "plan_hash":hash,"state_before_sha256":hash,
                "history_preserved":{"const":true},"network_access":{"const":false},
                "requests_sent":{"const":0},"authentication_armed":{"const":false},
                "safety_latched":{"type":"boolean"},
                "request_interval_ms":{"type":"integer","minimum":MIN_INTERVAL_MS,"maximum":u64::MAX},
                "background_interval_ms":{"type":"integer","minimum":MIN_BACKGROUND_MS,"maximum":u64::MAX},
                "reserved_request_wait_ms":milliseconds,"reserved_background_wait_ms":milliseconds,
                "reserved_cooldown_wait_ms":milliseconds
            }
        },
        "semantics":"Exact plan and intent are rechecked under the permanent lock. Archive exact old state first; no elapsed-time credit; retain full waits, raised limits and latch; disarm authentication. Unknown outcomes and missing/corrupt history cannot migrate."
    })
}

impl State {
    fn initial(limits: Limits, now: u64, boot_id: String) -> Self {
        Self {
            version: 2,
            boot_id,
            request_interval_ms: limits.request_interval_ms,
            background_interval_ms: limits.background_interval_ms,
            next_request_ms: 0,
            next_background_ms: 0,
            cooldown_until_ms: 0,
            last_observed_ms: now,
            network_failures: 0,
            authentication_armed: false,
            safety_latched: false,
            pending: None,
        }
    }

    fn validate(&self) -> Result<(), String> {
        if self.version != 2
            || !valid_boot_id(&self.boot_id)
            || self.request_interval_ms < MIN_INTERVAL_MS
            || self.background_interval_ms < MIN_BACKGROUND_MS
            || self.network_failures > 6
            || self.last_observed_ms == 0
        {
            return Err("governor state is invalid; refusing requests".into());
        }
        Ok(())
    }

    fn observe(&mut self, now: u64) -> Result<(), String> {
        if now < self.last_observed_ms {
            return Err("monotonic clock moved backwards; refusing requests".into());
        }
        self.last_observed_ms = now;
        Ok(())
    }

    fn failure_backoff(&mut self, now: u64) -> Result<(), String> {
        self.network_failures = self.network_failures.saturating_add(1).min(6);
        let base = (30_000_u64 << (self.network_failures - 1)).min(720_000);
        // Scheduling jitter, not a security primitive. The monotonic observation
        // time, process identity, and sequence vary a bounded 30-second..15-minute
        // backoff without introducing any dependency on the UTC clock.
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let seed = now.rotate_left(17) ^ u64::from(std::process::id()) ^ sequence;
        let jitter = seed.wrapping_mul(0x9e3779b97f4a7c15) % (base / 4 + 1);
        self.cooldown_until_ms = self.cooldown_until_ms.max(deadline(now, base + jitter)?);
        Ok(())
    }

    fn ensure_outcome_known(&self) -> Result<(), String> {
        if self.pending.is_some() {
            // The process may have received 429, CAPTCHA, or rejection before
            // dying or failing to save. Never invent a short timeout/backoff.
            return Err("request outcome is unknown; offline operator review is required".into());
        }
        Ok(())
    }

    fn status(&self, now: u64) -> Status {
        Status {
            next_request_boottime_ms: self.next_request_ms,
            next_background_boottime_ms: self.next_background_ms,
            cooldown_until_boottime_ms: self.cooldown_until_ms,
            request_wait: Duration::from_millis(self.next_request_ms.saturating_sub(now)),
            background_wait: Duration::from_millis(self.next_background_ms.saturating_sub(now)),
            cooldown_wait: Duration::from_millis(self.cooldown_until_ms.saturating_sub(now)),
            request_interval: Duration::from_millis(self.request_interval_ms),
            background_interval: Duration::from_millis(self.background_interval_ms),
            authentication_armed: self.authentication_armed,
            safety_latched: self.safety_latched,
            consecutive_network_failures: self.network_failures,
        }
    }
}

impl Governor {
    /// Open `.buaa-cli-governor` beneath the effective user's passwd home.
    /// HOME/XDG overrides are ignored. The home must be absolute, owned by this
    /// user, not writable by others, and free of symlink path components.
    pub fn open() -> Result<Self, String> {
        Self::with_limits(Limits::default())
    }

    /// Open the production directory, raising (never lowering) its limits.
    pub fn with_limits(limits: Limits) -> Result<Self, String> {
        let home = identity_home()?;
        let _verified_home = open_directory(&home, false, false)?;
        Self::open_at(home.join(".buaa-cli-governor"), limits)
    }

    // Private: arbitrary directories must never become a production namespace
    // override. Unit-process regressions use this with isolated private fixtures.
    fn open_at(path: impl AsRef<Path>, limits: Limits) -> Result<Self, String> {
        let governor = Self {
            directory: open_directory(path.as_ref(), true, true)?,
            boot_id: current_boot_id()?,
        };
        let (lock, created) = governor.open_lock(true)?;
        governor.initialize(limits, lock, created)?;
        Ok(governor)
    }

    #[cfg(test)]
    pub(crate) fn isolated_for_test(path: &Path) -> Result<Self, String> {
        Self::open_at(path, Limits::default())
    }

    // Separate descriptor acquisition from initialization so the first-open
    // interleaving can be exercised with a real contending process.
    fn initialize(&self, limits: Limits, lock: File, created: bool) -> Result<(), String> {
        let _lock = if created {
            // A concurrent opener may win flock before the creator. It cannot
            // initialize state, so let it fail and release rather than abandon
            // our fresh lock with no state forever.
            FileExt::lock_exclusive(&lock).map_err(|_| "cannot initialize governor lock")?;
            GovernorLock::held(lock)
        } else {
            lock_exclusive(lock)?
        };
        let now = now_ms()?;
        if created {
            // A pre-existing state without its permanent lock is not a fresh
            // installation. Never silently reset its safety history.
            if child_exists(&self.directory, STATE_NAME)? {
                return Err("governor lock history is missing; refusing requests".into());
            }
            let state = State::initial(limits, now, self.boot_id.clone());
            self.save(&state, true)?;
        } else {
            let mut state = self.load()?;
            state.observe(now)?;
            state.ensure_outcome_known()?;
            let raised = state.request_interval_ms < limits.request_interval_ms
                || state.background_interval_ms < limits.background_interval_ms;
            if raised {
                state.request_interval_ms =
                    state.request_interval_ms.max(limits.request_interval_ms);
                state.background_interval_ms = state
                    .background_interval_ms
                    .max(limits.background_interval_ms);
                // Raising a policy cannot leave a shorter already-reserved gap.
                if state.next_request_ms != 0 {
                    state.next_request_ms = state
                        .next_request_ms
                        .max(deadline(now, state.request_interval_ms)?);
                }
                if state.next_background_ms != 0 {
                    state.next_background_ms = state
                        .next_background_ms
                        .max(deadline(now, state.background_interval_ms)?);
                }
            }
            if raised {
                self.save(&state, false)?;
            }
        }
        Ok(())
    }

    /// Obtain immediate permission, or return a sanitized denial. No sleeping or
    /// request retry occurs. A durable reservation precedes returning the lease.
    pub fn try_acquire(&self, kind: RequestKind) -> Result<RequestLease<'_>, String> {
        let (lock, _) = self.open_lock(false)?;
        let lock = lock_exclusive(lock)?;
        let mut state = self.load()?;
        let now = now_ms()?;
        state.observe(now)?;
        state.ensure_outcome_known()?;
        if now < state.cooldown_until_ms {
            return Err("account cooldown has not elapsed".into());
        }
        if now < state.next_request_ms {
            return Err("minimum request interval has not elapsed".into());
        }
        if kind == RequestKind::BackgroundPoll && now < state.next_background_ms {
            return Err("minimum background polling interval has not elapsed".into());
        }
        state.next_request_ms = deadline(now, state.request_interval_ms)?;
        if kind == RequestKind::BackgroundPoll {
            state.next_background_ms = deadline(now, state.background_interval_ms)?;
        }
        state.pending = Some(kind);
        self.save(&state, false)?;
        Ok(RequestLease {
            governor: self,
            _lock: lock,
            state,
            kind,
        })
    }

    /// Retained for API compatibility. The safety latch and the one-shot
    /// authentication gate were removed deliberately: authentication attempts
    /// no longer require arming, and no retained observation blocks a request.
    pub fn resume_authentication(&self, _authorization: ResumeAuthorization) -> Result<(), String> {
        let (lock, _) = self.open_lock(false)?;
        let _lock = lock_exclusive(lock)?;
        let mut state = self.load()?;
        let now = now_ms()?;
        state.observe(now)?;
        state.ensure_outcome_known()?;
        Ok(())
    }

    /// Read scheduling state under the process lock. Unknown outcomes deny even
    /// ordinary auth resume: neither a lost Retry-After nor state may be waived.
    pub fn status(&self) -> Result<Status, String> {
        let (lock, _) = self.open_lock(false)?;
        let _lock = lock_exclusive(lock)?;
        let mut state = self.load()?;
        let now = now_ms()?;
        state.observe(now)?;
        state.ensure_outcome_known()?;
        Ok(state.status(now))
    }

    fn open_lock(&self, allow_create: bool) -> Result<(File, bool), String> {
        validate_directory(&self.directory, true, true)?;
        let mut created = false;
        let file = if allow_create && !child_exists(&self.directory, STATE_NAME)? {
            match open_child(
                &self.directory,
                LOCK_NAME,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            ) {
                Ok(file) => {
                    created = true;
                    file
                }
                Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                    open_child(&self.directory, LOCK_NAME, libc::O_RDWR)
                        .map_err(|_| "cannot open governor lock".to_string())?
                }
                Err(_) => return Err("cannot create governor lock".into()),
            }
        } else {
            open_child(&self.directory, LOCK_NAME, libc::O_RDWR)
                .map_err(|_| "cannot open governor lock".to_string())?
        };
        validate_private_file(&file)?;
        if file
            .metadata()
            .map_err(|_| "cannot inspect governor lock")?
            .len()
            != 0
        {
            return Err("governor lock is invalid".into());
        }
        Ok((file, created))
    }

    fn diagnostic_snapshot(&self) -> Value {
        let (lock, _) = match self.open_lock(false) {
            Ok(lock) => lock,
            Err(_) => return diagnostic_result("history_unavailable", "inspect_local_history"),
        };
        let _guard = match lock_exclusive(lock) {
            Ok(guard) => guard,
            Err(error) if error == "another process holds the account request lease" => {
                return diagnostic_result("busy", "wait_for_existing_request");
            }
            Err(_) => return diagnostic_result("history_unavailable", "inspect_local_history"),
        };
        let (state, bytes) = match self.load_record() {
            Ok(record) => record,
            Err(_) => return diagnostic_result("history_unavailable", "inspect_local_history"),
        };
        let boot_matches = state.boot_id == self.boot_id;
        if state.pending.is_some() {
            let mut result = diagnostic_result("unknown_outcome", "investigate_pending_request");
            result["boot_matches"] = json!(boot_matches);
            return result;
        }
        if !boot_matches {
            // The ordinary review remains the only authority for a migration.
            // Report its retained waits, not elapsed time on the new boot.
            return match self.review_plan(&state, &bytes) {
                Ok(plan) => {
                    let mut result = diagnostic_result("boot_review_required", "buaa governor boot-review-plan");
                    result["boot_matches"] = json!(false);
                    result["retained_request_wait_ms"] = json!(plan.request_wait_ms);
                    result["retained_background_wait_ms"] = json!(plan.background_wait_ms);
                    result["retained_cooldown_wait_ms"] = json!(plan.cooldown_wait_ms);
                    result
                }
                Err(_) => diagnostic_result("history_unavailable", "inspect_local_history"),
            };
        }
        let now = match now_ms() {
            Ok(now) if now >= state.last_observed_ms => now,
            _ => return diagnostic_result("clock_unavailable", "inspect_local_clock"),
        };
        let request_wait = retained_wait(state.next_request_ms, now);
        let background_wait = retained_wait(state.next_background_ms, now);
        let cooldown_wait = retained_wait(state.cooldown_until_ms, now);
        let (status, action) = if cooldown_wait > 0 {
            ("cooldown", "wait_for_cooldown")
        } else if request_wait > 0 {
            ("request_gap", "wait_for_request_gap")
        } else {
            ("no_known_interactive_wait", "normal_governed_request")
        };
        let mut result = diagnostic_result(status, action);
        result["boot_matches"] = json!(true);
        result["request_wait_ms"] = json!(request_wait);
        result["background_wait_ms"] = json!(background_wait);
        result["cooldown_wait_ms"] = json!(cooldown_wait);
        result
    }

    fn load(&self) -> Result<State, String> {
        let (state, _) = self.load_record()?;
        if state.boot_id != self.boot_id {
            return Err("system boot changed; governor requires offline safety review".into());
        }
        Ok(state)
    }

    fn load_record(&self) -> Result<(State, Vec<u8>), String> {
        let file = open_child(&self.directory, STATE_NAME, libc::O_RDONLY)
            .map_err(|_| "cannot open governor state; refusing requests".to_string())?;
        validate_private_file(&file)?;
        let mut bytes = Vec::new();
        file.take(MAX_STATE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read governor state".to_string())?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err("governor state is invalid; refusing requests".into());
        }
        let state: State = serde_json::from_slice(&bytes)
            .map_err(|_| "governor state is invalid; refusing requests".to_string())?;
        state.validate()?;
        Ok((state, bytes))
    }

    fn review_plan(
        &self,
        state: &State,
        bytes: &[u8],
    ) -> Result<BootReviewPlan, crate::net::Error> {
        state.ensure_outcome_known().map_err(|_| {
            crate::net::Error::new(
                "unknown_outcome",
                "unfinished governor outcome requires separate offline investigation",
            )
        })?;
        if state.boot_id == self.boot_id {
            return Err(crate::net::Error::new(
                "conflict",
                "governor history already belongs to this boot",
            ));
        }
        let mut digest = Sha256::new();
        digest.update(b"buaa-governor-boot-review-v1\0");
        digest.update(self.boot_id.as_bytes());
        digest.update(bytes);
        Ok(BootReviewPlan {
            schema_version: 1,
            kind: "governor_boot_review_plan".into(),
            plan_hash: format!("{:x}", digest.finalize()),
            state_sha256: format!("{:x}", Sha256::digest(bytes)),
            previous_boot_id: state.boot_id.clone(),
            current_boot_id: self.boot_id.clone(),
            request_interval_ms: state.request_interval_ms,
            background_interval_ms: state.background_interval_ms,
            request_wait_ms: retained_wait(state.next_request_ms, state.last_observed_ms)
                .max(state.request_interval_ms),
            background_wait_ms: retained_wait(state.next_background_ms, state.last_observed_ms)
                .max(state.background_interval_ms),
            cooldown_wait_ms: retained_wait(state.cooldown_until_ms, state.last_observed_ms),
            safety_latched: state.safety_latched,
            authentication_was_armed: state.authentication_armed,
            authentication_armed_after_commit: false,
        })
    }


    fn preserve_outcome_history(&self, state_sha256: &str, bytes: &[u8]) -> Result<(), crate::net::Error> {
        let name = format!("outcome-review-{state_sha256}.json");
        let unavailable =
            || crate::net::Error::new("unavailable", "cannot durably preserve governor history");
        match open_child(&self.directory, &name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL) {
            Ok(mut file) => {
                validate_private_file(&file).map_err(|_| unavailable())?;
                file.write_all(bytes).map_err(|_| unavailable())?;
                file.sync_all().map_err(|_| unavailable())?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                // A crash between create and fsync can leave a truncated file.
                // Require the retained bytes to match exactly, never treat a
                // partial archive as preserved evidence.
                let existing = open_child(&self.directory, &name, libc::O_RDONLY)
                    .map_err(|_| unavailable())?;
                validate_private_file(&existing).map_err(|_| unavailable())?;
                let mut retained = Vec::new();
                std::io::Read::read_to_end(
                    &mut std::io::Read::take(&existing, MAX_STATE_BYTES + 1),
                    &mut retained,
                )
                    .map_err(|_| unavailable())?;
                if retained != bytes {
                    return Err(unavailable());
                }
            }
            Err(_) => return Err(unavailable()),
        }
        self.directory.sync_all().map_err(|_| unavailable())?;
        Ok(())
    }

    fn preserve_review_history(
        &self,
        plan_hash: &str,
        bytes: &[u8],
    ) -> Result<(), crate::net::Error> {
        let name = format!("boot-review-{plan_hash}.json");
        let unavailable =
            || crate::net::Error::new("unavailable", "cannot durably preserve governor history");
        match open_child(
            &self.directory,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        ) {
            Ok(mut file) => {
                validate_private_file(&file).map_err(|_| unavailable())?;
                file.write_all(bytes).map_err(|_| unavailable())?;
                file.sync_all().map_err(|_| unavailable())?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let mut file = open_child(&self.directory, &name, libc::O_RDONLY)
                    .map_err(|_| unavailable())?;
                validate_private_file(&file).map_err(|_| unavailable())?;
                let mut retained = Vec::new();
                (&mut file)
                    .take(MAX_STATE_BYTES + 1)
                    .read_to_end(&mut retained)
                    .map_err(|_| unavailable())?;
                // A crash before state replacement may leave an exact snapshot.
                // Reuse only those exact bytes; partial/changed history is never overwritten.
                if retained != bytes {
                    return Err(boot_review_safety());
                }
                file.sync_all().map_err(|_| unavailable())?;
            }
            Err(_) => return Err(unavailable()),
        }
        self.directory.sync_all().map_err(|_| unavailable())
    }

    fn commit_review(&self, commit: BootReviewCommit) -> Result<Value, crate::net::Error> {
        let (lock, _) = self.open_lock(false).map_err(|_| boot_review_safety())?;
        let _lock = lock_exclusive(lock).map_err(|_| boot_review_busy())?;
        let (mut state, bytes) = self.load_record().map_err(|_| boot_review_safety())?;
        let expected = self.review_plan(&state, &bytes)?;
        if expected != commit.plan {
            return Err(boot_review_busy());
        }
        let now = now_ms().map_err(|_| boot_review_safety())?;
        // Reserve the *full* old remaining delays from now. UTC, file mtime,
        // current uptime and time since reboot never reduce these waits.
        state.next_request_ms =
            rebased_deadline(now, expected.request_wait_ms).map_err(|_| boot_review_safety())?;
        state.next_background_ms =
            rebased_deadline(now, expected.background_wait_ms).map_err(|_| boot_review_safety())?;
        state.cooldown_until_ms =
            rebased_deadline(now, expected.cooldown_wait_ms).map_err(|_| boot_review_safety())?;
        state.last_observed_ms = now;
        state.boot_id = self.boot_id.clone();
        state.authentication_armed = false;
        self.preserve_review_history(&expected.plan_hash, &bytes)?;
        self.save(&state, false).map_err(|_| {
            crate::net::Error::new("unavailable", "governor migration persistence is indeterminate; inspect retained history before further action")
        })?;
        Ok(json!({
            "schema_version":1,"type":"governor_boot_review_receipt",
            "plan_hash":expected.plan_hash,"state_before_sha256":expected.state_sha256,
            "history_preserved":true,"network_access":false,"requests_sent":0,
            "authentication_armed":false,"safety_latched":state.safety_latched,
            "request_interval_ms":state.request_interval_ms,
            "background_interval_ms":state.background_interval_ms,
            "reserved_request_wait_ms":expected.request_wait_ms,
            "reserved_background_wait_ms":expected.background_wait_ms,
            "reserved_cooldown_wait_ms":expected.cooldown_wait_ms
        }))
    }

    fn save(&self, state: &State, initial: bool) -> Result<(), String> {
        state.validate()?;
        validate_directory(&self.directory, true, true)?;
        if !initial {
            let existing = open_child(&self.directory, STATE_NAME, libc::O_RDONLY)
                .map_err(|_| "cannot inspect governor state before saving".to_string())?;
            validate_private_file(&existing)?;
        }
        let (name, mut temporary) = create_temporary(&self.directory)?;
        let result = (|| {
            validate_private_file(&temporary)?;
            serde_json::to_writer(&mut temporary, state)
                .map_err(|_| "cannot encode governor state".to_string())?;
            temporary
                .write_all(b"\n")
                .map_err(|_| "cannot write governor state".to_string())?;
            temporary
                .sync_all()
                .map_err(|_| "cannot synchronize governor state".to_string())?;
            let target = CString::new(STATE_NAME).map_err(|_| "invalid internal state name")?;
            // SAFETY: valid open directory descriptors and live NUL-terminated names.
            if unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    self.directory.as_raw_fd(),
                    target.as_ptr(),
                )
            } != 0
            {
                return Err("cannot replace governor state".into());
            }
            self.directory
                .sync_all()
                .map_err(|_| "cannot synchronize governor directory".to_string())
        })();
        if result.is_err() {
            // SAFETY: this name is an exclusively-created temporary in our pinned directory.
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) };
        }
        result
    }
}

impl<'governor> RequestLease<'governor> {
    /// Run one request's synchronous send under the caller's lease. The closure
    /// may first perform a local preflight (such as a durable journal write);
    /// if that succeeds, it must perform one synchronous send and return on
    /// response headers or send error. A preflight failure must return without
    /// sending. The closure must not sleep, read the response body, or re-enter
    /// governor operations.
    pub(crate) fn start_request<T>(&mut self, start: impl FnOnce() -> T) -> Result<T, FollowupError> {
        if self.state.pending != Some(self.kind) {
            return Err(FollowupError::Governor("request lease is no longer pending".into()));
        }
        Ok(start())
    }

    /// Durably retain response status, Retry-After and challenge facts before
    /// any caller-owned cookie or body processing can fail. The request remains
    /// pending and the same lock stays held; the caller still must finish the
    /// lease after bounded body handling. This deliberately does not reserve a
    /// follow-up slot: pacing is reserved only after the prior body is fully
    /// consumed.
    pub(crate) fn observe_http(
        &mut self,
        status: u16,
        retry_after: Option<&str>,
        challenge: bool,
    ) -> Result<(), String> {
        self.observe_http_many(status, std::iter::once(retry_after), challenge)
    }

    /// Record one response's complete set of Retry-After fields. `None` is an
    /// undecodable or missing field; an empty iterator means no such header.
    /// For 429, any missing/invalid field retains the thirty-minute floor,
    /// even if another field is valid. Every valid deadline is retained too.
    pub(crate) fn observe_http_many<'a>(
        &mut self,
        status: u16,
        values: impl IntoIterator<Item = Option<&'a str>>,
        _challenge: bool,
    ) -> Result<(), String> {
        if !(100..=599).contains(&status) {
            return Err("invalid HTTP response status".into());
        }
        let now = now_ms()?;
        self.state.observe(now)?;
        if self.state.pending != Some(self.kind) {
            return Err("request lease is no longer pending".into());
        }
        let mut saw_field = false;
        let mut invalid_field = false;
        for value in values {
            saw_field = true;
            match value.and_then(|value| retry_after_deadline(value, now)) {
                Some(until) => {
                    self.state.cooldown_until_ms = self.state.cooldown_until_ms.max(until);
                }
                None => invalid_field = true,
            }
        }
        if status == 429 && (!saw_field || invalid_field) {
            self.state.cooldown_until_ms = self
                .state
                .cooldown_until_ms
                .max(deadline(now, MISSING_RETRY_AFTER_MS)?);
        }
        self.governor.save(&self.state, false)
    }

    /// Reserve the next request in this still-pending attempt. This updates
    /// the durable request floor while retaining the same lock and pending
    /// outcome, so callers never need to call `Governor::status` while an I/O
    /// lease is held. Any cooldown previously observed on this lease remains
    /// durable and causes the caller to stop instead of retrying.
    pub(crate) fn reserve_followup(&mut self) -> Result<FollowupReservation, FollowupError> {
        let now = now_ms()?;
        self.state.observe(now)?;
        if self.state.pending != Some(self.kind) {
            return Err(FollowupError::Governor("request lease is no longer pending".into()));
        }
        let cooldown_wait = self.state.cooldown_until_ms.saturating_sub(now);
        if cooldown_wait != 0 {
            self.governor.save(&self.state, false)?;
            return Ok(FollowupReservation {
                request_wait: Duration::ZERO,
                cooldown_wait: Duration::from_millis(cooldown_wait),
            });
        }
        let request_at = self
            .state
            .next_request_ms
            .max(deadline(now, self.state.request_interval_ms)?);
        self.state.next_request_ms = deadline(request_at, self.state.request_interval_ms)?;
        self.governor.save(&self.state, false)?;
        Ok(FollowupReservation {
            request_wait: Duration::from_millis(request_at.saturating_sub(now)),
            cooldown_wait: Duration::ZERO,
        })
    }

    /// Record the actual outcome durably, then release exclusivity. Even success
    /// reserves a full request gap after completion. An I/O failure or invalid
    /// outcome returns an error, leaving the unfinished crash reservation.
    pub fn finish(self, outcome: Outcome<'_>) -> Result<(), String> {
        self.finish_with_status_scope(outcome, false)
    }

    /// Release a lease when local preflight prevents the next request. Earlier
    /// observed hops may exist; preserve their cooldown/latch/failure state and
    /// retain the request gap without inventing a network or safety outcome.
    pub(crate) fn finish_without_request(mut self) -> Result<(), String> {
        self.prepare_finish()?;
        self.state.pending = None;
        self.governor.save(&self.state, false)
    }

    fn prepare_finish(&mut self) -> Result<u64, String> {
        let now = now_ms()?;
        self.state.observe(now)?;
        self.state.next_request_ms = self
            .state
            .next_request_ms
            .max(deadline(now, self.state.request_interval_ms)?);
        if self.kind == RequestKind::BackgroundPoll {
            self.state.next_background_ms = self
                .state
                .next_background_ms
                .max(deadline(now, self.state.background_interval_ms)?);
        }
        Ok(now)
    }


    /// Finish a response whose validated non-2xx status describes the archived
    /// resource, not the archive service. Challenge and body-failure facts remain
    /// independent; archived 401/403/429 and Retry-After do not affect account-wide
    /// safety or cooldown state. A challenge-free, body-complete attributed status
    /// is a successful network interaction and clears the consecutive
    /// network-failure streak.
    pub(crate) fn finish_attributed_archive_status(
        self,
        status: u16,
        challenge: bool,
        network_failure: bool,
    ) -> Result<(), String> {
        if !(400..=599).contains(&status) {
            return Err(
                "invalid attributed archive status; unfinished reservation retained".into(),
            );
        }
        self.finish_with_status_scope(
            Outcome::Http {
                status,
                retry_after: None,
                challenge,
                network_failure,
            },
            true,
        )
    }

    fn finish_with_status_scope(
        mut self,
        outcome: Outcome<'_>,
        archived_resource_status: bool,
    ) -> Result<(), String> {
        let now = self.prepare_finish()?;
        let success = match outcome {
            Outcome::Success => true,
            Outcome::SafetyObserved => {
                false
            }
            Outcome::Http {
                status,
                retry_after,
                challenge,
                network_failure,
            } => {
                if !(100..=599).contains(&status) {
                    return Err("invalid HTTP outcome; unfinished reservation retained".into());
                }
                if !archived_resource_status {
                    let retry_deadline =
                        retry_after.and_then(|value| retry_after_deadline(value, now));
                    if let Some(until) = retry_deadline {
                        self.state.cooldown_until_ms = self.state.cooldown_until_ms.max(until);
                    } else if status == 429 {
                        self.state.cooldown_until_ms = self
                            .state
                            .cooldown_until_ms
                            .max(deadline(now, MISSING_RETRY_AFTER_MS)?);
                    }
                }
                if network_failure {
                    self.state.failure_backoff(now)?;
                }
                ((200..=299).contains(&status)
                    || (archived_resource_status && (400..=599).contains(&status)))
                    && !challenge
                    && !network_failure
            }
            Outcome::NetworkFailure => {
                self.state.failure_backoff(now)?;
                false
            }
            Outcome::CredentialRejected | Outcome::CaptchaRequired | Outcome::AccountLocked => {
                false
            }
        };
        if success {
            self.state.network_failures = 0;
        }
        self.state.pending = None;
        self.governor.save(&self.state, false)
    }
}

fn duration_ms(value: Duration) -> Result<u64, String> {
    let millis = value.as_nanos().div_ceil(1_000_000);
    u64::try_from(millis).map_err(|_| "governor duration is too large".into())
}

fn now_ms() -> Result<u64, String> {
    let mut timestamp = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: clock_gettime writes one timespec to valid writable storage.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, timestamp.as_mut_ptr()) } != 0 {
        return Err("monotonic system clock is unavailable".into());
    }
    // SAFETY: a successful clock_gettime initialized the structure.
    let timestamp = unsafe { timestamp.assume_init() };
    let seconds = u64::try_from(timestamp.tv_sec).map_err(|_| "monotonic clock is invalid")?;
    let nanos = u64::try_from(timestamp.tv_nsec).map_err(|_| "monotonic clock is invalid")?;
    if nanos >= 1_000_000_000 {
        return Err("monotonic clock is invalid".into());
    }
    seconds
        .checked_mul(1_000)
        .and_then(|value| value.checked_add(nanos / 1_000_000))
        .ok_or_else(|| "monotonic clock is out of range".into())
}

fn current_boot_id() -> Result<String, String> {
    let mut bytes = String::new();
    File::open("/proc/sys/kernel/random/boot_id")
        .map_err(|_| "system boot identity is unavailable")?
        .take(64)
        .read_to_string(&mut bytes)
        .map_err(|_| "cannot read system boot identity")?;
    let value = bytes.trim_end_matches('\n');
    if !valid_boot_id(value) {
        return Err("system boot identity is invalid".into());
    }
    Ok(value.to_owned())
}

fn valid_boot_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn deadline(now: u64, delay: u64) -> Result<u64, String> {
    // One extra millisecond prevents truncation from admitting a request early.
    now.checked_add(delay)
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| "governor deadline is out of range".into())
}

fn lock_exclusive(file: File) -> Result<GovernorLock, String> {
    FileExt::try_lock_exclusive(&file).map_err(|error| -> String {
        if error.kind() == std::io::ErrorKind::WouldBlock {
            "another process holds the account request lease".into()
        } else {
            "cannot acquire governor lock".into()
        }
    })?;
    Ok(GovernorLock::held(file))
}

pub(crate) fn identity_home() -> Result<PathBuf, String> {
    // Resolve the effective identity, never a mutable HOME/XDG override. The
    // reentrant lookup keeps concurrent callers independent of libc globals.
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let mut buffer = vec![0_u8; 16 * 1_024];
    loop {
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: writable entry/buffer/result storage remains live throughout
        // the call; any returned strings are copied before buffer is released.
        let result = unsafe {
            libc::getpwuid_r(
                uid,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if result == libc::ERANGE && buffer.len() < 1_024 * 1_024 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if result != 0 || found.is_null() {
            return Err("cannot resolve the effective user's persistent home".into());
        }
        // SAFETY: successful getpwuid_r initialized entry and its buffer-backed strings.
        let entry = unsafe { entry.assume_init() };
        if entry.pw_uid != uid || entry.pw_dir.is_null() {
            return Err("effective user home is invalid".into());
        }
        // SAFETY: libc returned this NUL-terminated string within the live buffer.
        let home = unsafe { CStr::from_ptr(entry.pw_dir) };
        return Ok(PathBuf::from(OsStr::from_bytes(home.to_bytes())));
    }
}

pub(crate) fn open_directory(
    path: &Path,
    create_final: bool,
    private: bool,
) -> Result<File, String> {
    if !path.is_absolute() {
        return Err("governor directory must be absolute".into());
    }
    let components: Vec<_> = path.components().collect();
    if components
        .iter()
        .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err("governor directory contains unsupported components".into());
    }
    let root = CString::new("/").map_err(|_| "invalid internal directory name")?;
    // SAFETY: root is a live NUL-terminated path; successful descriptors are owned below.
    let fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err("cannot open governor directory root".into());
    }
    // SAFETY: successful open returned a new, exclusively owned descriptor.
    let mut directory = unsafe { File::from_raw_fd(fd) };
    for (index, component) in components.iter().enumerate().skip(1) {
        let Component::Normal(name) = component else {
            return Err("invalid governor directory component".into());
        };
        validate_directory(&directory, false, false)?;
        let last = index + 1 == components.len();
        let name = c_name(name)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        // SAFETY: directory descriptor and component name remain live.
        let mut child = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if child < 0
            && last
            && create_final
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
        {
            // SAFETY: mkdirat operates on a single component in the pinned directory.
            let result = unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o700) };
            if result != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                return Err("cannot create private governor directory".into());
            }
            if result == 0 {
                directory
                    .sync_all()
                    .map_err(|_| "cannot synchronize governor parent directory")?;
            }
            // SAFETY: directory descriptor and component name remain live.
            child = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        }
        if child < 0 {
            return Err("cannot securely open governor directory".into());
        }
        // SAFETY: successful openat returned a new descriptor owned by this File.
        directory = unsafe { File::from_raw_fd(child) };
    }
    validate_directory(&directory, true, private)?;
    Ok(directory)
}

fn validate_directory(file: &File, final_directory: bool, private: bool) -> Result<(), String> {
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect governor directory")?;
    // SAFETY: geteuid has no preconditions and does not allocate or retain pointers.
    let uid = unsafe { libc::geteuid() };
    let mode = metadata.mode() & 0o7777;
    let trusted_owner = metadata.uid() == uid || (!final_directory && metadata.uid() == 0);
    // A root-owned sticky ancestor (e.g. /tmp in isolated tests) cannot have an
    // existing user's child renamed by other users. Final state remains 0700.
    let sticky_root_ancestor = !final_directory && metadata.uid() == 0 && mode & 0o1000 != 0;
    if !metadata.is_dir()
        || !trusted_owner
        || (private && mode != 0o700)
        || (!private && mode & 0o022 != 0 && !sticky_root_ancestor)
    {
        return Err("governor directory ownership or permissions are unsafe".into());
    }
    Ok(())
}

pub(crate) fn validate_private_file(file: &File) -> Result<(), String> {
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect governor file")?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err("governor file ownership or permissions are unsafe".into());
    }
    Ok(())
}

fn c_name(name: &OsStr) -> Result<CString, String> {
    CString::new(name.as_bytes())
        .map_err(|_| "governor directory contains an invalid component".into())
}

pub(crate) fn open_child(directory: &File, name: &str, flags: i32) -> std::io::Result<File> {
    let name =
        CString::new(name).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // O_NONBLOCK prevents a substituted FIFO/device from hanging before its
    // type can be checked. O_NOFOLLOW rejects symlinks before any data is read.
    // SAFETY: live directory descriptor and single-component NUL-terminated name.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: successful openat returned an exclusively owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn child_exists(directory: &File, name: &str) -> Result<bool, String> {
    let name = CString::new(name).map_err(|_| "invalid internal state name")?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: stat points to writable storage; fstatat does not follow symlinks.
    let result = unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        Ok(true)
    } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
        Ok(false)
    } else {
        Err("cannot inspect governor state directory".into())
    }
}

pub(crate) fn create_temporary(directory: &File) -> Result<(CString, File), String> {
    for _ in 0..16 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = format!(".state-{}-{sequence}.tmp", std::process::id());
        match open_child(
            directory,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        ) {
            Ok(file) => {
                return Ok((
                    CString::new(name).map_err(|_| "invalid internal temporary name")?,
                    file,
                ));
            }
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => continue,
            Err(_) => return Err("cannot create temporary governor state".into()),
        }
    }
    Err("cannot reserve temporary governor state".into())
}

fn retry_after_deadline(header: &str, now: u64) -> Option<u64> {
    let value = header.trim_matches([' ', '\t']);
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        let seconds = value.parse::<u64>().unwrap_or(u64::MAX);
        return Some(
            now.saturating_add(seconds.saturating_mul(1_000))
                .saturating_add(1),
        );
    }
    let wall_now = SystemTime::now();
    retry_after_http_date_deadline(value, now, wall_now, now_ms())
}

fn retry_after_http_date_deadline(
    value: &str,
    now: u64,
    wall_now: SystemTime,
    monotonic_now: Result<u64, String>,
) -> Option<u64> {
    let unix_deadline = http_date_ms(value, wall_now)?;
    let wall = match wall_now.duration_since(UNIX_EPOCH) {
        Ok(value) => u64::try_from(value.as_millis()).unwrap_or(u64::MAX),
        Err(_) => return Some(u64::MAX),
    };
    let monotonic = match monotonic_now {
        Ok(value) => value.max(now),
        Err(_) => return Some(u64::MAX),
    };
    Some(
        monotonic
            .saturating_add(unix_deadline.saturating_sub(wall))
            .saturating_add(1),
    )
}

// HTTP-date is accepted in all three formats per RFC 9110 §5.6.7:
//   IMF-fixdate            Sun, 06 Nov 1994 08:49:37 GMT
//   obsolete RFC 850       Sunday, 06-Nov-94 08:49:37 GMT
//   ANSI C asctime         Sun Nov  6 08:49:37 1994
// Anything else is treated as absent; a 4xx/5xx then receives the thirty-minute floor.
fn http_date_ms(value: &str, reference_time: SystemTime) -> Option<u64> {
    if !value.is_ascii() {
        return None;
    }
    let reference = chrono::DateTime::<chrono::Utc>::from(reference_time);
    let reference_year = u64::try_from(reference.year()).ok()?;
    let reference_month = u64::from(reference.month0());
    let reference_day = u64::from(reference.day());
    let reference_hour = u64::from(reference.hour());
    let reference_minute = u64::from(reference.minute());
    let reference_second = u64::from(reference.second());
    fn number(value: &str) -> Option<u64> {
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| value.parse().ok())
            .flatten()
    }
    fn month_lengths(year: u64) -> [u64; 12] {
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ]
    }
    fn month_index(name: &str) -> Option<u64> {
        Some(match name {
            "Jan" => 0,
            "Feb" => 1,
            "Mar" => 2,
            "Apr" => 3,
            "May" => 4,
            "Jun" => 5,
            "Jul" => 6,
            "Aug" => 7,
            "Sep" => 8,
            "Oct" => 9,
            "Nov" => 10,
            "Dec" => 11,
            _ => return None,
        })
    }
    fn weekday_name(name: &str) -> bool {
        matches!(
            name,
            "Mon"
                | "Mon."
                | "Monday"
                | "Tue"
                | "Tues"
                | "Tuesday"
                | "Wed"
                | "Wed."
                | "Wednesday"
                | "Thu"
                | "Thur"
                | "Thurs"
                | "Thursday"
                | "Fri"
                | "Fri."
                | "Friday"
                | "Sat"
                | "Sat."
                | "Saturday"
                | "Sun"
                | "Sun."
                | "Sunday"
        )
    }
    // Split into lexical tokens; weekdays with optional trailing space where
    // the empty token comes from a double space (e.g. asctime).
    let tokens: Vec<&str> = value.split_whitespace().collect();
    // Formats after whitespace-splitting:
    //   IMF: ["Sun,", "06", "Nov", "1994", "08:49:37", "GMT"]   (6)
    //   850: ["Sunday,", "06-Nov-94", "08:49:37", "GMT"]        (4)
    //   asc: ["Sun", "Nov", "6", "08:49:37", "1994"]            (5)
    let (year, month, day, hour, minute, second) = match tokens.len() {
        4 if tokens[1].contains('-') => {
            // RFC 850: Weekday, 06-Nov-94 08:49:37 GMT
            if !weekday_name(tokens[0].trim_end_matches(',')) {
                return None;
            }
            let date = tokens[1];
            if date.len() != 9 || date.get(2..3) != Some("-") || date.get(6..7) != Some("-") {
                return None;
            }
            let day = number(&date[..2])?;
            let month = month_index(&date[3..6])?;
            let two_digit_year = number(&date[7..9])?;
            let mut year = (reference_year / 100)
                .checked_mul(100)?
                .checked_add(two_digit_year)?;
            let time = tokens[2];
            if time.len() != 8 || &time[2..3] != ":" || &time[5..6] != ":" || tokens[3] != "GMT" {
                return None;
            }
            let hour = number(&time[..2])?;
            let minute = number(&time[3..5])?;
            let second = number(&time[6..])?;
            let candidate = (year, month, day, hour, minute, second);
            let future_year = reference_year.checked_add(50)?;
            let past_year = reference_year.saturating_sub(50);
            let future_lengths = month_lengths(future_year);
            let past_lengths = month_lengths(past_year);
            let future_cutoff = (
                future_year,
                reference_month,
                reference_day.min(future_lengths[reference_month as usize]),
                reference_hour,
                reference_minute,
                reference_second,
            );
            let past_cutoff = (
                past_year,
                reference_month,
                reference_day.min(past_lengths[reference_month as usize]),
                reference_hour,
                reference_minute,
                reference_second,
            );
            if candidate > future_cutoff {
                year = year.checked_sub(100)?;
            } else if candidate < past_cutoff {
                year = year.checked_add(100)?;
            }
            (year, month, day, hour, minute, second)
        }
        6 if tokens[0].ends_with(',') => {
            // IMF-fixdate: Sun, 06 Nov 1994 08:49:37 GMT
            if !weekday_name(tokens[0].trim_end_matches(',')) || tokens[5] != "GMT" {
                return None;
            }
            if tokens[1].len() != 2 || tokens[3].len() != 4 {
                return None;
            }
            let day = number(tokens[1])?;
            let month = month_index(tokens[2])?;
            let year = number(tokens[3])?;
            let time = tokens[4];
            if time.len() != 8 || &time[2..3] != ":" || &time[5..6] != ":" {
                return None;
            }
            let hour = number(&time[..2])?;
            let minute = number(&time[3..5])?;
            let second = number(&time[6..])?;
            (year, month, day, hour, minute, second)
        }
        5 => {
            // asctime: Sun Nov  6 08:49:37 1994
            if !weekday_name(tokens[0]) {
                return None;
            }
            let month = month_index(tokens[1])?;
            if !(1..=2).contains(&tokens[2].len()) || tokens[4].len() != 4 {
                return None;
            }
            let day = number(tokens[2])?;
            let time = tokens[3];
            if time.len() != 8 || &time[2..3] != ":" || &time[5..6] != ":" {
                return None;
            }
            let hour = number(&time[..2])?;
            let minute = number(&time[3..5])?;
            let second = number(&time[6..])?;
            let year = number(tokens[4])?;
            (year, month, day, hour, minute, second)
        }
        _ => return None,
    };
    // GMT already validated per-format above; validate calendar bounds only.
    if year < 1601 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let month_days = month_lengths(year);
    if month >= 12 || day == 0 || day > month_days[month as usize] {
        return None;
    }
    if year < 1970 {
        return Some(0);
    }
    let preceding = year.checked_sub(1)?;
    let days = 365_u64
        .checked_mul(preceding)?
        .checked_add(preceding / 4)?
        .checked_sub(preceding / 100)?
        .checked_add(preceding / 400)?
        .checked_sub(719_162)?
        .checked_add(month_days[..month as usize].iter().sum::<u64>())?
        .checked_add(day)?
        .checked_sub(1)?;
    let seconds = days
        .checked_mul(24)?
        .checked_add(hour)?
        .checked_mul(60)?
        .checked_add(minute)?
        .checked_mul(60)?
        .checked_add(second)?;
    seconds.checked_mul(1_000)
}

#[cfg(test)]
mod tests {
    include!("../tests/governor_process.rs");
    governor_process_regressions!();

    use serde_json::json;

    fn old_boot_fixture() -> (Fixture, Governor) {
        let fixture = Fixture::new();
        let governor = fixture.open();
        let mut state = governor.load().unwrap();
        state.boot_id = if governor.boot_id == "00000000-0000-0000-0000-000000000000" {
            "11111111-1111-1111-1111-111111111111"
        } else {
            "00000000-0000-0000-0000-000000000000"
        }
        .into();
        state.last_observed_ms = 100_000;
        state.request_interval_ms = 60_000;
        state.background_interval_ms = 900_000;
        state.next_request_ms = state.last_observed_ms + 60_001;
        state.next_background_ms = state.last_observed_ms + 950_000;
        state.cooldown_until_ms = state.last_observed_ms + 2_500_000;
        state.network_failures = 3;
        state.authentication_armed = true;
        governor.save(&state, false).unwrap();
        (fixture, governor)
    }

    fn reviewed_commit(plan: super::BootReviewPlan) -> super::BootReviewCommit {
        let intent = format!("MIGRATE GOVERNOR BOOT {}", plan.plan_hash);
        super::BootReviewCommit { plan, intent }
    }

    fn expire_fixture_waits(governor: &Governor) {
        // Synthetic clock progression only. Keep permission/latch/failure state
        // untouched so active waits cannot mask the admission being exercised.
        let mut state = governor.load().unwrap();
        state.next_request_ms = 0;
        state.next_background_ms = 0;
        state.cooldown_until_ms = 0;
        governor.save(&state, false).unwrap();
    }

    #[test]
    fn diagnostic_snapshot_reports_boot_mismatch_without_modifying_history() {
        let (_fixture, governor) = old_boot_fixture();
        let (_, original) = governor.load_record().unwrap();
        let snapshot = governor.diagnostic_snapshot();
        assert_eq!(snapshot["result"], "boot_review_required");
        assert_eq!(snapshot["boot_matches"], false);
        assert_eq!(snapshot["retained_cooldown_wait_ms"], 2_500_000);
        assert_eq!(snapshot["state_changed"], false);
        assert_eq!(snapshot["request_permission"], false);
        assert_eq!(governor.load_record().unwrap().1, original);
    }

    #[test]
    fn diagnostic_snapshot_does_not_offer_boot_review_for_unknown_outcome() {
        let (_fixture, governor) = old_boot_fixture();
        let (mut state, _) = governor.load_record().unwrap();
        state.pending = Some(RequestKind::Interactive);
        governor.save(&state, false).unwrap();
        let (_, original) = governor.load_record().unwrap();
        let snapshot = governor.diagnostic_snapshot();
        assert_eq!(snapshot["result"], "unknown_outcome");
        assert_eq!(snapshot["boot_matches"], false);
        assert_eq!(snapshot["request_permission"], false);
        assert_eq!(governor.load_record().unwrap().1, original);
    }

    #[test]
    fn diagnostic_snapshot_reports_current_boot_and_existing_lease() {
        let fixture = Fixture::new();
        let governor = fixture.open();
        let (_, original) = governor.load_record().unwrap();
        let snapshot = governor.diagnostic_snapshot();
        assert_eq!(snapshot["boot_matches"], true);
        assert_eq!(snapshot["request_permission"], false);
        assert_eq!(governor.load_record().unwrap().1, original);
        let lease = governor.try_acquire(RequestKind::Interactive).unwrap();
        assert_eq!(governor.diagnostic_snapshot()["result"], "busy");
        lease.finish(Outcome::Success).unwrap();
    }

    #[test]
    fn boot_review_preserves_full_waits_original_history_and_disarms_authentication() {
        let (fixture, governor) = old_boot_fixture();
        assert!(Governor::open_at(fixture.state_dir(), Limits::default()).is_err());
        let (state, original) = governor.load_record().unwrap();
        let plan = governor.review_plan(&state, &original).unwrap();
        let history = fixture
            .state_dir()
            .join(format!("boot-review-{}.json", plan.plan_hash));
        let before = super::now_ms().unwrap();
        let receipt = governor.commit_review(reviewed_commit(plan)).unwrap();
        let after = governor.status().unwrap();
        assert!(after.next_request_boottime_ms >= before + 60_001);
        assert!(after.next_background_boottime_ms >= before + 950_000);
        assert!(after.cooldown_until_boottime_ms >= before + 2_500_000);
        assert_eq!(after.request_interval, Duration::from_millis(60_000));
        assert_eq!(after.background_interval, Duration::from_millis(900_000));
        assert!(!after.authentication_armed);
        assert_eq!(fs::read(history).unwrap(), original);
        assert_eq!(receipt["history_preserved"], true);
        assert!(governor.try_acquire(RequestKind::Interactive).is_err());
        expire_fixture_waits(&governor);
        // An authentication failure is also retained history: the streak the
        // next interactive failure lands on must include it.
        governor
            .try_acquire(RequestKind::Authentication)
            .unwrap()
            .finish(Outcome::NetworkFailure)
            .unwrap();
        expire_fixture_waits(&governor);
        // Retained failures must affect the next real scheduling outcome, not
        // merely be copied into an internal field or a success response.
        let before_failure = super::now_ms().unwrap();
        governor
            .try_acquire(RequestKind::Interactive)
            .unwrap()
            .finish(Outcome::NetworkFailure)
            .unwrap();
        assert!(governor.status().unwrap().cooldown_until_boottime_ms >= before_failure + 240_000);
    }

    #[test]
    fn boot_review_keeps_rejection_latched_and_refuses_unknown_outcomes() {
        let (_fixture, governor) = old_boot_fixture();
        let (mut state, _) = governor.load_record().unwrap();
        state.authentication_armed = false;
        state.safety_latched = true;
        governor.save(&state, false).unwrap();
        let (state, original) = governor.load_record().unwrap();
        let plan = governor.review_plan(&state, &original).unwrap();
        governor.commit_review(reviewed_commit(plan)).unwrap();
        assert!(governor.status().unwrap().safety_latched);
        expire_fixture_waits(&governor);
        // The durable field survives migration verbatim, but no latch gate
        // exists anymore: requests proceed once scheduled waits expire.
        assert!(governor.try_acquire(RequestKind::Interactive).is_ok());

        let (_pending_fixture, pending_governor) = old_boot_fixture();
        let (mut state, _) = pending_governor.load_record().unwrap();
        state.pending = Some(RequestKind::Interactive);
        pending_governor.save(&state, false).unwrap();
        let (state, original) = pending_governor.load_record().unwrap();
        assert_eq!(
            pending_governor
                .review_plan(&state, &original)
                .unwrap_err()
                .code,
            "unknown_outcome"
        );
        assert_eq!(pending_governor.load_record().unwrap().1, original);
    }

    #[test]
    fn boot_review_rejects_tampered_or_stale_preview_without_changing_history() {
        let (fixture, governor) = old_boot_fixture();
        let (state, original) = governor.load_record().unwrap();
        let mut plan = governor.review_plan(&state, &original).unwrap();
        let history = fixture
            .state_dir()
            .join(format!("boot-review-{}.json", plan.plan_hash));
        plan.cooldown_wait_ms = 0;
        assert_eq!(
            governor
                .commit_review(reviewed_commit(plan))
                .unwrap_err()
                .code,
            "conflict"
        );
        assert_eq!(governor.load_record().unwrap().1, original);
        assert!(!history.exists());

        let plan = governor.review_plan(&state, &original).unwrap();
        // Even semantically equivalent replacement bytes invalidate the exact preview.
        let mut replacement = original.clone();
        replacement.push(b'\n');
        fs::write(fixture.state_dir().join("state.json"), &replacement).unwrap();
        assert_eq!(
            governor
                .commit_review(reviewed_commit(plan))
                .unwrap_err()
                .code,
            "conflict"
        );
        assert_eq!(governor.load_record().unwrap().1, replacement);
        assert!(!history.exists());
    }

    #[test]
    fn boot_review_never_turns_saturated_cooldown_into_a_finite_deadline() {
        let (_fixture, governor) = old_boot_fixture();
        let (mut state, _) = governor.load_record().unwrap();
        state.cooldown_until_ms = u64::MAX;
        governor.save(&state, false).unwrap();
        let (state, original) = governor.load_record().unwrap();
        let plan = governor.review_plan(&state, &original).unwrap();
        governor.commit_review(reviewed_commit(plan)).unwrap();
        assert_eq!(
            governor.status().unwrap().cooldown_until_boottime_ms,
            u64::MAX
        );
        assert!(governor.try_acquire(RequestKind::Interactive).is_err());
    }

    #[test]
    fn boot_review_refuses_partial_retained_history_instead_of_overwriting_it() {
        let (fixture, governor) = old_boot_fixture();
        let (state, original) = governor.load_record().unwrap();
        let plan = governor.review_plan(&state, &original).unwrap();
        let name = format!("boot-review-{}.json", plan.plan_hash);
        let mut partial = super::open_child(
            &governor.directory,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )
        .unwrap();
        partial.write_all(b"{").unwrap();
        partial.sync_all().unwrap();
        assert_eq!(
            governor
                .commit_review(reviewed_commit(plan))
                .unwrap_err()
                .code,
            "safety_latched"
        );
        assert_eq!(fs::read(fixture.state_dir().join(name)).unwrap(), b"{");
        assert_eq!(governor.load_record().unwrap().1, original);
        assert!(Governor::open_at(fixture.state_dir(), Limits::default()).is_err());
    }

    #[test]
    fn boot_review_reuses_exact_crash_snapshot_but_completed_replay_cannot_rebase_again() {
        let (fixture, governor) = old_boot_fixture();
        let (state, original) = governor.load_record().unwrap();
        let first = governor.review_plan(&state, &original).unwrap();
        let repeat = governor.review_plan(&state, &original).unwrap();
        let history = fixture
            .state_dir()
            .join(format!("boot-review-{}.json", first.plan_hash));
        // Model a crash after snapshot synchronization but before state replacement.
        governor
            .preserve_review_history(&first.plan_hash, &original)
            .unwrap();
        governor.commit_review(reviewed_commit(first)).unwrap();
        let committed = governor.load_record().unwrap().1;
        assert_eq!(
            governor
                .commit_review(reviewed_commit(repeat))
                .unwrap_err()
                .code,
            "conflict"
        );
        assert_eq!(governor.load_record().unwrap().1, committed);
        assert_eq!(fs::read(history).unwrap(), original);
    }

    fn reference_time(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> std::time::SystemTime {
        let unix_ms = chrono::NaiveDate::from_ymd_opt(year, month, day)
            .unwrap()
            .and_hms_opt(hour, minute, second)
            .unwrap()
            .and_utc()
            .timestamp_millis();
        std::time::UNIX_EPOCH + std::time::Duration::from_millis(u64::try_from(unix_ms).unwrap())
    }

    #[test]
    fn http_date_requires_protocol_year_width_and_checked_conversion() {
        let reference = reference_time(2026, 9, 24, 5, 40, 0);
        for invalid in [
            "Sun, 06 Nov 999999999 08:49:37 GMT",
            "Sun, 06 Nov 99999 08:49:37 GMT",
            "Sun Nov  6 08:49:37 999999999",
            "Sun Nov  6 08:49:37 99999",
        ] {
            assert!(
                super::http_date_ms(invalid, reference).is_none(),
                "{invalid}"
            );
        }
        for valid in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 9999 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun Nov  6 08:49:37 9999",
            "Sunday, 06-Nov-94 08:49:37 GMT",
        ] {
            assert!(super::http_date_ms(valid, reference).is_some(), "{valid}");
        }
    }

    #[test]
    fn followup_reservation_keeps_configured_gap_and_retry_date_durable() {
        let fixture = Fixture::new();
        let limits =
            Limits::new(Duration::from_secs(60), Duration::from_secs(15 * 60)).expect("limits");
        let governor = Governor::open_at(fixture.state_dir(), limits).expect("governor");
        governor
            .resume_authentication(ResumeAuthorization::ExplicitUserRequest)
            .expect("resume");
        let mut lease = governor
            .try_acquire(RequestKind::Authentication)
            .expect("authentication lease");
        lease.state.next_request_ms = 0;
        let followup = lease.reserve_followup().expect("follow-up");
        assert!(followup.request_wait >= Duration::from_secs(60));
        lease
            .observe_http(503, Some("Sun, 06 Nov 2099 08:49:37 GMT"), false)
            .expect("date cooldown");
        lease
            .finish(Outcome::CredentialRejected)
            .expect("durable finish");
        let status = governor.status().expect("status");
        assert!(status.cooldown_wait > Duration::from_secs(60));
        assert!(!status.safety_latched);
    }

    #[test]
    fn observed_429_floor_survives_body_failure_finish() {
        let fixture = Fixture::new();
        let governor = fixture.open();
        governor
            .resume_authentication(ResumeAuthorization::ExplicitUserRequest)
            .expect("resume");
        let mut lease = governor
            .try_acquire(RequestKind::Authentication)
            .expect("authentication lease");
        let before_observation = super::now_ms().expect("clock");
        lease.observe_http(429, None, false).expect("observe");
        let observed_deadline = lease.state.cooldown_until_ms;
        assert!(observed_deadline >= before_observation + 30 * 60 * 1000);
        lease
            .finish(Outcome::NetworkFailure)
            .expect("finish after body failure");
        assert!(
            governor
                .status()
                .expect("status")
                .cooldown_until_boottime_ms
                >= observed_deadline
        );
    }

    #[test]
    fn observed_duplicate_retry_after_retains_longest_in_either_order() {
        for values in [
            [Some("0"), Some("1800")],
            [Some("1800"), Some("0")],
        ] {
            let fixture = Fixture::new();
            let governor = fixture.open();
            let mut lease = governor.try_acquire(RequestKind::Interactive).unwrap();
            let before = super::now_ms().unwrap();
            lease.observe_http_many(429, values, false).unwrap();
            let after = super::now_ms().unwrap();
            let observed = lease.state.cooldown_until_ms;
            assert!(observed >= before + 1_800_001);
            assert!(observed <= after + 1_800_001);
            assert_eq!(lease.state.pending, Some(RequestKind::Interactive));
            lease.finish(Outcome::Http {
                status: 429,
                retry_after: Some("0"),
                challenge: false,
                network_failure: true,
            }).unwrap();
            let state = governor.load().unwrap();
            assert!(state.cooldown_until_ms >= observed);
            assert_eq!(state.network_failures, 1);
            assert_eq!(state.pending, None);
        }
    }

    #[test]
    fn observed_429_any_invalid_or_missing_retry_after_keeps_default_floor() {
        let cases: &[&[Option<&str>]] = &[
            &[],
            &[None],
            &[Some("not-a-date")],
            &[Some("0"), None],
            &[None, Some("0")],
            &[Some("0"), Some("invalid")],
            &[Some("invalid"), Some("0")],
            &[Some("3600"), Some("invalid")],
        ];
        for values in cases {
            let fixture = Fixture::new();
            let governor = fixture.open();
            let mut lease = governor.try_acquire(RequestKind::Interactive).unwrap();
            let before = super::now_ms().unwrap();
            lease.observe_http_many(429, values.iter().copied(), false).unwrap();
            let floor = before + 1_800_001;
            assert!(lease.state.cooldown_until_ms >= floor);
            if values.contains(&Some("3600")) {
                assert!(lease.state.cooldown_until_ms >= before + 3_600_001);
            }
            assert_eq!(governor.load().unwrap().cooldown_until_ms, lease.state.cooldown_until_ms);
            lease.finish(Outcome::NetworkFailure).unwrap();
            assert!(governor.load().unwrap().cooldown_until_ms >= floor);
        }
    }

    #[test]
    fn observed_retry_after_zero_and_non_429_invalid_keep_existing_semantics() {
        for (status, values) in [
            (429, vec![Some("0")]),
            (429, vec![Some("0"), Some("0")]),
            (503, vec![Some("0"), None]),
        ] {
            let fixture = Fixture::new();
            let governor = fixture.open();
            let mut lease = governor.try_acquire(RequestKind::Interactive).unwrap();
            lease.observe_http_many(status, values, false).unwrap();
            let after = super::now_ms().unwrap();
            assert!(lease.state.cooldown_until_ms <= after + 1);
            lease.finish(Outcome::Http {
                status,
                retry_after: Some("0"),
                challenge: false,
                network_failure: false,
            }).unwrap();
            let after_finish = super::now_ms().unwrap();
            assert!(governor.load().unwrap().cooldown_until_ms <= after_finish + 1);
        }
    }

    #[test]
    fn observed_multiple_headers_keep_challenge_and_network_failure_distinct() {
        for (status, challenge) in [(401, false), (403, false), (200, true)] {
            let fixture = Fixture::new();
            let governor = fixture.open();
            let mut lease = governor.try_acquire(RequestKind::Interactive).unwrap();
            let before = super::now_ms().unwrap();
            lease.observe_http_many(status, [Some("0"), Some("15")], challenge).unwrap();
            let observed = lease.state.cooldown_until_ms;
            assert!(observed >= before + 15_001);
            lease.finish(Outcome::NetworkFailure).unwrap();
            let state = governor.load().unwrap();
            assert!(!state.safety_latched);
            assert!(state.cooldown_until_ms >= observed);
            assert_eq!(state.network_failures, 1);
            assert_eq!(state.pending, None);
        }
    }

    #[test]
    fn rfc850_years_use_the_full_reference_timestamp() {
        let reference_2026 = reference_time(2026, 9, 24, 5, 40, 0);
        for (rfc850, four_digit) in [
            (
                "Tuesday, 24-Sep-75 05:40:00 GMT",
                "Tue, 24 Sep 2075 05:40:00 GMT",
            ),
            (
                "Thursday, 24-Sep-76 05:40:00 GMT",
                "Thu, 24 Sep 2076 05:40:00 GMT",
            ),
            (
                "Saturday, 24-Sep-77 05:40:00 GMT",
                "Sat, 24 Sep 1977 05:40:00 GMT",
            ),
            (
                "Thursday, 31-Dec-76 23:59:59 GMT",
                "Fri, 31 Dec 1976 23:59:59 GMT",
            ),
        ] {
            assert_eq!(
                super::http_date_ms(rfc850, reference_2026),
                super::http_date_ms(four_digit, reference_2026),
                "{rfc850}"
            );
        }

        let reference_2099 = reference_time(2099, 6, 30, 12, 0, 0);
        assert_eq!(
            super::http_date_ms("Friday, 01-Jan-00 00:00:00 GMT", reference_2099),
            super::http_date_ms("Fri, 01 Jan 2100 00:00:00 GMT", reference_2099)
        );

        let ordinary_gap = 1_000_000;
        assert_eq!(
            super::retry_after_http_date_deadline(
                "Thursday, 31-Dec-76 23:59:59 GMT",
                ordinary_gap,
                reference_2026,
                Ok(ordinary_gap),
            ),
            Some(ordinary_gap + 1)
        );
    }

    #[test]
    fn outcome_review_plan_refuses_when_nothing_is_pending() {
        let fixture = Fixture::new();
        let governor = Governor::isolated_for_test(&fixture.state_dir()).unwrap();
        let error = super::review_outcome_plan_at(&governor).unwrap_err();
        assert_eq!(error.code, "conflict");
        assert_eq!(governor.load_record().unwrap().0.pending, None);
        assert!(
            !fs::read_dir(fixture.state_dir())
                .unwrap()
                .any(|entry| entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("outcome-review-"))
        );
    }

    #[test]
    fn outcome_review_commit_refuses_wrong_intent_without_changing_state() {
        let fixture = Fixture::new();
        let governor = Governor::isolated_for_test(&fixture.state_dir()).unwrap();
        let mut state = governor.load().unwrap();
        state.pending = Some(RequestKind::Interactive);
        governor.save(&state, false).unwrap();
        let (_, original) = governor.load_record().unwrap();
        let plan = super::review_outcome_plan_at(&governor).unwrap();
        for intent in [
            "REVIEW GOVERNOR OUTCOME 0000000000000000000000000000000000000000000000000000000000000000",
            "MIGRATE GOVERNOR BOOT 0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            let input = json!({
                "plan": plan,
                "settlement": "no_request_sent",
                "intent": intent,
            });
            let error = super::review_outcome_commit_at(&governor, &input.to_string())
                .unwrap_err();
            assert_eq!(error.code, "permission", "{input}");
            assert_eq!(governor.load_record().unwrap().1, original);
            assert!(
                !fs::read_dir(fixture.state_dir())
                    .unwrap()
                    .any(|entry| entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("outcome-review-"))
            );
        }
        assert_eq!(governor.load().unwrap().pending, Some(RequestKind::Interactive));
    }

    #[test]
    fn outcome_review_commit_records_settlement_and_preserves_pending_state() {
        let fixture = Fixture::new();
        let governor = Governor::isolated_for_test(&fixture.state_dir()).unwrap();
        let mut state = governor.load().unwrap();
        state.pending = Some(RequestKind::Interactive);
        governor.save(&state, false).unwrap();
        let (_, original) = governor.load_record().unwrap();
        let plan = super::review_outcome_plan_at(&governor).unwrap();
        let state_sha256 = plan["state_sha256"].as_str().unwrap().to_string();
        let input = json!({
            "plan": plan,
            "settlement": "no_request_sent",
            "intent": format!("REVIEW GOVERNOR OUTCOME {state_sha256}"),
        });
        let receipt = super::review_outcome_commit_at(&governor, &input.to_string()).unwrap();
        assert_eq!(receipt["type"], "governor_outcome_review");
        assert_eq!(receipt["result"], "recorded");
        assert_eq!(receipt["settlement"], "no_request_sent");
        assert_eq!(receipt["state_sha256"], state_sha256);
        assert_eq!(receipt["network_request_performed"], false);
        // The exact pre-review bytes are preserved before the rewrite.
        let history = fixture
            .state_dir()
            .join(format!("outcome-review-{state_sha256}.json"));
        assert_eq!(fs::read(&history).unwrap(), original);
        // The settlement clears pending; ordinary scheduling gates reopen.
        let settled = governor.load().unwrap();
        assert_eq!(settled.pending, None);
        assert_eq!(settled.network_failures, 0);
        assert!(governor.status().is_ok());
    }

    #[test]
    fn outcome_review_success_clears_failure_streak() {
        let fixture = Fixture::new();
        let governor = Governor::isolated_for_test(&fixture.state_dir()).unwrap();
        let mut state = governor.load().unwrap();
        state.pending = Some(RequestKind::Interactive);
        state.network_failures = 3;
        governor.save(&state, false).unwrap();
        let plan = super::review_outcome_plan_at(&governor).unwrap();
        let state_sha256 = plan["state_sha256"].as_str().unwrap().to_string();
        let input = json!({
            "plan": plan,
            "settlement": "success",
            "intent": format!("REVIEW GOVERNOR OUTCOME {state_sha256}"),
        });
        super::review_outcome_commit_at(&governor, &input.to_string()).unwrap();
        let settled = governor.load().unwrap();
        assert_eq!(settled.network_failures, 0);
        assert_eq!(settled.pending, None);
    }

    #[test]
    fn outcome_review_cooldown_records_server_deadline() {
        let fixture = Fixture::new();
        let governor = Governor::isolated_for_test(&fixture.state_dir()).unwrap();
        let mut state = governor.load().unwrap();
        state.pending = Some(RequestKind::Interactive);
        governor.save(&state, false).unwrap();
        let plan = super::review_outcome_plan_at(&governor).unwrap();
        let state_sha256 = plan["state_sha256"].as_str().unwrap().to_string();
        let base = governor.load().unwrap().last_observed_ms;
        let input = json!({
            "plan": plan,
            "settlement": {"cooldown": {"wait_ms": 9_999_999}},
            "intent": format!("REVIEW GOVERNOR OUTCOME {state_sha256}"),
        });
        super::review_outcome_commit_at(&governor, &input.to_string()).unwrap();
        let settled = governor.load().unwrap();
        // Relative wait applied from the state's clock domain; the commit's
        // own `now` is >= the pre-read `base`, so assert the deadline is at
        // least the full wait rather than an exact (racy) base.
        assert!(settled.cooldown_until_ms >= base + 9_999_999);
        assert_eq!(settled.pending, None);
    }

    #[test]
    fn outcome_review_cross_boot_preserves_state_clock_domain() {
        let fixture = Fixture::new();
        let governor = Governor::isolated_for_test(&fixture.state_dir()).unwrap();
        let mut state = governor.load().unwrap();
        // Simulate a pending state that survived a reboot: its deadlines and
        // last_observed live in the dead boot's clock domain (a large uptime).
        state.boot_id = "00000000-0000-0000-0000-000000000000".into();
        state.pending = Some(RequestKind::Interactive);
        state.last_observed_ms = 86_400_000; // 1 day of dead-boot uptime
        state.next_request_ms = 86_400_000 + 5_000;
        state.cooldown_until_ms = 86_400_000 + 60_000;
        governor.save(&state, false).unwrap();
        let plan = super::review_outcome_plan_at(&governor).unwrap();
        let state_sha256 = plan["state_sha256"].as_str().unwrap().to_string();
        let input = json!({
            "plan": plan,
            "settlement": {"cooldown": {"wait_ms": 30_000}},
            "intent": format!("REVIEW GOVERNOR OUTCOME {state_sha256}"),
        });
        super::review_outcome_commit_at(&governor, &input.to_string()).unwrap();
        // load() refuses a foreign boot_id; load_record() reads it verbatim.
        let settled = {
            let (state, _) = governor.load_record().unwrap();
            state
        };
        // last_observed stays in the dead-boot domain (not injected with the
        // new boot's small uptime); the relative cooldown advances from the
        // state's own last_observed, not from new-boot uptime or an absolute
        // guess the operator cannot express.
        assert_eq!(settled.last_observed_ms, 86_400_000);
        // max() keeps the larger of the retained 86_460_000 and the applied
        // relative wait (86_430_000): the retained deadline is preserved, not
        // collapsed, and never below the applied value.
        assert!(settled.cooldown_until_ms >= 86_460_000);
        assert!(settled.cooldown_until_ms >= 86_400_000 + 30_000);
    }
}
