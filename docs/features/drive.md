# AnyShare Drive

`buaa drive` accepts one JSON object on stdin. `buaa schema` publishes the Drive input union and receipt contracts.

| Operation | Available behavior |
| --- | --- |
| `login_challenge` | Reports whether retained login HTML contains the expected challenge fields. Values stay private. |
| `auth_url` | A supplied challenge receives `deployment_state_handoff_unconfirmed`, together with the observed browser entry path. The refusal leaves OAuth state unarmed. |
| `consume` | Checks the HTTPS callback authority and path, admits exactly one state and code with optional scope, and seals the code only if state matches the private binding. |
| `token` | Validates the declaration and refuses the exchange. |
| `list` | Parses an operator-supplied response or returns sanitized evidence and a fallback reason. Completeness applies to the retained response body. |
| `tree` | The client contains a bounded walk. Its listing request remains blocked pending the deployed attribute and pagination contracts. |
| `page` | Slices a supplied snapshot and binds a local cursor to the root, ordering, traversal mode and full snapshot. |
| `audit_pages` | Checks whether an operator-supplied cursor sequence reaches its declared terminal page. |
| `integrity` | Records or checks SHA-256 against supplied bytes and the declared document ID, revision and length. |
| `preview`, `commit` | Bind typed write intent to supplied observations and record a single local admission. The receipt reports `mutation_performed: false` and `remote_postcondition: unknown`. |

The client also has candidate request builders for library, quota, path, metadata and revision queries. Their source contracts are distinct from deployment verification. Live directory listing and tree traversal, upload, download, move, copy, rename and deletion remain unverified. No transfer or mutation request is implemented through these offline operations.

## Offline mutation admission

Create a `preview` with an `intent` and an `observation`. The observation has the destination parent revision and explicit `source` and `target` members. Each present object has a `docid`, `rev` and lowercase 64-character `sha256`. `null` declares absence. A source reference must match the source identity and revision in the intent. For an upload, the intent also includes the local byte length and digest. The digest returned in `preview.confirmation` binds every intent field, the parent revision, both object versions and their absence or presence. A legacy preview without an observation remains an intent inspection.

Submit `commit` with the same intent, a fresh observation of the same source and destination, `confirmation`, and `explicit: true`. Missing observation members are rejected. A different observation or intent cannot consume the original preview. The CLI compares supplied evidence, so the caller is responsible for obtaining fresh, correctly scoped observations and checking their bytes before submission.

An exclusive marker under the effective user's private `.buaa-cli-drive-admissions` directory records admission. One claimant can create the marker for the bound digest, including across processes. Replaying an unchanged preview returns `mutation_preview_already_consumed`. A synchronization failure reports `mutation_admission_durability_unknown` and leaves the marker in place. An online commit refuses before recording an admission. Future remote writes require a deployed idempotency mechanism, an authoritative state check and verification of the observed result.

## Cursor completeness

`audit_pages` consumes ordered records with `cursor`, `next_cursor`, `complete`, and `docids`. The first page starts with a null cursor. Each nonterminal page carries the next opaque cursor, and the following page must present it. The terminal page declares `complete: true` and has a null next cursor. Missing pages, repeated cursors, duplicate document IDs and pages after the terminal page produce a degraded result with `complete: false`, counts for the admitted prefix and a `fallback_reason`. The receipt omits cursors and document IDs. An audited chain proves only the declared boundaries and continuity of those retained pages. It supplies no independent evidence of remote inventory completeness.

## Deployment evidence and public references

- The retained campus observation established `/anyshare/oauth2/login` as the browser entry, `/oauth2/auth` and `/oauth2/signin` as intermediates, and `/anyshare/oauth2/login/callback` as the HTTPS return carrying code, scope and state. The callback returned HTTP 400. The old `/login/oauth` path returned HTTP 404. The evidence leaves open whether the deployment can carry a CLI-generated state through the browser exchange or provide a usable token.
- The pinned `dist_bhpan` and PanCLI successor sources declare `/api/efast/v1`, `POST /dir/list`, `/file/osdownload` and the `/file/osbeginupload` and `/file/osendupload` sequence. The listing declarations differ on `attr`, using strings and a Boolean respectively. Both parse `dirs` and `files` from a single reply and establish no remote cursor or terminal marker. The API base is a client declaration and remains unverified against the current deployment. [dist_bhpan listing and transfers](https://github.com/xdedss/dist_bhpan/blob/aaca4a891c4e450f0b6c1e3c299291a2cdc48129/pancli/utils/api_manager.py#L274-L475) · [PanCLI successor API](https://github.com/Fucov/Pansh/blob/a17516ff8c058bc5682727d45845d6820f426a66/src/pansh/api.py#L246-L388)
- Both client sources use collision value `1` by default, `2` for rename and `3` for overwrite on move and copy. Another AnyShare client labels `1` as rename and `0` as forbid. The local intent checks bind the caller's choice and reject a server-selected rename, and no collision mapping is admitted for the live server. [Alternative collision enumeration](https://github.com/isHarryh/AnyShare-Unofficial/blob/c1b6e265ea82d227c233272d49832825b28bd5ad/anyshare_unofficial/types/enums.py#L34-L39)
