# OS-lab jump plan

`buaa os-lab plan` renders the historical helper protocol from the supplied asset, system user, destination, local port and repository. Its tunnel bytes are a local encoding of the destination. `plan_usable_as_is` is `false` because the pinned JumpServer name, `buaaos.studio`, last returned NXDOMAIN on 2026-11-16. `host_reachability.source` is `recorded_observation_not_probed`. The documented alternate route is the CAS-gated campus WebVPN. Its ability to carry this workflow is unverified.

`buaa os-lab validate` is offline and takes no flags. It reads one JSON object from stdin. Supply the same `host`, `target_ipv4`, `target_port` and `repository` as in the preview, plus these fields.

- `known_host` contains `host` (the destination IPv4 address), `port`, `key_type` and `fingerprint`. Obtain the host-key binding out of band. Supported key types are Ed25519, ECDSA P-256 and RSA (`ssh-rsa`). Use the OpenSSH `SHA256:` fingerprint format with canonical unpadded Base64.
- `peer_identity` contains the same four fields from the peer whose identity you want to compare. A missing binding or peer identity, a destination mismatch, or a malformed fingerprint prevents validation.
- `git` contains `operation` and `repository`. Allowed operation names are `ls-remote`, `clone` and `fetch`. The repository must exactly match the preview repository identifier. Command strings, options and extra fields are refused.
- `authorization_scope` contains the workflow step numbers you claim authorization for. Use distinct integers from 1 to 7. An empty array records no claims.

Inspect `reason` for the first refusal. When the supplied peer matches the pin and the Git intent passes its local checks, `inputs_validated` is `true` and `supplied_peer_matches_pin` is `true`. The recorded NXDOMAIN still sets `plan_usable_as_is` to `false`. `peer_verified` stays `false` because no SSH handshake occurs. Validation emits no connection instructions and performs no network or filesystem writes.

Validation and `buaa os-lab workflow` use the same seven-row decision table. `claimed` and `authorized` record the operator's declaration, identified by `authorization_source: caller_assertion`. Each row's `verified` stays `false`. Remote authorization, SSH authentication and access to the named repository remain unverified.
