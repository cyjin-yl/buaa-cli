# ihome appeal board: reads and frontend request previews

`buaa ihome list|detail --online` reads the appeal board with an explicit bearer
token or the separate one-shot `buaa ihome session --online` flow. The adapter
keeps the existing governor, credential-screening, cache and pagination rules;
it never refreshes or retries authentication automatically.

## Frontend endpoint previews

A 2026-12-09 Camoufox GET-only observation loaded the public SPA, stopped at
SSO without submitting credentials, and retained the app plus all 15 webpack
chunks. Seven business API GETs returned HTTP 401 and were not retried.
Static extraction recovered 62 non-authentication request configurations;
authentication/login, upload and telemetry endpoints are excluded.

`buaa ihome preview` reconstructs those requests offline:

```sh
printf '%s' '{"path":"/department","method":"GET","fields":[["limit",1000],["page",1]]}' \
  | buaa ihome preview
printf '%s' '{"path":"/appeal/123/appraise","method":"POST","fields":[["score",5]]}' \
  | buaa ihome preview
```

The schema publishes every endpoint under `ihome.preview.endpoints`. Dynamic
paths use one closed `{}` segment; GET `params` wrappers build query strings,
GET `none` wrappers keep the recovered path unchanged, JSON wrappers preserve
ordered scalar fields, and no-body wrappers refuse fields.
Fixed query keys cannot be supplied again, and `--online` is accepted only for
command consistency; it changes nothing and opens no transport.
The preview emits a fixed referrer, bearer/token placeholders, an exact body SHA-256,
`sent:false`, `network_requests_performed:false` and
`remote_postcondition:"unknown"`.

The recovered notice-annex route is also preview-only:

```sh
printf '%s' '{"path":"/notice/annex/download?","method":"GET","fields":[["id","9"]]}' \
  | buaa ihome preview
```

Its token is an output-only placeholder; no token is accepted as input and no
attachment is fetched. Authentication, login, upload and telemetry endpoints
are excluded. Account scope, remote acceptance, attachment rights and
postconditions remain unverified.
