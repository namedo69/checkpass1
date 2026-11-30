# Master-controlled auth proxy (live for new claims)

## Authoritative live status (2026-11-30)

This section supersedes the historical deployment observations below.

- User-authorized push of `c9799f19d6bc6029b25636af375971c879d937fc` to Git
  `main` triggered Render auto-deploy. Heartbeats verified **all 42 workers** at
  `uplv-satellite-0.6.21-auth-proxy-staged`, capacity 4 and proxy protocol 1.
  The version suffix is historical: proxy is now enabled on the master.
  No Render API credential was needed. Do not redeploy merely to verify status.
- Narrow patches to the customized VPS `master_server.py` and
  `uplv_coordinator.py` were activated at Unix time `1796051129.3355544`.
  Master-only maintenance took **2.593 seconds**; CheckPass/VVIP PIDs and sibling
  unit bytes were preserved. Frozen application DB state was unchanged, including
  37 terminal task statuses. No manual job, lease, deadline or cooldown resets.
- **New claims require proxy for login/token acquisition only.** Claims already
  issued before activation remain direct and finish normally. Do not revoke them
  or retroactively change their flags. Game connections remain direct.
- Both saved keys remain master-only in private 0700/0600 storage. The active
  environment is `~/.local/state/checkpass-auth-proxy/master-auth-proxy.env`,
  referenced by `checkpass-master.service.d/90-uplv-auth-proxy.conf`.
  Preserve `auth-proxy-state.json`, including permits and tombstones.
  **Never run standalone prepare/reconcile/rotation writers against live state.**
- Worker HTTPS acquire/release and durable permit release are exercised live;
  anonymous acquire remains rejected. An initial observation recorded 6 active
  and 14 released permits; a subsequent observation recorded 42 releases.
- Authenticated read-only worker logs confirmed proxy-required rooms with
  `[AUTH_OK]`. A stricter observation correlated `[AUTH_PROXY]` followed by
  `[AUTH_OK]` for the same room/slot. This proves live proxied token acquisition,
  not game progression. No corresponding game-level increase is yet verified.
- Worker logs also recorded HTTP429; both keys retained upstream cooldowns.
  Queueing during those waits is intentional. Never rotate or erase waits to
  clear denial. Zero master log rows alone did not mean no auth occurred:
  direct authenticated `/api/logs` returned the evidence.
- Latest isolated validation: **400 tests**, 2 POSIX skips on Windows, runtime
  integrity check passes. Customized Linux master candidate: **40 tests** pass.
  The explicit current-not-found `40001050` path now also clears an expired
  saved route before durably scheduling reallocation after the provider gap;
  live helper includes this regression-tested fix.

Activation backup:
`/home/sp1s/uplv-auth-proxy-activation-backup-20261130_220521`.
Receipts in `/home/sp1s/uplv-auth-proxy-stage-20261130/`:
`worker-rollout-receipt.json`, `activation-receipt.json`.

### Provider behavior verified before activation

- The truthful `CheckPass-UpLv/0.6.21` User-Agent and JSON Accept header resolved
  the observed API403/1010 from the VPS. No browser impersonation, alternate
  provider origin, disabled certificate checks or restriction bypass was used.
- Official POST get-current/get-new allocated both password SOCKS5 routes.
  Independent TLS-verified HTTPS egress checks succeeded for both, with changed
  egress observed across scheduled rotation. These preflight checks are not
  evidence of production game progression or automatic post-activation rotation.
- Provider get-new can return a transitional/unreachable endpoint. Withhold
  permits until get-current reconciliation at least 3seconds later. Seconds,
  milliseconds and ISO timestamps, later-of-ttc/nextRequestAt and HTTP429/503
  Retry-After are handled conservatively and persisted across restart.

## Historical deployment record (superseded, not current instructions)

## Historical key-entry deployment (2026-11-30, before activation)

The HTTPS `/admin/uplv` form and GET/POST `/api/admin/uplv/auth-proxy` routing
are now installed. Only eight routing lines were added to the freshly captured
customized master, along with `uplv_proxy_admin.py`. The coordinator, account
pool, existing customized HTML and workers were not replaced.

- Explicitly authorized master-only maintenance took 3.13 seconds. At the final
  preflight there were no open UpLv jobs or owned rooms; maintenance did not STOP
  jobs or force them idle. The earlier 168-room observation is historical.
- CheckPass/VVIP PIDs stayed unchanged. Their `Requires` relationships were
  temporarily isolated and unit bytes restored exactly after master recovered.
- 24,514 historical terminal task statuses and the stopped job were preserved;
  the installer issued no application database writes or deadline/lease resets.
- All 14 admin/setup tests passed on Linux. Offline dispatch checks against the
  installed handler cover GET and POST with mocked admin authorization/storage.
  No production admin session was created or impersonated; an authenticated
  browser save with real keys remains untested.
- External verified HTTPS serves the form (200) and rejects anonymous API access
  (403). Redacted storage status reports zero keys, `can_save: true`, no broker
  state and proxy disabled. No fake keys, provider calls or production test jobs.
- All 42 workers remain fresh, version `0.6.20-fixed-web10`, capacity 4.
- Backup: `/home/sp1s/uplv-admin-api-backup-20261130_141851`.
  Receipt: `/home/sp1s/uplv-admin-api-only-20261130/maintenance-receipt.json`.

Log in as admin, hard-refresh `/admin/uplv`, and use **Lưu key trên master**.
Saving does not enable proxy. The full master broker compatibility patch and
worker rollout below are still staged, not deployed.

### Activation attempt: provider access blocked

The subsequent activation request confirmed **two keys are now provisioned**
in the private master file. Do not ask for them again or copy them into logs.
Official POST `get-current` from the master returns HTTP 403 with a non-JSON
response for both keys. Separate **no-key** GET probes to the official
`/v3/api-docs/public` and `/api/public/my/ip` endpoints also return HTTP 403,
`text/plain`, with error 1010. This establishes an API-access blocker from the
VPS, not evidence that either key is invalid. No `get-new` call, request disguise,
alternate-origin workaround, provider restriction bypass or proxy activation
was attempted. Resolve authorized API access with KiotProxy before enabling.

During this attempt a new open job had 143 owned rooms; all 42 workers remained
`0.6.20-fixed-web10`. No active rooms were revoked and no rollout was triggered.
The fresh narrow master compatibility candidate preserves the already-live
admin routing/HTML and passes 24 Linux broker/provider/coordinator tests.
The complete isolated release still passes 382 tests (two POSIX skips on
Windows) plus its offline runtime check. These are not live proxy/rotation or
game-progression proof. The candidate remains staged while provider access is
blocked and active work must be drained safely for worker adoption.

## Configuration and rollout rules

1. Provider confirmed by the user: **https://app.kiotproxy.com/dashboards**.
   Use only the official kiotproxy.com API below; never send keys to lookalikes.
2. Existing **https://check.sp1s.shop** passes external TLS verification through
   the web health check, but normal Python clients from the VPS and development
   machine receive **Cloudflare 403 / error 1010**, including on health. This is
   a blocker for the current Cloudflare path, not proof that Cloudflare settings
   must change. A read-only direct-origin TLS probe to 160.236.192.49:443 using
   check.sp1s.shop for SNI/Host and normal CA/hostname verification succeeds:
   health 200 master JSON, anonymous proxy API 401 JSON. No firewall, DNS or
   Cloudflare settings were changed. A narrowly scoped worker connection route
   can use this existing HTTPS origin without a global DNS/socket override;
    authenticated origin access from VPS and development is verified; deployed
    workers have now exercised authenticated acquire/release through this route.
   Do not disguise clients or disable certificate verification. Legacy HTTP is
   rejected for proxy credential delivery. The new worker routes proxy acquire/
   release only over direct-origin HTTPS. Existing room/game URLs stay unchanged.

   For the known legacy master URL, proxy control defaults to
   `https://check.sp1s.shop` connecting to `160.236.192.49:443`. SNI, HTTP Host,
   and CA/hostname verification remain `check.sp1s.shop`. No global resolver or
   socket patch is used. Custom master URLs stay authoritative. Optional worker
   overrides: `UPLV_AUTH_PROXY_MASTER_URL`, `UPLV_AUTH_PROXY_MASTER_ORIGIN_IP`
   (set origin to an empty string to use the URL's normal DNS).
3. Store a JSON array of provider keys in a master-only secret file (mode0600).
   Never commit keys, return them in worker claims, or store them in app_settings.
4. Master environment (not worker environment):

   ```text
   UPLV_AUTH_PROXY_ENABLED=1
   UPLV_KIOTPROXY_CONFIRMED=kiotproxy.com
   UPLV_KIOTPROXY_KEYS_FILE=/run/secrets/uplv-kiotproxy-keys.json
   UPLV_AUTH_PROXY_STATE_FILE=/var/lib/checkpass-private/auth-proxy-state.json
   UPLV_AUTH_PROXY_MAX_PARALLEL=4
   ```

5. Deploy compatible master/worker code before activation. Already-issued claims
   do not retroactively require proxy: preserve them while new claims require it.
   Full proxy coverage is eventual as old claims finish; do not revoke active
   games, force drain, or automatically reopen jobs.
6. Preserve private broker state during restart. Missing/abandoned permits must
   not be cleared automatically by timeout; first establish the owning auth is
   stopped. Worker state directory/outbox must also remain durable.

## Master key entry (admin web form)

The release includes a **Proxy xác thực — KiotProxy** card at `/admin/uplv`.
After the matching master code is installed in safe maintenance, log in with an
SP1S admin session over HTTPS, enter up to two keys in password fields and click
**Lưu key trên master**. This is initial provisioning only, not an enable/rotate
button. The API requires a same-origin HTTPS JSON POST and admin authorization,
limits the body size, returns only counts/status, and never returns saved keys.
Inputs are cleared after submission and never saved to browser storage. Existing
keys or broker state cannot be overwritten from the web form. The private file
is shared with the SSH fallback below. No provider API is called when saving.

The web form and matching master routing/helper are live. Updating HTML alone
would not be sufficient for a new installation.

### SSH fallback

Run as the master service user on the VPS:

```sh
/opt/checkpass/.venv/bin/python -B /opt/checkpass/uplv_proxy_setup.py init
/opt/checkpass/.venv/bin/python -B /opt/checkpass/uplv_proxy_setup.py status
/opt/checkpass/.venv/bin/python -B /opt/checkpass/uplv_proxy_setup.py check-current
```

`init` prompts for the number of keys, then accepts each key with hidden input.
Default storage is `~/.local/state/checkpass-auth-proxy/` (0700), keys file 0600.
It refuses to overwrite existing keys or broker state, never changes the running
service, and writes only a **disabled** environment-file template. `status` never
calls the provider. `check-current` calls the official current endpoint only and
outputs safe booleans/lifetime fields, not keys, passwords or endpoints. It does
not allocate/rotate a proxy or test game login. No key is sent to workers.

The current deployment is already enabled: do not run init/check-current or
standalone preflight writers while the broker owns these keys/state. For future
rollouts, verify worker compatibility first and preserve existing claim semantics.
Never delete broker state or reopen stopped jobs to force activation.

## Routing behavior

- Master alone uses provider POST get-current/get-new with password auth mode;
  provider calls occur outside the room coordinator lock. No key in query URLs.
- Multiple auth flows may share one key/IP. Default4concurrent auth/key,
  configurable1..16via UPLV_AUTH_PROXY_MAX_PARALLEL; two keys default8flows.
  New auth starts on each key stay >=2.5s apart; this is not a120s/account wait.
  Completed flows free capacity immediately, without waiting for IP rotation.
  This is not42independent egress IPs. Existing4rooms/worker and worker-local
  serialized auth remain unchanged.
- Rotation happens on demand at >=120seconds, respecting nextRequestAt and ttc,
  and only after all permits are explicitly released. Once rotation is due,
  the key temporarily stops new admission so active auth flows can drain.
  Before that, keep reusing the same IP for new auth flows. Never rotate on rejection
  or retry through another key within the same auth attempt.
- Routes need >=100seconds remaining provider lifetime before auth admission.
  A90second cooperative auth budget limits request starts; in-flight OS I/O may
  finish later, so permits are not reclaimed by clock expiration.
- The same SOCKS5 route is used for initial TCPlogin, OAuth/SSO, HTTPgrant and
  optional web session. TCP/HTTP DNS uses SOCKS5remote DNS. Game/MSDK/profile
  connections and master communication are not globally patched or proxied.
- HTTPS verification, redirect rejection and no internal retries are preserved.
  Proxy failure cannot silently fall back to a direct IP.
- Existing429/403/server Retry-After gate state stays enforced. Owning worker
  forwards remaining wait on permit release; broker retains it across rotation
  so another worker using that key cannot clear it by changing IP.
- No CAPTCHA/OTP handling or restriction bypass is added; existing denials stop
  the auth flow. Proxy is not proof of corrected login or game progression.
- Broker state includes credentials/permits and completed-request tombstones,
  not provider keys. Secure/back up the entire file; do not expose it in UI/logs.
  Tombstones intentionally persist to reject delayed acquire requests. Large
  deployments need operator-reviewed compaction at a quiescent maintenance point.

## Operational limitations

- Real provider allocation/rotation, changed HTTPS egress and live proxied token
  acquisition have been exercised. Before/after game-level progression remains
  unverified. Do not equate old successful task counts with proxied game proof.
- Only documented current-not-found40001050 permits initial allocation on a later
  request after >=3seconds. Denials, unknown/expired/locked keys and ambiguous
  failures never authorize allocation. No provider whitelist is altered.
- Active permit lost with permanently destroyed worker storage blocks that key.
  Explicit operator recovery is required; unsafe timed rotation is not added.
- A worker restart during active auth keeps that permit pending for operator
  recovery: the upstream cooldown may be unknown. Only uncertain acquisitions
  that never started auth, and releases with a durably recorded wait, auto-flush.
- Any broker state write/fsync failure latches the running broker unavailable;
  no replay acknowledgment or further rotation occurs until operator recovery.
- Restart/state paths need a single master owner; do not run two broker processes
  against one key set. External/manual rotation of the same keys is unsupported.
- Customized VPS master received narrow reviewed hunks; future updates must
  preserve them and other live customizations, not replace it wholesale.
- This feature does not fix master admission contention or TCP/session denials.

## Historical read-only production inspection (before rollout)

- 42 fresh workers, all `0.6.20-fixed-web10`, capacity 4; 168 running,
  unexpired owned rooms, one open job. No job/lease/service changes were made.
- nginx forwards `/` to master port 8761 without an Authorization override or
  request-body/Authorization logging in the inspected site configuration.
- Loopback proxy API probe: anonymous 401 JSON, shared-token authenticated
  404 JSON (expected while the new endpoint code is not installed).
- Public HTTPS Python probes: Cloudflare 403 before master authentication.
  Thus neither authenticated HTTPS forwarding nor worker adoption is verified.
- Direct-origin HTTPS probe from development: verified TLS and master health
  200, anonymous API 401. Cloudflare configuration is not inherently required;
  scoped origin routing is implemented in `uplv_control_tls.py`. The same code
  from the VPS verifies health 200, anonymous API 401, authenticated API 404
  (endpoint not installed). It is not yet activated on production workers.

API reference: https://api.kiotproxy.com/v3/api-docs/public

## Historical candidate validation (before rollout)

- Worker candidate: `0.6.21-auth-proxy-staged`; isolated HEAD export plus only
  reviewed feature files passes 368 offline tests and the runtime integrity check.
- A narrow merge over freshly captured customized VPS master sources passes 24
  broker/provider/coordinator tests on the VPS, with production source hashes
  unchanged. Candidate lives in a separate staging directory, not the service.
- No real provider call occurred: the two previously supplied keys could not be
  recovered from locally retained user messages. Provision the master-only key
  file securely before testing get-current; never paste keys into source/logs.
- Additive helpers `uplv_auth_proxy.py`, `uplv_proxy_setup.py`, and
  `uplv_proxy_install.py` are installed at `/opt/checkpass/` on the VPS. They do
  not modify the running master. All six setup/permission/installer tests pass on
  Linux. Master and both sibling service PIDs are unchanged. No key file exists.
- The maintenance installer refuses installation while open jobs or owned rooms
  exist. The customized master candidate remains staged at
  `/home/sp1s/uplv-auth-proxy-stage-20261130`, not in the running service.
- Release is prepared on a separate branch to avoid auto-deploying workers in
  the middle of active rooms. No live worker rollout or proxy activation occurred.
- Admin web-form candidate passes 382 offline tests (two POSIX-only tests are
  skipped on Windows); all 14 admin/setup tests pass on the Linux VPS. Admin
  JavaScript syntax is checked with Node. The VPS candidate includes only narrow
  additions over its freshly captured customized HTML/master source; live files
  and service PIDs are unchanged.

## Remaining live verification

1. Observe same-room/slot proxied auth followed by real game/profile levels and
   a later level increase; do not create production test jobs or use old direct
   room successes as proof.
2. Observe broker-owned scheduled rotation after active permits drain and existing
   cooldowns expire, with current reconciliation before new permits. Standalone
   preflight rotation already passed; do not invoke it against live state.
3. Monitor eventual migration from old direct claims without forcing restarts,
   revoking leases, changing deadlines or reopening stopped jobs.
4. Preserve 42workers, 4rooms/worker and 5accounts/room. Two keys share auth
   capacity; they do not create 42independent IPs or remove upstream rate limits.
