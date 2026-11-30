# Master-controlled auth proxy (key-entry API live; proxy disabled)

## Latest verified remediation (2026-11-30)

This section supersedes the earlier historical blocker/candidate notes below.

- Both user-saved keys remain private on the master; do not request them again.
- SSH temporarily timed out but recovered. Verified master HTTPS remained healthy.
- A truthful `CheckPass-UpLv/0.6.21` application User-Agent and JSON Accept header
  receive HTTP200 JSON from the official no-key endpoint **on the VPS**. Official
  POST get-current for both keys then returned documented `40001050`, not403:
  neither key had an allocated route. No browser impersonation, provider-origin
  workaround, certificate disabling or endpoint fallback was used.
- The reviewed broker performed initial get-current, durably saved allocation
  intent, waited >=3seconds, and successfully called get-new for both keys.
  Both password SOCKS5 routes passed an independent HTTPS egress check from the
  VPS with normal CA/hostname verification. No game authentication was performed.
- Subsequent scheduled get-new calls succeeded. Provider responses can contain
  transitional endpoints: a later get-current returned a different reachable
  host, with unchanged credentials/port. New code therefore withholds permits
  after get-new until a later get-current after >=3seconds. Readiness still needs
  checking on each deployed worker; an endpoint can remain temporarily unreachable.
- A later scheduled-rotation probe verified changed egress for key2 end-to-end;
  key1's immediate post-rotation endpoint timed out, then current reconciliation
  and a follow-up verified TLS probe succeeded with a changed egress digest too.
  Both keys have observed before/after changed egress; immediate readiness after
  rotation is not guaranteed. No rotation is triggered to clear a denial.
- Provider seconds/milliseconds/ISO timestamps, `ttc` and nextRequestAt are parsed
  conservatively. Current ttl is not remaining lifetime. HTTP429/503 Retry-After
  is preserved, including dates and non-JSON responses. API call spacing and
  uncertain get-new reconciliation persist across restart.
- Private durable state now exists at
  `~/.local/state/checkpass-auth-proxy/auth-proxy-state.json` (0600), with no permits.
  Preserve/adopt this state on activation; do not discard it or reprovision keys.
- Latest isolated validation:399tests,2POSIX skips on Windows, runtime integrity
  check passes. Customized Linux master candidate:39tests pass. Worker metrics
  now advertise exact `auth_proxy_protocol:1`; coordinator stores that capability.
- **Production proxy remains disabled.** Live42workers are still0.6.20,capacity4;
  the master compatibility candidate is not installed. The observed fleet has
  active rooms. No jobs/leases/deadlines were reset, no active workers restarted,
  no CheckPass/VVIP service restarted, and no application DB rows manually edited.
- No Render/deployment management credential or deploy-hook setting was present
  in the inspected local/master environments or master app_settings. A release
  branch push cannot safely roll out42active services. Authenticated deployment
  control plus a verified drain/persistent-state path remains a concrete rollout
  prerequisite, separate from the now-resolved provider API access blocker.
- The reviewed provider helper `uplv_auth_proxy.py` is now installed at
  `/opt/checkpass/` without restarting any service or changing the running
  coordinator. Backup/receipt:
  `/home/sp1s/uplv-provider-helper-backup-20261130_154306/`.
  This makes the standalone current-check utility use the fixed API client; it
  does **not** install the full coordinator compatibility patch or enable proxy.

Master-only preflight receipts are private and contain safe status fields:
`preflight-receipt.json`, `egress-rotation-receipt.json` in the private state root.
They are not evidence of production proxied auth or game-level progression.

## Live key-entry deployment (2026-11-30)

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

## Activation prerequisites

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
   authenticated origin access from VPS and development is verified; reachability
   from the deployed workers still needs testing.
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

5. Deploy compatible master/worker code with proxy disabled first. Drain old
   room leases before activation: old already-issued claims do not retroactively
   require proxy. Do not revoke active games or automatically reopen jobs.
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

The web form is not live until both `master_server.py` routing and its helper/UI
are installed. Updating HTML alone is not sufficient and must not advertise a
working save button against the old master.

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

Do not enable simply by changing the template: all workers must first adopt the
compatible release and old direct claims must drain. Live master installation
must be performed only at an idle maintenance point. Never delete broker state
or reopen stopped jobs to force activation.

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

## Known staging limitations

- No real provider key, billable allocation/rotation, Garena login, egress IP
  continuity or before/after game-level verification has been exercised.
- Provider identity and HTTPS health have been verified; authenticated API
  forwarding and adoption by every worker remain activation prerequisites.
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
- Customized VPS master must receive narrow reviewed hunks in a separate safe
  installation; do not overwrite it with repository master_server.py.
- This feature does not fix master admission contention or TCP/session denials.

## Read-only production inspection (2026-11-30)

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

## Candidate validation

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

## Remaining activation checklist

1. Keys are already provisioned and both password SOCKS5 routes have been verified
   from VPS. Preserve existing private state; do not run init or request keys again.
   Recheck endpoint readiness/lifetime before activation. Saving alone enables nothing.
2. Arrange an idle maintenance point. Do not STOP/reopen production jobs or
   change leases/deadlines solely to install the release. Master candidate source
   hashes must still match the fresh capture. Sibling dependency guards must pass.
3. Install the customized master compatibility patch with proxy disabled, then
   roll out workers at a safe drain point; Dockerfile includes all new modules.
4. Verify every worker version and HTTPS origin reachability. Provision private
   durable state and attach the reviewed master environment configuration only
   after old direct claims have drained; never delete unknown permits.
5. Enable in a safe maintenance window; verify actual before/after game levels
   independently of auth/token success. Until then UpLv is still direct auth.
