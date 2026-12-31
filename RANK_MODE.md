# Optional rank mode

## Rank feature release; live read tested

The new `ban_rank` option is **Check ban + rank (kèm số sao) — Mất off**.
Existing `ban` (default) and `ban_inventory` behavior is unchanged. This is a
separate option, not a new hero scan or combined inventory/rank mode.

- Rank enrichment starts only after a successful normal-account ban result.
- It never overwrites the ban conclusion or repeats a successful ban check.
- Unknown values stay blank; only a valid 2601 with ID zero means `Chưa XH`.
- Fields: `rank_id`, `rank_name`, `rank_stars`, `rank_star_cap`, `rank_text`,
  `rank_status` (`ok`, `unranked`, `unavailable`, `skipped`, `stopped`).
- Star cap is blank for uncapped high tiers; do not apply reference table
  thresholds as a display denominator. Verified zero stars remain zero.
- Rank jobs use chunks of five. Ban-only stays at fifteen and inventory at five.
- Workers must explicitly advertise `ban_rank`; legacy inventory capability
  cannot claim rank jobs. SQLite/single PostgreSQL and batched allocation keep
  normal/VVIP share rules.
- UI, TXT, XLSX and the public result whitelist include rank fields.
- Retry optional reads at most 25 times, 30 seconds per session, delays 2/4s,
  no total deadline; Stop interrupts the session/backoff. Except for the two
  rank-lobby codes explicitly listed below, explicit denials,
  TLS errors, unknown schema/IDs and invalid templates are not cycled around.
- Rank directly uses inventory's attempt count, session timeout, backoff and
  retryable-error classifier, with one rank-only exception: lobby `LoginRejected`
  codes **91113 and 91117** retry using a fresh session, within the same 25-total
  attempt limit. This exception applies only to lobby connect/receive, not
  authentication, other numeric denials, inventory or ban checks. The requested
  retry policy does not establish the exact meaning of either server code.
  The three-account live probe used a diagnostic
  one-attempt override only; production-mode rank reads retain the full policy.
- On rank retry exhaustion, keep `status=OK` and the successful ban result,
  set `rank_status=unavailable`, and leave unknown rank fields blank. The
  coordinator must not requeue that successful row for another ban check.

Rank lobby retry update: `release/rank-20261231-lobby-retry`. Offline regressions
cover both codes during connect/receive, fresh-session cleanup, 25 exhausted
attempts with a single ban check, interruptible backoff, and unchanged inventory,
authentication and other-denial behavior. Previously failed rows are not replayed.

## Read-only boundary

`inventory_runtime/rank_reader.py` reuses the existing namespaced session,
authentication libraries and device-verified resource profile `1.64.1.16`.
It observes 2601 passively after login/reconnect. It sends no guessed 2600
request, bag query, character creation, tutorial bypass, reward claim, item
use, draw, purchase, chest opening or gameplay/history-pulling command.
Its allowed commands are the existing bootstrap/keepalive 1002, 1041, 1261,
5307 only. No crypto primitives, keys, authentication safeguards, vendor bytes,
resource templates, deployment ENV or Start Commands were changed.

## Static evidence and limitations

Caller-selected artifact: `TLT_KeoLichSu_4Plus1_Vua.exe`, SHA-256
`9da7bd986467055787bdd8eb1882cfc220d4e9c5131bf11b0357a0e9744fcdcb`.
Extracted engine `APQT_CaiThien.exe`, SHA-256
`a59996627c2eb9b47fae433f0aec593948712b5fb8041b71aa84e6dbcfd9edac`.
Neither executable was run.

Observed from Go metadata and focused Capstone disassembly:

- `ReceiveGame`, 0x1402deabe: message 2601 requires at least 52 bytes;
  rank ID is body[0], stars are big-endian uint32 body[17:21].
- `RankText`, 0x1402df2c0: formats `%s %d★` for uncapped tiers,
  `%s %d/%d★` for capped tiers; zero ID returns `Chưa XH`.
- `main.map.init.0`, 0x1402b70a0: 32 byte keys at 0x14046efe0,
  32 24-byte values at 0x140479110. Table recovered without executing code.
- Message 1802 instead feeds `parseOwnedSkinMasks1802`; it is not the rank
  source in the inspected receiver.
- Inspected lobby bootstrap/ready paths receive messages and contain no
  separate rank query. This is static evidence, not proof that every live
  account/server sends 2601 on this read-only bootstrap.

Reproduction: `python -X utf8 -B inspect_rank1802_static_20261231.py` against
the hash-pinned extracted engine. Outputs and exported REA inventory/bytecode
Evidence are under `backups/rank1802_engine_20261231/`.
REA had no configured native decompiler, so native findings use offline Go
pclntab/assembly, not purported Ghidra decompilation.

## Verification/release gate

`test_rank_mode.py` covers mapping, byte order, truncated/unknown packets,
zero/unavailable distinction, passive reads/command guards, retry25 without
an aggregate deadline, Stop/cleanup, ban isolation, mode routing in both pools,
chunk boundaries, PostgreSQL query bridge and exports.

Latest targeted regression: **133 tests + 138 subtests passed** across rank,
inventory, retry25, .16 profile, chunk caps, claim batching/fast-path, bootstrap,
login classification/proxy rejection and worker diagnostics/account pools.
The inline `master_ui.html` JavaScript passed Node syntax validation.
Retry parity regressions additionally verify the exact inventory error matrix,
2/4s backoff, per-session timeout/watchdog, Stop during backoff, 25 exhausted
rank attempts after a single successful ban check, and no coordinator requeue
of a successful ban row whose optional rank is unavailable.

The broad `test_master_job_creation.py` suite has ten failures on both the
modified source and the published profile16 baseline (admin-auth fixtures and
retention result shape). Do not weaken production auth or alter retention to
make unrelated fixtures pass.

Authorized three-account live sample on 2026-12-31 confirmed passive 2601
reception on two accounts (616-byte bodies). Input #2: Bạc II 1/4★, level 14,
2.91 seconds. Input #3: Đồng III 0/3★, level 15, 3.27 seconds. Both sent only
1002 (twice because of normal server redirection), with no bag/rank query.
Input #1 was explicitly rejected during auth prepare, code 174, before lobby;
its rank remains unknown. One attempt each; no repeated explicit denial.
Sanitized evidence: `backups/rank1802_engine_20261231/live_rank_probe_sanitized.json`.
No credentials, account identifiers, tokens or raw packets were saved.

Independent comparison with an in-game rank screen and a Docker image build
have not been completed. Release tag: `release/rank-20261231`; code rollback
tag: `rollback/before-rank-20261231`. Actual push/deployment status and exact
per-repository commits are recorded in the operator's
`backups/rank_release_20261231/release.json` and rollout evidence, not inferred
from the presence of this document. Publish only scoped feature diffs through
clean worktrees after validation, with backup and code-only rollback. Preserve
production jobs/database, ENV, Start Commands, vendor bytes and resource .16;
do not stage dirty source files wholesale or replay old results.
