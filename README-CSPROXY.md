# BCH Stratum V1 proxy

Use [Installing CashStratum](docs/installation.md) for the supported source and dependency
requirements. Run `bash scripts/install-csproxy.sh --help` for proxy installation options.

The installer builds CashStratum from a selected checkout or release tag, configures a
Stratum V1 upstream and installs the `csproxy` service. It does not enable Stratum V2 or
install a Bitcoin node. Use your upstream pool's hostname, port and credentials; no
CashStratum-operated upstream is required.

The service invokes proxy mode with `-n csproxy`. Configuration and log locations are
shown by the installer and its generated unit. Inspect a staged installation before
activation, then use `systemctl status csproxy` and `journalctl -u csproxy` to verify it.
See [engine modes](README-CS_MODES.md#proxy-mode) for the `proxy` configuration fields.

## PPS Mais Brasil fork: upstream verdict, limits and fail-closed behaviour

This fork runs as the pool's proxy in front of the buyers (upstream pools). Everything
below applies to proxy mode (`-p`); `-L` (log shares) is needed for the sharelog lines.

### Upstream verdict per share (contracts C5 and C6)

For every share the proxy **accepts locally**, exactly one extra JSON line is appended to
the same `.sharelog` file as the share line, once the upstream's verdict is known. The
share line itself keeps every field it had; its `diff` is now `min(client difficulty,
upstream difficulty)` (see below).

Only shares **forwarded** to the upstream are worth credit, and they are worth the
upstream difficulty they were sent against: in their verdict line `diff` is that upstream
(job) difficulty, whatever the verdict (accepted, rejected, dropped or timed out). A miner
at difficulty `c` below the upstream difficulty `w` forwards a fraction `c/w` of its shares,
each worth `w`, so its expected credit is the same as crediting every share at `c`, but it
can no longer keep the shares that would reach the buyer and be paid for the rest, and an
upstream rejection is debited at `w`.

```json
{"type":"upstream","hash":"<64 hex, as in the share line>","username":"joao","workername":"joao.rig1","proxyid":0,"subproxyid":3,"diff":4096.0,"createdate":"<createdate of the share line>","uresult":true,"uerror":null,"udate":"<sec,nsec>","forwarded":true}
```

- `uresult:true`: the upstream accepted the share.
- `uresult:false` with the upstream's text in `uerror` (for example `"Low difficulty share"`):
  the upstream rejected it.
- `uresult:false`, `"uerror":"dropped: <reason>"`: never sent, or its answer can no longer
  come. Reasons: `upstream gone`, `upstream dead`, `upstream connection lost`,
  `upstream re-subscribe`, `job aged out`, `version bits outside upstream mask`,
  `internal error`.
- `uresult:false`, `"uerror":"timeout"`: no answer within 120 seconds.
- `forwarded:false` (field appended after the contract's fields): the share met the client's
  difficulty but not the upstream's, so it was never sent (the upstream would not take it).
  Its line is written at once with `uresult:true` and `diff` = the client's credited
  difficulty, **for statistics only: it must not be credited**, and it is not counted in
  `ushares`/`urejected`. Every other line has `forwarded:true`.
- A share rejected locally gets no verdict line. A stale share that is forwarded on the
  chance the upstream still takes it was rejected locally, so it gets none either.
- With an SV2 upstream (not used by this pool) answers are not matched per share; the verdict
  is written as sent: `uresult:true`, `"uerror":"sv2: not tracked per share"`.

`users/<username>` gets two counters per user and per worker, appended after all existing
fields, in the same units as `shares`: `ushares` (sum of the `diff`, the upstream
difficulty, of `true` verdicts of forwarded shares) and `urejected` (the same for `false`
ones). Shares never forwarded count in neither. They survive a restart like `shares`.

### Credited difficulty (I-13)

A share is credited at `min(client difficulty, upstream difficulty of its job)`, in the share
line's `diff`, in `shares`, and in the verdict line. A client is never left above the
upstream difficulty: at authorisation (once the upstream has sent its difficulty) and
whenever the upstream difficulty drops, with the usual job-id handover. Rentals
(`useragent_diff`) keep their floor while the upstream difficulty is below it (see the
ramp below), and only on a difficulty the upstream actually sent, not on the `startdiff`
placeholder right after a (re)subscribe. Once the upstream difficulty is at or above a
rental's floor, an unpinned rental mines at exactly the upstream difficulty, up or down and
above `maxdiff` if need be, with the job-id handover (local vardiff never moves a rental): below it its shares between the two would
be accepted, and billed by the marketplace, but not forwarded; the ones forwarded are worth
the upstream difficulty in the verdict line, so the sum is the same on average but not share
by share, and not for a consumer that credits the share line's `diff`. Other miners are
not raised: a share of theirs below the upstream difficulty is accepted and not forwarded
(verdict `forwarded:false`), as before.

### Rental ramp

An upstream such as Braiins sets our difficulty from the share **rate** on its connection
(it ignores `suggest_difficulty` and `d=`), and without the ramp a
rental dropped on its first share keeps the rate, and so the upstream difficulty, low
forever. Instead, when a rental share arrives while the upstream difficulty is below the
rental's need (its current difficulty, at least its floor; a `d=` pin above the floor
counts), a ramp starts on that upstream: rentals keep mining and every share is forwarded,
credited at most the upstream difficulty (I-13) meanwhile. The upstream sees the rental's
share rate and raises its difficulty; the ramp succeeds once it reaches the highest need of
the rentals on it.

| key | default | meaning |
|---|---|---|
| `rental_ramp_stall` | `180` | seconds without an upstream difficulty rise before giving up |
| `rental_ramp_max` | `900` | seconds in all before giving up |
| `rental_ramp_cooldown` | `1800` | seconds after a give-up with no new ramp on that upstream; rentals below their need are refused at `mining.authorize` meanwhile (before mining a billed share) |

`0` in `rental_ramp_stall` or `rental_ramp_max` disables the ramp: rentals are dropped on
their first share below their need, as before. A give-up drops the rentals on their next
share. A new upstream session (resubscribe) pauses the ramp until the upstream sends a
difficulty, then restarts the stall timer; `rental_ramp_max` keeps counting from the ramp
start. A ramp with no rental share for `rental_ramp_stall` seconds is forgotten (no
cooldown). Logged at warning: `Rental ramp started`, `succeeded`, `gave up` (with the
reason and the cooldown), `Refusing rental client`; at notice: each upstream rise or fall
during the ramp, and each rental difficulty change that follows the upstream.

Rentals have an upstream connection of their own (a subproxy `0:N`, N > 0), shared by all of
them and never used by other miners: the upstream sets one difficulty per connection, and
where a rental takes it a small miner would find a share every few hours. It is opened when
the first rental connects; that rental is asked to retry (`Pool Initialising`) for the
second or so it takes. It is then kept, and replaced if it drops, with its ramp timers and
cooldown carried over. It does not count as room for other miners, nor keep an upstream from
failing over. Shares of rentals carry its `subproxyid`. All ramp state is per connection.
Only the global proxies are split this way: in `-u` mode a user's own upstream is not.

NiceHash (SHA256AsicBoost, December 2026) accepts 500000 as the initial difficulty but expects
at least 1000000 while working, and the built-in floor is 500000. For an order that may sit
at its floor for a whole ramp set the floor to 1000000. `useragent_diff` replaces the whole
built-in table, so list every service:
`"useragent_diff" : {"nicehash" : 1000000, "miningrigrentals" : 1000000, "mrr-hash" : 1000000, "braiins/hashpower" : 1000000}`.
Do not pin a rental high with `d=`: at `d=10000000` the upstream sees a twentieth of the share
rate it would see at 500000, so the ramp is slower or never starts to rise, and each share is
billed at 10000000 meanwhile. A pin does not follow the upstream up either.

### Fail-closed upstream work

- Version rolling (upstream v1.11, BIP310): `mining.configure` is offered to the upstream
  before `mining.subscribe`; its grant (limited to `version_mask`) is what miners bound to it
  are offered, and before subscribe a miner is offered the grant common to every live
  upstream. The answer is recognised by its id or by its shape (Braiins answers with
  `"id":null`); one that arrives after the 5 s wait, during subscribe or authorise, still
  sets the grant and is relayed to the miners. An upstream that never answers grants none
  and is asked again on a reconnect an hour later.
  `mining.set_version_mask` from the upstream is relayed to the miners bound to it that
  negotiated version rolling. Granted bits go upstream as the sixth `mining.submit`
  parameter. Shares with bits outside the bound grant are rejected locally (never credited);
  one whose grant shrank after it was accepted is dropped with its verdict
  (`version bits outside upstream mask`).
- A new subscription on an existing upstream id invalidates every job of the old session at
  once: shares on them are rejected as stale.
- `ntime` may be rolled at most 600 seconds past the job (upstream v1.11 `NTIME_ROLL_MAX`).
- A stale share is forwarded once; replays of the same hash are not forwarded again.

### Limits and the allowlist (I-25)

| key | default | meaning |
|---|---|---|
| `maxrecvqueue` | `1000` | messages one client may have waiting in the receive queues; past it the client is dropped (`recvq_limit`). `0` disables. |
| `maxclientsperip` | `0` (off) | concurrent connections from one source address; more are dropped (`ip_limit`). Only enable it when the proxy sees the miners' real addresses: behind a NAT, a farm or a userland port forwarder (Docker's `userland-proxy`) every miner shares one address. |
| `maxclients` | automatic | total connections (existing key). |

`userlist` changes are noticed by mtime to the nanosecond, size and inode. A username
removed from a loaded, non-empty list loses its live sessions (`user_revoked`) at the next
stats pass (about a minute), once the file has been unchanged for 5 seconds, so a list
caught half written cannot drop everyone. A missing or empty list refuses new logins but
never drops live sessions.

Upstream passwords are not written to the log, at any level.
