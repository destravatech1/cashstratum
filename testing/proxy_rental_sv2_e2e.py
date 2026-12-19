#!/usr/bin/env python3
"""proxy_rental_sv2_e2e.py -- black-box check of SV2 upstream connections for
rentals (rental_url, rental_nominal_hashrate, PPS Mais Brasil).

Uses the miners, daemon harness and share scale of proxy_rental_ramp_e2e.py.
Non-rental miners are on its fake V1 upstream. The rental_url is a fake V2
pool that does what Braiins Pool was seen to do: it opens a channel at the
difficulty of the hashrate declared, takes the difficulty down by 4 while the
channel is idle, ignores UpdateChannel, refuses a second channel on a
connection, and acknowledges shares in batches.

Scenarios:
  renew     a rental starts above its floor with no ramp, stops hashing until
            the channel has decayed and comes back: the channel is renewed
            without the rental losing its connection, the small miner is left
            alone, and every verdict is the pool's.
  verdicts  one share in 5 rejected, then answers stop: rejections, accepted
            batches and timeouts reach the sharelog as such.
  lost      the pool drops the connection with shares unanswered.
  layout    the renewed channel has another extranonce size: the rental is
            moved by reconnecting instead.
  renewfail no second connection can be opened: the rental stays, on the ramp.
  fallback  nothing listens at rental_url: rentals are on the V1 url.
  invalid   rental_url is not an SV2 URL: ignored.

In all of them every share forwarded upstream must have exactly one verdict,
and none may be true unless the pool accepted and acknowledged that share.

Usage: proxy_rental_sv2_e2e.py --daemon /path/to/e2e/ckpool
                               --bridge /path/to/test/sv2_noise_bridge
                               [--only NAME ...]
with a daemon built --enable-sv2 and -DCKPOOL_E2E_SHARE_DIFF_SCALE as for
proxy_rental_ramp_e2e.py.
"""

import argparse
import collections
import math
import os
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import proxy_rental_ramp_e2e as base
from proxy_rental_ramp_e2e import (CLEANUP, COINB1, COINB2, JOB_NBITS, JOB_NTIME, JOB_VERSION, PREVHASH,
                                   RENTAL_HASHRATE, SMALL_HASHRATE, Daemon, RateUpstream, SimMiner,
                                   check, free_port, hangup, scaled_diff, sha256d, ts, wait_for)

NOMINAL = 25e15
OPEN_DIFF = 1048576.0
FLOOR = 1000000
BRIDGE = None


def u32(v):
    return struct.pack("<I", v & 0xffffffff)


def s255(text):
    return bytes([len(text)]) + text.encode()


def target(diff):
    return int(base.TRUEDIFFONE / diff).to_bytes(32, "little")


class V2Conn(object):
    def __init__(self, idx, sock, pool):
        self.idx, self.sock, self.pool = idx, sock, pool
        self.lock = threading.RLock()
        self.alive, self.open, self.t_open = True, False, ts()
        self.nominal, self.updates = None, []
        self.diff, self.diffs = 0.0, []
        self.jobs, self.jobn = {}, 0
        self.en_size = 0
        self.last_share = time.monotonic()
        self.batch = []

    def send(self, mtype, payload, channel=True):
        try:
            self.sock.sendall(struct.pack("<HB", 0x8000 if channel else 0, mtype) +
                              struct.pack("<I", len(payload))[:3] + payload)
        except OSError:
            pass

    def job(self, future=False):
        self.jobn += 1
        self.jobs[self.jobn] = self.diff
        pre, suf = bytes.fromhex(COINB1), bytes.fromhex(COINB2)
        ntime = b"\0" if future else b"\1" + u32(int(JOB_NTIME, 16))
        self.send(0x1f, u32(1) + u32(self.jobn) + ntime + u32(JOB_VERSION) + b"\1" + b"\0" +
                  struct.pack("<H", len(pre)) + pre + struct.pack("<H", len(suf)) + suf)

    def set_diff(self, diff):
        with self.lock:
            self.diff = diff
            self.diffs.append((ts(), diff))
            self.send(0x21, u32(1) + target(diff))
            self.job()


class V2Pool(object):
    """idle, step: seconds without shares to the first x1/4, and between later ones
    batch: seconds between SubmitShares.Success; None answers nothing
    reject_every: every n-th share is rejected
    sizes: extranonce size of each connection in turn, the last for the rest;
           0 closes the connection"""

    def __init__(self, idle=12, step=8, batch=2.0, reject_every=0, sizes=(6,)):
        self.idle, self.step, self.batch = idle, step, batch
        self.reject_every, self.sizes = reject_every, sizes
        self.conns, self.truth, self.worth = [], {}, {}
        self.second_channels = 0
        self.stop = False
        self.lsock = socket.socket()
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(16)
        self.proc = subprocess.Popen([BRIDGE, str(self.lsock.getsockname()[1])], stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True)
        self.url = self.proc.stdout.readline().strip()
        CLEANUP.append(self.close)
        threading.Thread(target=self._accept, daemon=True).start()
        threading.Thread(target=self._tick, daemon=True).start()

    def close(self):
        self.stop = True
        self.proc.kill()
        for s in [self.lsock] + [c.sock for c in self.conns]:
            hangup(s)

    def _accept(self):
        while not self.stop:
            try:
                sock, _ = self.lsock.accept()
            except OSError:
                return
            c = V2Conn(len(self.conns), sock, self)
            self.conns.append(c)
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _tick(self):
        last_batch, last_job = {}, {}
        while not self.stop:
            time.sleep(0.2)
            now = time.monotonic()
            for c in list(self.conns):
                if not c.alive or not c.open:
                    continue
                with c.lock:
                    if self.batch is not None and c.batch and now - last_batch.get(c.idx, 0) >= self.batch:
                        last_batch[c.idx] = now
                        for h in c.batch:
                            self.truth[h[2]] = True
                        c.send(0x1c, u32(1) + u32(max(b[0] for b in c.batch)) + u32(len(c.batch)) +
                               struct.pack("<Q", int(sum(b[1] for b in c.batch))))
                        c.batch = []
                    if now - c.last_share >= self.idle and c.diff > 8192:
                        c.set_diff(max(8192.0, c.diff / 4))
                        c.last_share = now - self.idle + self.step
                    if now - last_job.setdefault(c.idx, now) >= 20:
                        last_job[c.idx] = now
                        c.job()

    def _serve(self, c):
        buf = b""
        while not self.stop:
            try:
                data = c.sock.recv(65536)
            except OSError:
                data = b""
            if not data:
                c.alive = False
                hangup(c.sock)
                return
            buf += data
            while len(buf) >= 6:
                n = 6 + int.from_bytes(buf[3:6], "little")
                if len(buf) < n:
                    break
                with c.lock:
                    self._frame(c, buf[2], buf[6:n])
                buf = buf[n:]

    def _frame(self, c, mtype, p):
        if mtype == 0x00:
            c.send(0x01, struct.pack("<H", 2) + u32(0), False)
        elif mtype == 0x13:
            rid, n = p[:4], p[4]
            if c.open:
                self.second_channels += 1
                c.send(0x12, rid + s255("too-many-channels"), False)
                return
            c.nominal = struct.unpack("<f", p[5 + n:9 + n])[0]
            c.en_size = self.sizes[min(c.idx, len(self.sizes) - 1)]
            if not c.en_size:
                hangup(c.sock)
                return
            c.diff = 8192.0
            if c.nominal > 1e13:
                c.diff = 2.0 ** min(24, round(math.log2(c.nominal / 2 ** 32 * 0.18)))
            c.diffs.append((ts(), c.diff))
            c.send(0x14, rid + u32(1) + target(c.diff) + struct.pack("<H", c.en_size) + b"\0" + u32(0), False)
            c.open, c.last_share = True, time.monotonic()
            c.job(future=True)
            c.send(0x20, u32(0) + u32(c.jobn) + PREVHASH + u32(int(JOB_NTIME, 16)) + u32(int(JOB_NBITS, 16)))
        elif mtype == 0x16:
            c.updates.append(struct.unpack("<f", p[4:8])[0])
        elif mtype == 0x1b:
            self._share(c, p)

    def _share(self, c, p):
        _, seq, job, nonce, ntime, version = struct.unpack("<6I", p[:24])
        en = p[25:25 + p[24]]
        merkle = sha256d(bytes.fromhex(COINB1) + en + bytes.fromhex(COINB2))
        raw = sha256d(u32(version) + PREVHASH + merkle + u32(ntime) + u32(int(JOB_NBITS, 16)) + u32(nonce))
        h = raw[::-1].hex()
        c.last_share = time.monotonic()
        err = None
        if len(en) != c.en_size or job not in c.jobs:
            err = "invalid-job-id"
        elif scaled_diff(raw) < c.jobs[job] * 0.999:
            err = "difficulty-too-low"
        elif self.reject_every and not seq % self.reject_every:
            err = "stale-share"
        self.truth[h] = None
        self.worth[h] = c.jobs.get(job)
        if self.batch is None:
            return
        if err:
            self.truth[h] = err
            c.send(0x1d, u32(1) + u32(seq) + s255(err))
        else:
            c.batch.append((seq, c.jobs[job], h))


def start(tag, pool=None, rental_url=None, ramp=(60, 300, 120), nominal=NOMINAL):
    port = free_port()
    v1 = RateUpstream(port, start_diff=1024, policy="rate", retarget=8.0)
    CLEANUP.append(v1.close)
    d = Daemon(base.DAEMON, port, ramp, tag, {
        "proxy": [{"url": "127.0.0.1:%d" % port, "auth": "pool.e2e", "pass": "x",
                   "rental_url": rental_url or pool.url}],
        "useragent_diff": {"nicehash": FLOOR}, "rental_nominal_hashrate": nominal})
    if not wait_for(lambda: any(c.ready for c in v1.conns), 30):
        raise RuntimeError("upstream never subscribed")
    time.sleep(2)
    return v1, d


def rig(d, reconnect=True):
    m = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", RENTAL_HASHRATE, reconnect=reconnect)
    m.moved = 0
    CLEANUP.append(m.close)
    return m


def verdicts(tag, d, pool):
    """The invariant of every scenario. Returns the verdict lines of rentals."""
    lines = [s for s in d.shares() if str(s.get("workername", "")).startswith("clienteteste")]
    shares = [s for s in lines if "uresult" not in s and s.get("result")]
    ver = [s for s in lines if "uresult" in s]
    n = collections.Counter(v["hash"] for v in ver)
    once = all(n[s["hash"]] == 1 for s in shares) and len(ver) == len(shares)
    check("%s: one verdict for each of %d shares" % (tag, len(shares)), shares and once, "%d verdicts" % len(ver))
    # below the upstream diff a share is forwarded for the upstream diff
    diffs = dict((s["hash"], s["diff"]) for s in shares)
    worth = pool.worth if pool else {}
    check("%s: each with the diff the upstream credits" % tag,
          all(v["diff"] == worth.get(v["hash"], v["diff"]) and v["diff"] >= diffs[v["hash"]] for v in ver))
    if pool:
        bad = [v for v in ver if v["uresult"] and pool.truth.get(v["hash"]) is not True]
        check("%s: none true without the pool's confirmation" % tag, not bad, "%d of %d true" % (
            len(bad), sum(1 for v in ver if v["uresult"])))
    print("  verdicts: %s" % dict(collections.Counter((v["uresult"], v.get("uerror")) for v in ver)))
    return ver


def dump(d, pool, miners):
    rows = [(t, "v2 connection %d: diff %.0f" % (c.idx, x)) for c in (pool.conns if pool else []) for t, x in c.diffs]
    rows += [(t, "rental: %s" % e) for m in miners for t, e in m.events]
    for t, text in sorted(rows):
        print("    %7.1f  %s" % (t - d.t_start, text))
    for l in d.log_lines(r"Rental|rental_url|SV2 proxy .*(reconnect|silent|unanswered)")[:25]:
        print("    log: %s" % l[:220])


def finish(d, miners):
    for m in miners:
        m.close()
    time.sleep(6)       # answers on their way
    return d


def run_renew():
    pool = V2Pool()
    v1, d = start("renew", pool)
    small = SimMiner(d.port, "cgminer/4.12", "small.rig1", SMALL_HASHRATE)
    CLEANUP.append(small.close)
    r = rig(d)
    wait_for(lambda: r.accepted > 20, 40)
    check("renew: opened for the declared hashrate", pool.conns and abs(pool.conns[0].nominal / NOMINAL - 1) < 1e-6
          and pool.conns[0].diffs[0][1] == OPEN_DIFF)
    check("renew: no ramp needed to start", r.accepted > 20 and not d.log_lines("Rental ramp started"))
    for cycle in (1, 2):
        c = pool.conns[-1]
        r.paused = True
        wait_for(lambda: c.diff <= OPEN_DIFF / 16, 60)
        n, acc = len(pool.conns), r.accepted
        time.sleep(1)
        r.paused = False
        ok = wait_for(lambda: len(d.log_lines("Rental channel renewed")) >= cycle, 30)
        check("renew: channel renewed when the hashrate came back (%d)" % cycle, ok and len(pool.conns) == n + 1)
        ok = wait_for(lambda: r.accepted > acc + 30 and pool.conns[-1].batch is not None, 30)
        check("renew: mining on at the opening diff (%d)" % cycle,
              ok and pool.conns[-1].diff >= OPEN_DIFF and r.diffs[-1][1] >= FLOOR, "rental diff %.0f" % r.diffs[-1][1])
    time.sleep(12)
    check("renew: the old connections were closed", sum(c.alive for c in pool.conns) == 1)
    check("renew: the rental kept its connection", r.drops == 0 and r.moved == 0 and sum(e == "connected" for _, e in r.events) == 1)
    check("renew: no second channel was tried on a connection", pool.second_channels == 0)
    check("renew: UpdateChannel never below the declared hashrate",
          all(u >= NOMINAL * 0.999 for c in pool.conns for u in c.updates),
          "%d sent" % sum(len(c.updates) for c in pool.conns))
    check("renew: the small miner is on V1, undisturbed", small.drops == 0 and small.accepted > 5
          and sum(1 for c in v1.conns if c.alive) == 1)
    finish(d, [r, small])
    dump(d, pool, [r])
    ver = verdicts("renew", d, pool)
    miss = [v for v in ver if not v["uresult"] and pool.truth.get(v["hash"]) is True]
    check("renew: every share the pool confirmed is credited", not miss, "%d missing" % len(miss))
    lost = [v for v in ver if not v["uresult"]]
    check("renew: under 5% of shares lost to the renewals", len(lost) <= max(6, 0.05 * len(ver)),
          "%d of %d" % (len(lost), len(ver)))
    check("renew: nothing rejected by the pool", not [t for t in pool.truth.values() if isinstance(t, str)])


def run_verdicts():
    pool = V2Pool(reject_every=5, idle=600)
    v1, d = start("verdicts", pool)
    r = rig(d)
    wait_for(lambda: len(pool.truth) >= 60, 60)
    r.paused = True
    time.sleep(5)
    ver = verdicts("verdicts", d, pool)
    rej = set(h for h, t in pool.truth.items() if t == "stale-share")
    check("verdicts: rejected shares have the pool's reason",
          rej and rej == set(v["hash"] for v in ver if v.get("uerror") == "stale-share"), "%d" % len(rej))
    check("verdicts: all others are true", sum(v["uresult"] for v in ver) == len(ver) - len(rej))
    pool.batch = None
    r.paused = False
    n = len(pool.truth)
    wait_for(lambda: len(pool.truth) >= n + 10, 30)
    r.paused = True
    time.sleep(60)
    early = sum(1 for s in d.shares() if s.get("uerror") == "timeout")
    wait_for(lambda: any(s.get("uerror") == "timeout" for s in d.shares()), 90)
    time.sleep(5)
    r.close()
    dump(d, pool, [r])
    ver = verdicts("verdicts (silence)", d, pool)
    to = [v for v in ver if v.get("uerror") == "timeout"]
    silent = [h for h, t in pool.truth.items() if t is None]
    check("verdicts: unanswered shares time out, as false, at 120 s and not before", to and not early and
          all(not v["uresult"] for v in to), "%d of %d unanswered" % (len(to), len(silent)))
    check("verdicts: the rest of them went down with the connection, as false",
          set(silent) == set(v["hash"] for v in ver if not v["uresult"] and v.get("uerror") != "stale-share"
                             and v["hash"] in pool.truth))


def run_lost():
    pool = V2Pool(batch=None, idle=600)
    v1, d = start("lost", pool)
    r = rig(d)
    wait_for(lambda: len(pool.truth) >= 10, 60)
    hangup(pool.conns[0].sock)
    pool.batch = 1.0
    ok = wait_for(lambda: len(pool.conns) > 1 and any(t is True for t in pool.truth.values()), 60)
    check("lost: the rental is back on a new V2 connection", ok)
    finish(d, [r])
    dump(d, pool, [r])
    ver = verdicts("lost", d, pool)
    check("lost: unanswered shares are false", sum(1 for v in ver if str(v.get("uerror", "")).startswith("dropped")) >= 10)


def decay_and_return(d, pool, r):
    wait_for(lambda: r.accepted > 10, 40)
    r.paused = True
    wait_for(lambda: pool.conns[0].diff <= OPEN_DIFF / 4, 40)
    time.sleep(1)
    r.paused = False


def run_layout():
    pool = V2Pool(sizes=(6, 8))
    v1, d = start("layout", pool)
    r = rig(d)
    decay_and_return(d, pool, r)
    ok = wait_for(lambda: d.log_lines("another extranonce layout"), 30)
    check("layout: the mismatch was noticed", ok)
    acc = r.accepted
    ok = wait_for(lambda: r.accepted > acc + 20 and pool.conns[-1].diff >= FLOOR, 60)
    check("layout: the rental reconnected and mines on", ok and r.moved == 1 and r.drops == 0)
    finish(d, [r])
    dump(d, pool, [r])
    verdicts("layout", d, pool)
    check("layout: nothing rejected by the pool", not [t for t in pool.truth.values() if isinstance(t, str)])


def run_renewfail():
    pool = V2Pool(sizes=(6, 0))
    v1, d = start("renewfail", pool)
    r = rig(d)
    decay_and_return(d, pool, r)
    ok = wait_for(lambda: d.log_lines("Rental channel renewal .* failed"), 40)
    check("renewfail: failure logged", ok)
    acc = r.accepted
    time.sleep(10)
    check("renewfail: the rental stays, with the ramp running", r.drops == 0 and r.accepted > acc and
          bool(d.log_lines("Rental ramp started")))
    ok = wait_for(lambda: d.log_lines("gave up after"), 80)
    check("renewfail: the ramp still gives up", ok)
    finish(d, [r])
    dump(d, pool, [r])
    verdicts("renewfail", d, pool)


def run_v1(tag, url, pattern):
    v1, d = start(tag, rental_url=url)
    r = rig(d)
    ok = wait_for(lambda: d.log_lines("Rental ramp on proxy .* succeeded"), 200)
    check("%s: the rental ramped up on the V1 url" % tag, ok and r.drops == 0)
    check("%s: logged" % tag, bool(d.log_lines(pattern)))
    check("%s: two V1 connections" % tag, sum(1 for c in v1.conns if c.alive) == 2)
    finish(d, [r])
    dump(d, None, [r])
    verdicts(tag, d, None)


def run_fallback():
    key = V2Pool()
    run_v1("fallback", "stratum2+tcp://127.0.0.1:%d/%s" % (free_port(), key.url.rsplit("/", 1)[1]),
           "rental_url connection failed")


def run_invalid():
    run_v1("invalid", "stratum+tcp://127.0.0.1:1", "rental_url .* ignored")


SCENARIOS = [("renew", run_renew), ("verdicts", run_verdicts), ("lost", run_lost), ("layout", run_layout),
             ("renewfail", run_renewfail), ("fallback", run_fallback), ("invalid", run_invalid)]


def main():
    global BRIDGE
    ap = argparse.ArgumentParser()
    ap.add_argument("--daemon", required=True)
    ap.add_argument("--bridge", required=True)
    ap.add_argument("--only", action="append")
    a = ap.parse_args()
    base.DAEMON, BRIDGE = a.daemon, a.bridge
    for name, fn in SCENARIOS:
        if a.only and name not in a.only:
            continue
        print("== %s" % name)
        try:
            fn()
        except Exception as exc:
            check("%s: ran" % name, False, repr(exc))
        for f in list(CLEANUP):
            try:
                f()
            except Exception:
                pass
        CLEANUP.clear()
    print("%d/%d checks passed" % (sum(base.RESULTS), len(base.RESULTS)))
    sys.exit(0 if base.RESULTS and all(base.RESULTS) else 1)


if __name__ == "__main__":
    main()
