#!/usr/bin/env python3
"""proxy_rental_ramp_e2e.py -- black-box check of the rental ramp (PPS Mais
Brasil) through the CashStratum proxy.

A fake upstream that sets its difficulty from the SHARE RATE it sees on the
proxy's one connection, as Braiins Pool does (it ignores suggest_difficulty
and d= and starts low), sits behind a real daemon in proxy mode. A fake
NiceHash rental (useragent "NiceHash/1.0.0", floor 500000) mines at a fixed
simulated hashrate, and a small non-rental miner shares the same upstream
connection.

Scenarios:
  success   upstream vardiff climbs while the rental mines at its floor; the
            ramp ends with success, the rental is never dropped, follows the
            upstream diff upward, and its credited diff reaches the floor.
            The small miner keeps its own upstream connection, its low diff
            and its credit throughout.
  success1m the same with a floor of 1000000 (NiceHash min_diff_working).
  maxdiff   an upstream aiming at 5 shares a minute settles above maxdiff:
            rentals follow it there, and credited/billed stays about 1.
  pinned5, pinned20  a rental pinned with d=10000000, upstream aiming at 5
            and at 20 shares a minute, for comparison.
  stall     upstream never raises its diff: the ramp gives up after
            rental_ramp_stall, the rental is dropped, and while the cooldown
            lasts a reconnecting rental is refused at authorisation.
  max       upstream raises its diff slowly: the ramp gives up after
            rental_ramp_max.
  disabled  rental_ramp_max 0: dropped on its first share, as before.
  reconnect 25 rental reconnects leave the number of upstream connections
            where it was.

Real share work at 500k is out of reach, so the daemon must be built with
-DCKPOOL_E2E_SHARE_DIFF_SCALE=<SCALE> (see src/stratifier.c), which makes every
share worth SCALE times its real difficulty. The fake upstream checks
forwarded shares with the same scale. The miners hash for real at
hashrate/SCALE hashes per second.

Stdlib only. Linux (the daemon needs epoll). Usage:
    proxy_rental_ramp_e2e.py --daemon /path/to/e2e/ckpool [--only NAME ...]
Exit status is non-zero if any assertion fails.
"""

import argparse
import atexit
import glob
import hashlib
import json
import math
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

SCALE = float(2 ** 38)          # must match CKPOOL_E2E_SHARE_DIFF_SCALE
TRUEDIFFONE = 0xFFFF << 208
PREVHASH = bytes.fromhex("b9778c08465c523e4a59571a995a404caa1fc50c6b30a421e1e9d21dd2c1f1c3")
COINB1 = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1003a08601"
COINB2 = "00000000ffffffff0100f2052a010000001976a914000102030405060708090a0b0c0d0e0f1011121388ac00000000"
EXTRANONCE1 = ""                # as Braiins: empty, with 6 bytes of extranonce2
UP_NONCE2 = 6
JOB_VERSION = 0x20000000
JOB_NBITS = "1803a30c"
JOB_NTIME = "6b000000"
RENTAL_FLOOR = 500000
RENTAL_HASHRATE = 7.27e15       # the NiceHash order in production
SMALL_HASHRATE = 1e12           # a small non-rental miner on the same upstream

RESULTS = []
T0 = time.monotonic()


def ts():
    return time.monotonic() - T0


def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, (" -- " + detail) if detail else ""), flush=True)
    return ok


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def stratum_prevhash():
    return b"".join(PREVHASH[i:i + 4][::-1] for i in range(0, 32, 4)).hex()


def merkle_root(enonce1, nonce2):
    return sha256d(bytes.fromhex(COINB1 + enonce1 + nonce2 + COINB2))


def header_prefix(merkle, ntime_hex):
    return (struct.pack("<I", JOB_VERSION) + PREVHASH + merkle +
            struct.pack("<I", int(ntime_hex, 16)) + struct.pack("<I", int(JOB_NBITS, 16)))


def scaled_diff(h):
    v = int.from_bytes(h, "little")
    return TRUEDIFFONE / max(v, 1) * SCALE


# ---------------------------------------------------------------------------
# Fake upstream with rate-based vardiff (Braiins-like)
# ---------------------------------------------------------------------------

class UpConn(object):
    """One upstream connection: its own difficulty, vardiff window and counts."""

    def __init__(self, idx, sock, diff):
        self.idx, self.sock = idx, sock
        self.diff = float(diff)
        self.diffs = [(ts(), self.diff)]
        self.window = 0
        self.accepted = []          # (t, diff, sdiff)
        self.rejected = 0
        self.rejects = []           # (t, job, sdiff, diff)
        self.jobn = 0
        self.ready = False
        self.alive = True
        self.lock = threading.Lock()

    def send(self, obj):
        try:
            self.sock.sendall((json.dumps(obj) + "\n").encode())
        except OSError:
            pass

    def notify(self, clean):
        self.jobn += 1
        self.send({"id": None, "method": "mining.notify", "params": [
            "c%dj%d" % (self.idx, self.jobn), stratum_prevhash(), COINB1, COINB2, [],
            "%08x" % JOB_VERSION, JOB_NBITS, JOB_NTIME, clean]})

    def set_diff(self, d):
        with self.lock:
            self.diff = float(d)
            self.diffs.append((ts(), self.diff))
        self.send({"id": None, "method": "mining.set_difficulty", "params": [d]})
        time.sleep(0.05)
        self.notify(False)


class RateUpstream(object):
    """Every connection has its own difficulty, as at Braiins.
    policy: "rate"  retarget every `retarget` s toward `target_spm` accepted
                       shares a minute, at most x`max_step` a step, powers of 2
               "fixed" never change the diff
               "slow"  x`slow_step` every `retarget` s whatever the rate"""

    def __init__(self, port, start_diff=1024, policy="rate", retarget=15.0,
                 target_spm=20.0, max_step=4.0, slow_step=1.25):
        self.start_diff = start_diff
        self.policy, self.retarget = policy, retarget
        self.target_spm, self.max_step, self.slow_step = target_spm, max_step, slow_step
        self.conns = []
        self.stop = False
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(64)
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.stop = True
        for s in [self.sock] + [c.sock for c in self.conns]:
            try:
                s.close()
            except OSError:
                pass

    def established(self):
        return sum(1 for c in self.conns if c.alive)

    def top(self):
        """The connection the rentals are on: the one with the highest diff."""
        return max(self.conns, key=lambda c: max(d for _, d in c.diffs))

    def _vardiff(self, c):
        while not self.stop and c.alive:
            time.sleep(self.retarget)
            if self.policy == "fixed" or not c.ready:
                continue
            with c.lock:
                n, c.window = c.window, 0
                cur = c.diff
            if self.policy == "slow":
                new = cur * self.slow_step
            else:
                spm = n * 60.0 / self.retarget
                if spm == 0:
                    continue
                ratio = max(1.0 / self.max_step, min(self.max_step, spm / self.target_spm))
                if 0.5 < ratio < 2.0:
                    continue
                new = max(self.start_diff, 2 ** round(math.log2(cur * ratio)))
            if new != cur:
                c.set_diff(new)

    def _accept(self):
        while not self.stop:
            try:
                sock, _ = self.sock.accept()
            except OSError:
                return
            c = UpConn(len(self.conns), sock, self.start_diff)
            self.conns.append(c)
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()
            threading.Thread(target=self._vardiff, args=(c,), daemon=True).start()

    def _serve(self, c):
        buf = b""
        while not self.stop:
            try:
                data = c.sock.recv(65536)
            except OSError:
                data = b""
            if not data:
                c.alive = False
                return
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                method, rid = msg.get("method"), msg.get("id")
                if method == "mining.configure":
                    c.send({"id": rid, "result": None, "error": [20, "Unknown method", None]})
                elif method == "mining.subscribe":
                    c.send({"id": rid, "error": None, "result": [
                        [["mining.set_difficulty", "s"], ["mining.notify", "s"]], EXTRANONCE1, UP_NONCE2]})
                elif method == "mining.authorize":
                    c.send({"id": rid, "result": True, "error": None})
                    time.sleep(0.05)
                    c.send({"id": None, "method": "mining.set_difficulty", "params": [c.diff]})
                    time.sleep(0.05)
                    c.notify(True)
                    c.ready = True
                elif method == "mining.submit":     # suggest_difficulty: ignored, as Braiins
                    self._submit(c, rid, msg.get("params", []))

    def _submit(self, c, rid, p):
        ok, sd = False, 0.0
        try:
            # a job of another connection is unknown here
            if p[1].startswith("c%dj" % c.idx):
                sd = scaled_diff(sha256d(header_prefix(merkle_root(EXTRANONCE1, p[2]), p[3]) +
                                         struct.pack("<I", int(p[4], 16))))
                with c.lock:
                    ok = sd >= c.diff * 0.999
                    if ok:
                        c.window += 1
                        c.accepted.append((ts(), c.diff, sd))
        except (ValueError, IndexError, TypeError):
            pass
        if not ok:
            c.rejected += 1
            c.rejects.append((ts(), p[1], sd, c.diff, "latest job %d" % c.jobn))
        c.send({"id": rid, "result": ok, "error": None if ok else [23, "Low difficulty share", None]})


# ---------------------------------------------------------------------------
# Fake miner (simulated hashrate, real hashing at hashrate / SCALE)
# ---------------------------------------------------------------------------

def hangup(s):
    """close() alone leaves the descriptor open while the reader holds it."""
    for fn in (lambda: s.shutdown(socket.SHUT_RDWR), s.close):
        try:
            fn()
        except OSError:
            pass


class SimMiner(object):
    def __init__(self, port, useragent, user, hashrate, reconnect=False, password="x"):
        self.port, self.useragent, self.user = port, useragent, user
        self.hps = hashrate / SCALE
        self.password = password
        self.billed = []        # (t, diff we had set) of every accepted share
        self.reconnect = reconnect
        self.lock = threading.Lock()
        self.events = []        # (t, text)
        self.diffs = []         # (t, diff)
        self.connects = 0
        self.drops = 0
        self.refusals = 0
        self.accepted = 0
        self.rejected = 0
        self.stop = False
        self.paused = False     # connected but not hashing
        self.moved = None       # times it obeyed client.reconnect, None to ignore it
        self.lost = False
        threading.Thread(target=self._run, daemon=True).start()

    def ev(self, text):
        with self.lock:
            self.events.append((ts(), text))

    def _run(self):
        while not self.stop:
            try:
                self._session()
            except OSError:
                pass
            if not self.reconnect or self.stop:
                self.lost = True
                return
            time.sleep(1.0)

    def _session(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s.settimeout(None)
        self.connects += 1
        state = {"diff": None, "job": None, "enonce1": None, "replies": {}, "alive": True, "sent": {}}
        f = s.makefile("rb")

        def reader():
            for raw in f:
                try:
                    m = json.loads(raw)
                except ValueError:
                    continue
                if m.get("method") == "mining.set_difficulty":
                    state["diff"] = float(m["params"][0])
                    with self.lock:
                        self.diffs.append((ts(), state["diff"]))
                elif m.get("method") == "client.reconnect" and self.moved is not None:
                    self.moved += 1
                    state["moved"] = True
                    self.ev("told to reconnect")
                    break
                elif m.get("method") == "mining.notify":
                    state["job"] = m["params"]
                elif m.get("id") is not None:
                    state["replies"][m["id"]] = m
                    if m["id"] >= 3:
                        with self.lock:
                            if m.get("result") is True:
                                self.accepted += 1
                                self.billed.append(state["sent"].get(m["id"], (0, 0)))
                            else:
                                self.rejected += 1
            state["alive"] = False

        threading.Thread(target=reader, daemon=True).start()
        nid = [0]

        def call(method, params, wait=True):
            nid[0] += 1
            s.sendall((json.dumps({"id": nid[0], "method": method, "params": params}) + "\n").encode())
            if not wait:
                return None
            end = time.monotonic() + 8
            while time.monotonic() < end and state["alive"]:
                if nid[0] in state["replies"]:
                    return state["replies"][nid[0]]
                time.sleep(0.02)
            return state["replies"].get(nid[0])

        r = call("mining.subscribe", [self.useragent])
        if not r or not isinstance(r.get("result"), list):
            # no work for this client yet: a real miner reconnects
            self.ev("subscribe refused")
            hangup(s)
            return
        state["enonce1"] = r["result"][1]
        r = call("mining.authorize", [self.user, self.password])
        if not r or r.get("result") is not True:
            self.refusals += 1
            self.ev("authorize refused: %s" % (r.get("error") if r else "no reply"))
            hangup(s)
            return
        self.ev("connected")
        n2 = 0
        batch = max(1, int(self.hps / 20))
        while not self.stop and state["alive"]:
            t_start = time.monotonic()
            job, diff = state["job"], state["diff"]
            if not job or not diff or self.paused:
                time.sleep(0.05)
                continue
            n2 += 1
            nonce2 = "%08x" % n2
            pre = header_prefix(merkle_root(state["enonce1"], nonce2), job[7])
            for nonce in range(batch):
                h = sha256d(pre + struct.pack("<I", nonce))
                if scaled_diff(h) >= diff:
                    nid[0] += 1
                    state["sent"][nid[0]] = (ts(), diff)
                    try:
                        s.sendall((json.dumps({"id": nid[0], "method": "mining.submit", "params": [
                            self.user, job[0], nonce2, job[7], "%08x" % nonce]}) + "\n").encode())
                    except OSError:
                        break
            # pace to the simulated hashrate
            spent = time.monotonic() - t_start
            want = batch / self.hps
            if want > spent:
                time.sleep(want - spent)
        if not self.stop and not state.get("moved"):
            self.drops += 1
            self.ev("disconnected by the proxy")
        hangup(s)

    def close(self):
        self.stop = True


# ---------------------------------------------------------------------------
# Daemon harness
# ---------------------------------------------------------------------------

CLEANUP = []
atexit.register(lambda: [fn() for fn in reversed(CLEANUP)])


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    hangup(s)
    return p


class Daemon(object):
    def __init__(self, binary, up_port, ramp, tag, extra=None):
        self.workdir = tempfile.mkdtemp(prefix="ramp-%s-" % tag)
        self.port = free_port()
        self.name = "ramp%d" % self.port
        self.logdir = os.path.join(self.workdir, "logs")
        sockdir = os.path.join(self.workdir, "sock") + "/"
        os.makedirs(self.logdir)
        os.makedirs(sockdir)
        conf = {
            "proxy": [{"url": "127.0.0.1:%d" % up_port, "auth": "pool.e2e", "pass": "x"}],
            "serverurl": ["127.0.0.1:%d" % self.port],
            "mindiff": 1, "startdiff": 64, "maxdiff": 0,
            "update_interval": 30,
            "logdir": self.logdir,
            "rental_ramp_stall": ramp[0], "rental_ramp_max": ramp[1],
            "rental_ramp_cooldown": ramp[2],
        }
        conf.update(extra or {})
        conf_path = os.path.join(self.workdir, "proxy.conf")
        with open(conf_path, "w") as f:
            json.dump(conf, f)
        self.logfile = os.path.join(self.logdir, self.name + ".log")
        self.out = open(os.path.join(self.workdir, "stdout.log"), "w")
        argv = [binary, "-p", "-c", conf_path, "-s", sockdir, "-n", self.name, "-l", "6", "-L"]
        self.proc = subprocess.Popen(argv, cwd=self.workdir, stdout=self.out,
                                     stderr=subprocess.STDOUT, start_new_session=True)
        self.t_start = ts()
        CLEANUP.append(self.stop)

    def stop(self):
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
                self.proc.wait(timeout=8)
            except Exception:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except Exception:
                    pass

    def log(self):
        # the log file has every level; stdout only the warnings
        for p in (self.logfile, os.path.join(self.workdir, "stdout.log")):
            try:
                with open(p, errors="replace") as f:
                    return f.read()
            except OSError:
                pass
        return ""

    def log_lines(self, pattern):
        # status lines are written without a newline before the next entry:
        # split on the timestamps
        entries = re.split(r"(?=\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+\] )", self.log())
        return [e.strip() for e in entries if re.search(pattern, e)]

    def shares(self):
        out = []
        for p in glob.glob(os.path.join(self.logdir, "*", "*.sharelog")):
            with open(p) as f:
                for line in f:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
        return out


def wait_for(pred, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.25)
    return pred()


def setup(binary, ramp, tag, conf=None, **up):
    up_port = free_port()
    upstream = RateUpstream(up_port, **up)
    CLEANUP.append(upstream.close)
    d = Daemon(binary, up_port, ramp, tag, conf)
    if not wait_for(lambda: any(c.ready for c in upstream.conns), 30):
        raise RuntimeError("upstream never subscribed")
    time.sleep(2)
    return upstream, d


def timeline(d, up, miners, t0):
    print("  timeline (s since daemon start):")
    rows = []
    for c in up.conns[:6]:
        for t, diff in c.diffs:
            rows.append((t, "upstream connection %d: set_difficulty %.0f" % (c.idx, diff)))
    for name, m in miners:
        for t, e in m.events:
            rows.append((t, "%s: %s" % (name, e)))
        last = None
        for t, diff in m.diffs:
            if diff != last:
                rows.append((t, "%s: set_difficulty %.0f" % (name, diff)))
                last = diff
    for t, text in sorted(rows):
        print("    %7.1f  %s" % (t - t0, text))
    lines = d.log_lines(r"Rental ramp|Refusing rental|Dropping rental|Rental client .* following")
    for l in lines[:40]:
        print("    log: %s" % l[:260])
    if len(lines) > 40:
        print("    log: ... %d more" % (len(lines) - 40))


def run_success(binary, tag="success", floor=RENTAL_FLOOR, conf=None, spm=20.0, settle=60, above=0):
    print("== %s: rate-based upstream climbs past the rental floor %d; a 1 TH/s miner beside it" % (tag, floor))
    up, d = setup(binary, (60, 300, 120), tag, conf, start_diff=1024, policy="rate", retarget=15.0, target_spm=spm)
    t0 = d.t_start
    small = SimMiner(d.port, "cgminer/4.12", "small.rig1", SMALL_HASHRATE)
    half = RENTAL_HASHRATE / 2            # two rigs of the same order
    rental = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", half, reconnect=True)
    rental2 = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig2", half, reconnect=True)
    CLEANUP.extend([small.close, rental.close, rental2.close])
    ok = wait_for(lambda: d.log_lines("Rental ramp on proxy .* succeeded"), 240)
    check("%s: ramp reached the rental diff" % tag, ok)
    time.sleep(settle)                    # let the upstream settle
    timeline(d, up, [("rental", rental), ("rental2", rental2), ("small", small)], t0)
    top = up.top()
    final_up = top.diffs[-1][1]
    rdiffs = [m.diffs[-1][1] if m.diffs else 0 for m in (rental, rental2)]
    n_conn = up.established()
    small_ok = small.drops == 0 and not small.lost
    for m in (rental, rental2, small):
        m.close()
    time.sleep(1)
    check("%s: no rental dropped" % tag, rental.drops == 0 and rental2.drops == 0)
    check("%s: no ramp give-up" % tag, not d.log_lines("gave up|Dropping rental"))
    check("%s: each upstream rise during the ramp logged" % tag, len(d.log_lines("upstream diff rose")) >= 3)
    check("%s: upstream diff climbed past the floor" % tag, final_up >= floor, "final %.0f" % final_up)
    check("%s: both rentals follow the upstream diff" % tag, rdiffs == [final_up] * 2, "rentals %s" % rdiffs)
    shares = [s for s in d.shares() if s.get("workername") and s.get("result")]
    rs = [s for s in shares if s["workername"].startswith("clienteteste")]
    ss = [s for s in shares if s["workername"].startswith("small")]
    late = [s for s in rs if s["diff"] >= floor]
    check("%s: rentals credited at or above the floor after the ramp" % tag, len(late) > 0,
          "%d of %d shares" % (len(late), len(rs)))
    over = [s for s in shares if s["diff"] > s["sdiff"] * 1.0001]
    check("%s: no share credited above its own difficulty" % tag, not over)
    check("%s: credited never above the upstream diff" % tag, all(s["diff"] <= max(x for _, x in top.diffs) for s in rs))
    accepted, rejected = sum(len(c.accepted) for c in up.conns), sum(c.rejected for c in up.conns)
    ramp = [s for s in rs if s["diff"] < floor]
    ratio = sum(s["diff"] for s in ramp) / (len(ramp) * float(floor)) if ramp else 0
    print("  rental shares: %d during the ramp, credited %.1f%% of their billed value; %d after" %
          (len(ramp), 100 * ratio, len(late)))
    check("%s: upstream rejected nothing" % tag, rejected == 0, "accepted %d rejected %d" % (accepted, rejected))

    # billed: what the marketplace charges, each accepted share at the diff we
    # had set. credited: what the upstream accepted, each at its diff.
    t_s = next((t for t, x in top.diffs if x >= floor), None)
    if t_s is not None:
        t_s += 1
        billed = sum(x for m in (rental, rental2) for t, x in m.billed if t > t_s)
        paid_r = sum(x for t, x, _ in top.accepted if t > t_s)
        n = sum(1 for t, _, _ in top.accepted if t > t_s)
        ratio = paid_r / billed if billed else 0
        check("%s: credited/billed is about 1 after the ramp" % tag, 0.9 <= ratio <= 1.1,
              "%.3f over %d shares" % (ratio, n))
    if above:
        check("%s: the upstream settled above maxdiff" % tag, final_up > above, "%.0f > %d" % (final_up, above))

    for c in up.conns:
        for r in c.rejects:
            print("  rejected on connection %d: %s" % (c.idx, (r,)))

    # the small miner's connection is untouched by the rentals
    rsub, ssub = set(s["subproxyid"] for s in rs), set(s["subproxyid"] for s in ss)
    check("%s: rentals share one upstream connection, the small miner has another" % tag,
          len(rsub) == 1 and ssub == {0} and not rsub & ssub and n_conn == 2,
          "rentals on %s, small on %s, %d connections" % (sorted(rsub), sorted(ssub), n_conn))
    low = max(x for _, x in up.conns[0].diffs)
    # no higher than its own share rate asks for, give or take one x4 step
    own = SMALL_HASHRATE * 60 / (2 ** 32 * spm)
    check("%s: the small miner's upstream diff stays low" % tag, low <= max(4096, 4 * own),
          "max %.0f, its own rate asks for %.0f" % (low, own))
    t_ok = next((t for t, x in top.diffs if x >= floor), None)
    paid = [x for t, x, _ in up.conns[0].accepted if t_ok and t > t_ok]
    check("%s: the small miner keeps being credited while the rentals are past the floor" % tag, len(paid) >= 3,
          "%d shares accepted upstream after that, diff %s" % (len(paid), sorted(set(paid))))
    check("%s: the small miner was not dropped" % tag, small_ok)
    d.stop()


def run_maxdiff(binary):
    # the target production suggests for Braiins, and production's maxdiff
    run_success(binary, "maxdiff", 1000000, {"maxdiff": 10000000, "useragent_diff": {"nicehash": 1000000}},
                spm=5.0, settle=150, above=10000000)


def run_pinned(binary, tag, spm, succeeds):
    print("== %s: rental pinned with d=10000000, upstream target %d shares/min" % (tag, spm))
    up, d = setup(binary, (180, 900, 1800), tag, {"maxdiff": 10000000}, start_diff=1024, policy="rate",
                  retarget=15.0, target_spm=spm)
    rental = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", RENTAL_HASHRATE, reconnect=True,
                      password="d=10000000")
    CLEANUP.append(rental.close)
    wait_for(lambda: d.log_lines("succeeded|gave up after"), 930)
    rental.close()
    time.sleep(1)
    timeline(d, up, [("rental", rental)], d.t_start)
    billed, paid = sum(x for _, x in rental.billed), sum(x for _, x, _ in up.top().accepted)
    print("  over the whole ramp: billed %.3g, credited %.3g = %.1f%%" % (billed, paid, 100.0 * paid / max(billed, 1)))
    check("%s: ramp %s" % (tag, "succeeded" if succeeds else "gave up"),
          bool(d.log_lines("succeeded" if succeeds else "gave up after")))
    d.stop()


def run_pinned5(binary):
    run_pinned(binary, "pinned5", 5.0, True)


def run_pinned20(binary):
    run_pinned(binary, "pinned20", 20.0, False)


def run_success_1m(binary):
    run_success(binary, "success1m", 1000000, {"useragent_diff": {"nicehash": 1000000}})


def run_stall(binary):
    print("== stall: upstream never raises its diff")
    up, d = setup(binary, (30, 300, 90), "stall", start_diff=1024, policy="fixed")
    t0 = d.t_start
    rental = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", RENTAL_HASHRATE, reconnect=True)
    CLEANUP.append(rental.close)
    ok = wait_for(lambda: d.log_lines("gave up after .*no upstream diff rise"), 90)
    check("stall: ramp gave up after rental_ramp_stall", ok)
    ok = wait_for(lambda: rental.refusals >= 2, 30)
    rental.close()
    time.sleep(1)
    timeline(d, up, [("rental", rental)], t0)
    check("stall: reconnecting rental refused at authorise during the cooldown", ok,
          "refusals %d" % rental.refusals)
    check("stall: refusal logged", bool(d.log_lines("Refusing rental client")))
    # the upstream drops the rentals' idle connection: the next one is still
    # in the cooldown
    n = len(up.conns)
    hangup(up.conns[-1].sock)
    wait_for(lambda: len(up.conns) > n and up.conns[-1].ready, 20)
    again = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", RENTAL_HASHRATE, reconnect=True)
    ok = wait_for(lambda: again.refusals >= 1 or again.accepted, 15)
    again.close()
    check("stall: cooldown survives the loss of the rentals' connection", ok and not again.accepted
          and len(up.conns) == n + 1, "refusals %d accepted %d, connections made %d -> %d" %
          (again.refusals, again.accepted, n, len(up.conns)))
    drops = d.log_lines("Dropping rental client")
    check("stall: the rental was dropped once at the give-up", len(drops) >= 1, "%d drop lines" % len(drops))
    d.stop()


def run_max(binary):
    print("== max: upstream rises too slowly")
    up, d = setup(binary, (60, 60, 300), "max", start_diff=1024, policy="slow", retarget=10.0, slow_step=1.25)
    t0 = d.t_start
    rental = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", RENTAL_HASHRATE, reconnect=True)
    CLEANUP.append(rental.close)
    ok = wait_for(lambda: d.log_lines("gave up after .*still below"), 100)
    rental.close()
    time.sleep(1)
    timeline(d, up, [("rental", rental)], t0)
    check("max: ramp gave up after rental_ramp_max", ok)
    check("max: rises were logged", len(d.log_lines("upstream diff rose")) >= 3)
    d.stop()


def run_disabled(binary):
    print("== disabled: rental_ramp_max 0")
    up, d = setup(binary, (180, 0, 1800), "off", start_diff=1024, policy="rate")
    t0 = d.t_start
    rental = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", RENTAL_HASHRATE, reconnect=True)
    CLEANUP.append(rental.close)
    ok = wait_for(lambda: d.log_lines(r"Dropping rental client .*rental ramp disabled"), 30)
    rental.close()
    time.sleep(1)
    timeline(d, up, [("rental", rental)], t0)
    check("disabled: dropped on its first share", ok and not d.log_lines("Rental ramp started"))
    d.stop()


def run_reconnect(binary):
    print("== reconnect: rental reconnects do not grow the upstream connections")
    n = 25
    up, d = setup(binary, (600, 900, 1800), "reconn", start_diff=1024, policy="fixed")
    seen = []
    for i in range(n):
        m = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", RENTAL_HASHRATE, reconnect=True)
        # long enough to authorise and mine, so the proxy records the session
        wait_for(lambda: m.accepted > 0 or m.lost, 10)
        m.close()
        time.sleep(0.6)
        seen.append(up.established())
    print("  upstream connections after each reconnect: %s" % seen)
    check("reconnect: at most 2 upstream connections after %d rental reconnects" % n,
          max(seen) <= 2, "max %d" % max(seen))
    d.stop()


SCENARIOS = [("reconnect", run_reconnect), ("success", run_success), ("success1m", run_success_1m), ("maxdiff", run_maxdiff),
             ("pinned5", run_pinned5), ("pinned20", run_pinned20), ("stall", run_stall), ("max", run_max), ("disabled", run_disabled)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--daemon", required=True)
    ap.add_argument("--only", action="append")
    a = ap.parse_args()
    for name, fn in SCENARIOS:
        if a.only and name not in a.only:
            continue
        try:
            fn(a.daemon)
        except Exception as exc:
            check("%s: ran" % name, False, repr(exc))
        for f in list(CLEANUP):
            try:
                f()
            except Exception:
                pass
        CLEANUP.clear()
    n = len(RESULTS)
    print("%d/%d checks passed" % (sum(RESULTS), n))
    sys.exit(0 if n and all(RESULTS) else 1)


if __name__ == "__main__":
    main()
