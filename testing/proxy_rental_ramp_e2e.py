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
  stall     upstream never raises its diff: the ramp gives up after
            rental_ramp_stall, the rental is dropped, and while the cooldown
            lasts a reconnecting rental is refused at authorisation.
  max       upstream raises its diff slowly: the ramp gives up after
            rental_ramp_max.
  disabled  rental_ramp_max 0: dropped on its first share, as before.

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
EXTRANONCE1 = "a1b2c3d4"
UP_NONCE2 = 8                   # upstream extranonce2 size
CLIENT_NONCE2 = 4               # proxy nonce2length: 4 per-client bytes
JOB_VERSION = 0x20000000
JOB_NBITS = "1803a30c"
JOB_NTIME = "6b000000"
RENTAL_FLOOR = 500000
RENTAL_HASHRATE = 7.27e15       # the NiceHash order in production
SMALL_HASHRATE = 50e12          # a small non-rental miner on the same upstream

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

class RateUpstream(object):
    """policy: "rate"  retarget every `retarget` s toward `target_spm` accepted
                       shares a minute, at most x`max_step` a step, powers of 2
               "fixed" never change the diff
               "slow"  x`slow_step` every `retarget` s whatever the rate"""

    def __init__(self, port, start_diff=1024, policy="rate", retarget=15.0,
                 target_spm=20.0, max_step=4.0, slow_step=1.25):
        self.diff = float(start_diff)
        self.policy, self.retarget = policy, retarget
        self.target_spm, self.max_step, self.slow_step = target_spm, max_step, slow_step
        self.lock = threading.Lock()
        self.conn = None
        self.window = 0
        self.accepted = []          # (t, diff, sdiff)
        self.rejected = 0
        self.diffs = [(ts(), self.diff)]
        self.jobn = 0
        self.stop = False
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(4)
        threading.Thread(target=self._accept, daemon=True).start()
        threading.Thread(target=self._vardiff, daemon=True).start()

    def close(self):
        self.stop = True
        for s in (self.sock, self.conn):
            try:
                s and s.close()
            except OSError:
                pass

    def send(self, obj):
        c = self.conn
        if c:
            try:
                c.sendall((json.dumps(obj) + "\n").encode())
            except OSError:
                pass

    def notify(self, clean):
        self.jobn += 1
        self.send({"id": None, "method": "mining.notify", "params": [
            "j%d" % self.jobn, stratum_prevhash(), COINB1, COINB2, [],
            "%08x" % JOB_VERSION, JOB_NBITS, JOB_NTIME, clean]})

    def set_diff(self, d):
        with self.lock:
            self.diff = float(d)
            self.diffs.append((ts(), self.diff))
        self.send({"id": None, "method": "mining.set_difficulty", "params": [d]})
        time.sleep(0.05)
        self.notify(False)

    def _vardiff(self):
        while not self.stop:
            time.sleep(self.retarget)
            if not self.conn or self.policy == "fixed":
                continue
            with self.lock:
                n, self.window = self.window, 0
                cur = self.diff
            if self.policy == "slow":
                new = cur * self.slow_step
            else:
                spm = n * 60.0 / self.retarget
                if spm == 0:
                    continue
                ratio = max(1.0 / self.max_step, min(self.max_step, spm / self.target_spm))
                if 0.5 < ratio < 2.0:
                    continue
                new = 2 ** round(__import__("math").log2(cur * ratio))
            if new != cur:
                self.set_diff(new)

    def _accept(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.conn = c
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        buf = b""
        while not self.stop:
            try:
                data = c.recv(65536)
            except OSError:
                return
            if not data:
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
                    self.send({"id": rid, "result": None, "error": [20, "Unknown method", None]})
                elif method == "mining.subscribe":
                    self.send({"id": rid, "error": None, "result": [
                        [["mining.set_difficulty", "s"], ["mining.notify", "s"]], EXTRANONCE1, UP_NONCE2]})
                elif method == "mining.authorize":
                    self.send({"id": rid, "result": True, "error": None})
                    time.sleep(0.05)
                    self.send({"id": None, "method": "mining.set_difficulty", "params": [self.diff]})
                    time.sleep(0.05)
                    self.notify(True)
                elif method == "mining.suggest_difficulty":
                    pass                     # ignored, as Braiins does
                elif method == "mining.submit":
                    p = msg.get("params", [])
                    ok = False
                    sd = 0.0
                    try:
                        h = sha256d(header_prefix(merkle_root(EXTRANONCE1, p[2]), p[3]) +
                                    struct.pack("<I", int(p[4], 16)))
                        sd = scaled_diff(h)
                        with self.lock:
                            ok = sd >= self.diff * 0.999
                            d = self.diff
                            if ok:
                                self.window += 1
                                self.accepted.append((ts(), d, sd))
                            else:
                                self.rejected += 1
                    except (ValueError, IndexError, TypeError):
                        pass
                    if ok:
                        self.send({"id": rid, "result": True, "error": None})
                    else:
                        self.send({"id": rid, "result": False, "error": [23, "Low difficulty share", None]})


# ---------------------------------------------------------------------------
# Fake miner (simulated hashrate, real hashing at hashrate / SCALE)
# ---------------------------------------------------------------------------

class SimMiner(object):
    def __init__(self, port, useragent, user, hashrate, reconnect=False):
        self.port, self.useragent, self.user = port, useragent, user
        self.hps = hashrate / SCALE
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
                return
            time.sleep(1.0)

    def _session(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s.settimeout(None)
        self.connects += 1
        state = {"diff": None, "job": None, "enonce1": None, "replies": {}, "alive": True}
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
                elif m.get("method") == "mining.notify":
                    state["job"] = m["params"]
                elif m.get("id") is not None:
                    state["replies"][m["id"]] = m
                    if m["id"] >= 3:
                        with self.lock:
                            if m.get("result") is True:
                                self.accepted += 1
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
        state["enonce1"] = r["result"][1]
        r = call("mining.authorize", [self.user, "x"])
        if not r or r.get("result") is not True:
            self.refusals += 1
            self.ev("authorize refused: %s" % (r.get("error") if r else "no reply"))
            s.close()
            return
        self.ev("connected")
        n2 = 0
        batch = max(1, int(self.hps / 20))
        while not self.stop and state["alive"]:
            t_start = time.monotonic()
            job, diff = state["job"], state["diff"]
            if not job or not diff:
                time.sleep(0.05)
                continue
            n2 += 1
            nonce2 = "%08x" % n2
            pre = header_prefix(merkle_root(state["enonce1"], nonce2), job[7])
            for nonce in range(batch):
                h = sha256d(pre + struct.pack("<I", nonce))
                if scaled_diff(h) >= diff:
                    nid[0] += 1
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
        if not self.stop:
            self.drops += 1
            self.ev("disconnected by the proxy")
        try:
            s.close()
        except OSError:
            pass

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
    s.close()
    return p


class Daemon(object):
    def __init__(self, binary, up_port, ramp, tag):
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
            "nonce2length": CLIENT_NONCE2,
            "update_interval": 30,
            "logdir": self.logdir,
            "rental_ramp_stall": ramp[0], "rental_ramp_max": ramp[1],
            "rental_ramp_cooldown": ramp[2],
        }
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


def setup(binary, ramp, tag, **up):
    up_port = free_port()
    upstream = RateUpstream(up_port, **up)
    CLEANUP.append(upstream.close)
    d = Daemon(binary, up_port, ramp, tag)
    if not wait_for(lambda: upstream.conn is not None and upstream.jobn > 0, 30):
        raise RuntimeError("upstream never subscribed")
    time.sleep(2)
    return upstream, d


def timeline(d, up, miners, t0):
    print("  timeline (s since daemon start):")
    rows = []
    for t, diff in up.diffs:
        rows.append((t, "upstream set_difficulty %.0f" % diff))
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


def rental_shares(d, user_prefix):
    return [s for s in d.shares() if s.get("workername", "").startswith(user_prefix) and s.get("result")]


def run_success(binary):
    print("== success: rate-based upstream climbs past the rental floor")
    up, d = setup(binary, (60, 300, 120), "ok", start_diff=1024, policy="rate", retarget=15.0)
    t0 = d.t_start
    small = SimMiner(d.port, "cgminer/4.12", "small.rig1", SMALL_HASHRATE)
    rental = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", RENTAL_HASHRATE)
    CLEANUP.extend([small.close, rental.close])
    ok = wait_for(lambda: d.log_lines("Rental ramp on proxy .* succeeded"), 240)
    check("success: ramp reached the floor", ok)
    time.sleep(60)                        # let the upstream settle
    rental.close()
    small.close()
    time.sleep(1)
    timeline(d, up, [("rental", rental), ("small", small)], t0)
    check("success: rental never dropped", rental.drops == 0 and rental.connects == 1,
          "drops %d connects %d" % (rental.drops, rental.connects))
    check("success: no ramp give-up", not d.log_lines("gave up|Dropping rental"))
    check("success: each upstream rise during the ramp logged", len(d.log_lines("upstream diff rose")) >= 3)
    final_up = up.diffs[-1][1]
    check("success: upstream diff climbed past the floor", final_up >= RENTAL_FLOOR, "final %.0f" % final_up)
    rdiff = rental.diffs[-1][1] if rental.diffs else 0
    check("success: rental follows the upstream diff up", rdiff == final_up or rdiff >= RENTAL_FLOOR and rdiff >= final_up / 2,
          "rental %.0f upstream %.0f" % (rdiff, final_up))
    rs = rental_shares(d, "clienteteste")
    late = [s for s in rs if s["diff"] >= RENTAL_FLOOR]
    check("success: rental credited at or above the floor after the ramp", len(late) > 0,
          "%d of %d rental shares credited >= %d" % (len(late), len(rs), RENTAL_FLOOR))
    over = [s for s in d.shares() if s.get("result") and s.get("diff", 0) > s.get("sdiff", 0) + 1e-6]
    check("success: no share credited above its own difficulty", not over)
    # Credited never above what the upstream pays: the credited diff of each
    # rental share is at most the upstream diff in force when it was sent.
    max_up = max(dd for _, dd in up.diffs)
    check("success: credited never above the upstream diff", all(s["diff"] <= max_up for s in rs))
    credited = sum(s["diff"] for s in rs)
    ramp = [s for s in rs if s["diff"] < RENTAL_FLOOR]
    print("  rental shares %d (%d during the ramp, credited %.3g = %.4f of the %d floor each; %d after, credited %.3g)"
          % (len(rs), len(ramp), sum(s["diff"] for s in ramp),
             (sum(s["diff"] for s in ramp) / (len(ramp) * RENTAL_FLOOR)) if ramp else 0, RENTAL_FLOOR,
             len(late), sum(s["diff"] for s in late)))
    print("  upstream accepted %d, rejected %d; credited diff sum %.3g" % (len(up.accepted), up.rejected, credited))
    check("success: upstream rejected nothing", up.rejected == 0, "rejected %d" % up.rejected)
    check("success: small miner kept mining", small.drops == 0 and small.accepted > 0,
          "accepted %d drops %d" % (small.accepted, small.drops))
    d.stop()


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
    drops = d.log_lines("Dropping rental client")
    check("stall: the rental was dropped once at the give-up", len(drops) >= 1, "%d drop lines" % len(drops))
    d.stop()


def run_max(binary):
    print("== max: upstream rises too slowly")
    up, d = setup(binary, (60, 60, 300), "max", start_diff=1024, policy="slow", retarget=10.0, slow_step=1.25)
    t0 = d.t_start
    rental = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", RENTAL_HASHRATE)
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
    rental = SimMiner(d.port, "NiceHash/1.0.0", "clienteteste.rig1", RENTAL_HASHRATE)
    CLEANUP.append(rental.close)
    ok = wait_for(lambda: d.log_lines(r"Dropping rental client .*rental ramp disabled"), 30)
    rental.close()
    time.sleep(1)
    timeline(d, up, [("rental", rental)], t0)
    check("disabled: dropped on its first share", ok and not d.log_lines("Rental ramp started"))
    d.stop()


SCENARIOS = [("success", run_success), ("stall", run_stall), ("max", run_max), ("disabled", run_disabled)]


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
