"""Shared state (BOUNDARIES.md#shared-state): a boundary's limits counted across
every line in it. Lines count locally and sync deltas for totals every 500 ms;
if the service is down they keep enforcing what they know."""
import json
import math
import os
import sys
import threading
import time
import urllib.request

# Names this process for as long as it runs (service.instance.id).
INSTANCE_ID = os.urandom(16).hex()


def window_start(now, window):
    """The clock-aligned window a moment (unix seconds) falls in: its start."""
    w = max(1, int(window))
    return int(now) // w * w


class Shared:
    def __init__(self, url, boundary):
        self.url, self.boundary = url, boundary
        self.counters = {}  # "id@start" -> [id, window, start, total, pending]
        self.lock = threading.Lock()
        self.failing = False

    def add(self, id, window, start, amount):
        """Count amount; the boundary's count in this window, as far as this line knows."""
        with self.lock:
            k = f"{id}@{start}"
            c = self.counters.get(k)
            if c is None:
                c = self.counters[k] = [id, max(1, int(window)), start, 0.0, 0.0]
            c[4] += amount
            return c[3] + c[4]

    def known(self, id, window, start):
        return self.add(id, window, start, 0)

    def sync(self):
        now = int(time.time())
        with self.lock:
            out = []
            for k, c in list(self.counters.items()):
                if c[2] + 2 * c[1] < now and c[4] == 0:
                    del self.counters[k]  # a window long over
                elif c[4] != 0:
                    out.append({"id": c[0], "window": c[1], "start": c[2], "delta": c[4]})
        if not out:
            return
        body = json.dumps({"boundary": self.boundary, "instance": INSTANCE_ID, "counters": out}).encode()
        try:
            req = urllib.request.Request(self.url + "/sync", data=body, method="POST", headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=2) as r:
                if r.status != 200:
                    raise OSError(f"HTTP {r.status}")
                reply = json.loads(r.read() or b"{}")
        except Exception as e:
            if not self.failing:
                print(f"line: shared state {self.url} unreachable, enforcing locally: {e}", file=sys.stderr, flush=True)
            self.failing = True
            return
        if self.failing:
            print(f"line: shared state {self.url} reachable again", file=sys.stderr, flush=True)
        self.failing = False
        sent = {f"{c['id']}@{c['start']}": c["delta"] for c in out}
        with self.lock:
            for r in reply.get("counters") or []:
                k = f"{r.get('id')}@{r.get('start')}"
                c = self.counters.get(k)
                try:
                    total = float(r.get("total"))
                except (TypeError, ValueError):
                    continue
                if c is not None and not math.isnan(total):
                    c[4] -= sent.get(k, 0)  # what arrived since the sync was sent stays pending
                    c[3] = total

    def start(self, done):
        def loop():
            while not done.wait(0.5):
                self.sync()
            self.sync()
        threading.Thread(target=loop, daemon=True).start()
