#!/usr/bin/env python3
"""TrueNAS -> Prometheus exporter (pool health/capacity, disk errors, scrubs, k8s datasets,
snapshot tasks, TrueNAS alerts).

Uses the JSON-RPC 2.0 websocket API (wss://<host>/api/current), not the REST API that
TrueNAS 26.04 removes. Read-only calls only; meant for an API key of a READONLY_ADMIN user.
Over plain ws:// TrueNAS revokes API keys, so only wss:// is supported.

Env:
  TRUENAS_HOST        e.g. 10.0.0.16
  TRUENAS_API_KEY_FILE  file holding the API key (rendered by the Vault agent)
  TRUENAS_VERIFY_TLS  "false" for the default self-signed cert (LAN only)
  DATASET_PREFIX      datasets to export per-dataset metrics for (default Share/k8s/vols/)
  INTERVAL            seconds between refreshes (default 60)
  PORT                listen port (default 9810)
"""
import json, os, ssl, threading, time, traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import websocket  # websocket-client

HOST = os.environ.get("TRUENAS_HOST", "10.0.0.16")
KEY_FILE = os.environ.get("TRUENAS_API_KEY_FILE", "/vault/secrets/truenas-api-key")
VERIFY = os.environ.get("TRUENAS_VERIFY_TLS", "false").lower() == "true"
PREFIX = os.environ.get("DATASET_PREFIX", "Share/k8s/vols/")
INTERVAL = int(os.environ.get("INTERVAL", "60"))
PORT = int(os.environ.get("PORT", "9810"))

_lock = threading.Lock()
_metrics_text = "# no data yet\n"


class RPC:
    def __init__(self):
        sslopt = {} if VERIFY else {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
        self.ws = websocket.create_connection(f"wss://{HOST}/api/current", timeout=30, sslopt=sslopt)
        self.n = 0

    def call(self, method, *params):
        self.n += 1
        self.ws.send(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": list(params)}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.n:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error'].get('message')} {msg['error'].get('data', {}).get('reason', '')}")
                return msg["result"]

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


def esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


class Out:
    def __init__(self):
        self.lines, self.seen = [], set()

    def add(self, name, value, help_, type_="gauge", **labels):
        if name not in self.seen:
            self.lines += [f"# HELP {name} {help_}", f"# TYPE {name} {type_}"]
            self.seen.add(name)
        lab = ",".join(f'{k}="{esc(v)}"' for k, v in labels.items())
        self.lines.append(f"{name}{{{lab}}} {float(value)}" if lab else f"{name} {float(value)}")

    def text(self):
        return "\n".join(self.lines) + "\n"


def ts(v):
    """TrueNAS returns datetimes as {'$date': ms}."""
    if isinstance(v, dict) and "$date" in v:
        return v["$date"] / 1000
    return None


def prop(d, key):
    p = d.get(key)
    if isinstance(p, dict):
        return p.get("parsed")
    return p


def collect():
    o = Out()
    t0 = time.time()
    rpc = RPC()
    try:
        key = open(KEY_FILE).read().strip()
        if not rpc.call("auth.login_with_api_key", key):
            raise RuntimeError("API key login refused")

        info = rpc.call("system.info")
        o.add("truenas_info", 1, "TrueNAS version/hostname", version=info.get("version", ""), hostname=info.get("hostname", ""))
        o.add("truenas_uptime_seconds", info.get("uptime_seconds", 0), "Seconds since TrueNAS booted")

        # ── pools ──
        for p in rpc.call("pool.query"):
            pl = {"pool": p["name"]}
            o.add("truenas_pool_healthy", 1 if p.get("healthy") else 0, "1 if ZFS reports the pool healthy (no device errors)", **pl)
            o.add("truenas_pool_status", 1, "Pool status (ONLINE/DEGRADED/...) and ZFS status code", status=p.get("status", ""),
                  status_code=p.get("status_code") or "OK", **pl)
            o.add("truenas_pool_size_bytes", p.get("size") or 0, "Raw pool size", **pl)
            o.add("truenas_pool_allocated_bytes", p.get("allocated") or 0, "Raw allocated space", **pl)
            o.add("truenas_pool_free_bytes", p.get("free") or 0, "Raw free space", **pl)
            scan = p.get("scan") or {}
            if scan:
                o.add("truenas_pool_scan_errors", scan.get("errors") or 0, "Errors found by the last scrub/resilver", function=scan.get("function", ""), **pl)
                o.add("truenas_pool_scan_running", 1 if scan.get("state") == "SCANNING" else 0, "1 while a scrub/resilver runs", **pl)
                end = ts(scan.get("end_time"))
                if end and scan.get("function") == "SCRUB":
                    o.add("truenas_pool_scrub_last_end_timestamp_seconds", end, "When the last scrub finished", **pl)

            def walk(node, vdev):
                st = node.get("stats") or {}
                if node.get("type") == "DISK":
                    dl = {**pl, "vdev": vdev, "disk": node.get("disk") or node.get("name", ""), "status": node.get("status", "")}
                    for kind in ("read", "write", "checksum"):
                        o.add("truenas_pool_disk_errors", st.get(f"{kind}_errors") or 0,
                              "Per-device ZFS error counters (cleared by zpool clear)", type=kind, **dl)
                for c in node.get("children") or []:
                    walk(c, vdev)

            for role, vdevs in (p.get("topology") or {}).items():
                for v in vdevs or []:
                    walk(v, f"{role}:{v.get('type')}:{v.get('name')}")

        # usable space of each pool's root dataset (after ZFS overhead, what apps can really use)
        for d in rpc.call("pool.dataset.query", [], {"extra": {"retrieve_children": False, "properties": ["used", "available"]}}):
            if "/" in d["id"]:
                continue
            o.add("truenas_pool_usable_used_bytes", prop(d, "used") or 0, "Used space of the pool's root dataset", pool=d["id"])
            o.add("truenas_pool_usable_available_bytes", prop(d, "available") or 0, "Space still available to datasets", pool=d["id"])

        # ── k8s volume datasets ──
        props = ["used", "usedbysnapshots", "usedbydataset", "refquota", "available", "compressratio"]
        for d in rpc.call("pool.dataset.query", [["id", "^", PREFIX]],
                          {"extra": {"retrieve_children": False, "properties": props}}):
            dl = {"dataset": d["id"], "volume": d["id"][len(PREFIX):]}
            o.add("truenas_dataset_used_bytes", prop(d, "used") or 0, "Dataset used incl. snapshots", **dl)
            o.add("truenas_dataset_used_by_snapshots_bytes", prop(d, "usedbysnapshots") or 0, "Space held only by snapshots", **dl)
            o.add("truenas_dataset_used_by_dataset_bytes", prop(d, "usedbydataset") or 0, "Live data (what refquota limits)", **dl)
            o.add("truenas_dataset_refquota_bytes", prop(d, "refquota") or 0, "refquota (= PVC size for democratic-csi)", **dl)
            cr = prop(d, "compressratio")
            if cr:
                o.add("truenas_dataset_compress_ratio", float(str(cr).rstrip("x")), "Compression ratio", **dl)

        # snapshots per dataset (names only)
        counts = {}
        for s in rpc.call("pool.snapshot.query", [["dataset", "^", PREFIX]], {"select": ["dataset"]}):
            counts[s["dataset"]] = counts.get(s["dataset"], 0) + 1
        for ds, n in counts.items():
            o.add("truenas_dataset_snapshots", n, "Number of snapshots of the dataset", dataset=ds, volume=ds[len(PREFIX):])

        # ── periodic snapshot tasks ──
        for t in rpc.call("pool.snapshottask.query"):
            st = t.get("state") or {}
            tl = {"task_id": t["id"], "dataset": t["dataset"], "naming_schema": t.get("naming_schema", "")}
            o.add("truenas_snapshot_task_enabled", 1 if t.get("enabled") else 0, "Snapshot task enabled", **tl)
            o.add("truenas_snapshot_task_state", 1, "Snapshot task last state (FINISHED/ERROR/PENDING/RUNNING)", state=st.get("state", "UNKNOWN"), **tl)
            when = ts(st.get("datetime"))
            if when:
                o.add("truenas_snapshot_task_last_run_timestamp_seconds", when, "When the task last ran", **tl)

        # ── TrueNAS alerts ──
        agg = {}
        for a in rpc.call("alert.list"):
            k = (a.get("level", ""), a.get("klass", ""), "true" if a.get("dismissed") else "false")
            agg[k] = agg.get(k, 0) + 1
        for (lvl, klass, dis), n in agg.items():
            o.add("truenas_alerts", n, "Active TrueNAS alerts by level/class (dismissed ones included, labelled)", level=lvl, klass=klass, dismissed=dis)

        o.add("truenas_up", 1, "1 if the last collection succeeded")
    except Exception as e:
        traceback.print_exc()
        o = Out()
        o.add("truenas_up", 0, "1 if the last collection succeeded")
        o.add("truenas_collect_error", 1, "Last collection error", error=str(e)[:200])
    finally:
        rpc.close()
    o.add("truenas_collect_duration_seconds", time.time() - t0, "Time the last collection took")
    o.add("truenas_collect_timestamp_seconds", time.time(), "When the last collection ran")
    return o.text()


def loop():
    global _metrics_text
    while True:
        try:
            txt = collect()
        except Exception as e:  # connection errors etc.
            traceback.print_exc()
            txt = f'# HELP truenas_up 1 if the last collection succeeded\n# TYPE truenas_up gauge\ntruenas_up 0\ntruenas_collect_timestamp_seconds {time.time()}\n'
        with _lock:
            _metrics_text = txt
        time.sleep(INTERVAL)


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/metrics", "/"):
            self.send_response(404); self.end_headers(); return
        with _lock:
            body = _metrics_text.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    if os.environ.get("ONESHOT"):
        print(collect(), end="")
    else:
        threading.Thread(target=loop, daemon=True).start()
        ThreadingHTTPServer(("", PORT), H).serve_forever()
