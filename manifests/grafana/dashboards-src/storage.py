#!/usr/bin/env python3
"""Builds the 'Storage' Grafana dashboard (uid: storage) as JSON on stdout.

Not applied by kustomize. After editing, regenerate the storage.json key in
manifests/grafana/provisioning.yaml (ConfigMap grafana-dashboards):
    python3 manifests/grafana/dashboards-src/storage.py > /tmp/storage.json
then replace the `storage.json: '...'` line with the new JSON (single quotes doubled for YAML).
"""
import json

DS = {"type": "prometheus", "uid": "prometheus-gitops"}
K = "namespace, persistentvolumeclaim"

# Every PVC-level query is joined to kube_persistentvolumeclaim_info so it carries the
# same labels (namespace, persistentvolumeclaim, storageclass, volumename) and honours the
# $namespace / $storageclass variables. The table's "merge" transformation needs equal label sets.
INFO = (f'max by ({K}, storageclass, volumename) '
        f'(kube_persistentvolumeclaim_info{{namespace=~"$namespace", storageclass=~"$storageclass"}})')


def pvc(expr):
    return f'max by ({K}) ({expr}) * on ({K}) group_left (storageclass, volumename) {INFO}'


USED = "kubelet_volume_stats_used_bytes"
CAP = "kubelet_volume_stats_capacity_bytes"
AVAIL = "kubelet_volume_stats_available_bytes"
PCT = f"{USED} / {CAP} * 100"
DAYS_LEFT = f"({AVAIL} / -deriv({AVAIL}[1d])) / 86400 > 0 < 3650"

PCT_THRESH = {"mode": "absolute", "steps": [
    {"color": "green", "value": None}, {"color": "orange", "value": 85}, {"color": "red", "value": 95}]}

_id = 0


def nid():
    global _id
    _id += 1
    return _id


def target(expr, ref, legend="", instant=False, fmt="time_series"):
    t = {"datasource": DS, "editorMode": "code", "expr": expr, "refId": ref, "legendFormat": legend}
    if instant:
        t.update({"instant": True, "range": False, "format": "table"})
    else:
        t.update({"range": True, "format": fmt})
    return t


def stat(title, expr, x, w, unit="none", thresholds=None, desc="", decimals=None, color_mode="value",
         y=0, h=4, mappings=None, legend="", text_mode="value"):
    fd = {"unit": unit, "color": {"mode": "thresholds"},
          "thresholds": thresholds or {"mode": "absolute", "steps": [{"color": "text", "value": None}]}}
    if decimals is not None:
        fd["decimals"] = decimals
    if mappings:
        fd["mappings"] = mappings
    return {"type": "stat", "title": title, "description": desc, "id": nid(), "datasource": DS,
            "gridPos": {"h": h, "w": w, "x": x, "y": y},
            "fieldConfig": {"defaults": fd, "overrides": []},
            "options": {"colorMode": color_mode, "graphMode": "none", "justifyMode": "center", "textMode": text_mode,
                        "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}},
            "targets": [target(expr, "A", legend, instant=True)]}


def table(title, targets, x, y, w, h, organize, overrides=(), desc="", sort=None):
    tr = [{"id": "merge", "options": {}}, {"id": "organize", "options": organize}]
    if sort:
        tr.append({"id": "sortBy", "options": {"sort": [sort]}})
    return {"type": "table", "title": title, "description": desc, "id": nid(), "datasource": DS,
            "gridPos": {"h": h, "w": w, "x": x, "y": y}, "targets": targets, "transformations": tr,
            "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}},
                                         "thresholds": {"mode": "absolute", "steps": [{"color": "text", "value": None}]}},
                            "overrides": list(overrides)},
            "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}}}


def ts(title, exprs, y, h, x, w, unit, desc="", thresholds=None, legend_calcs=("lastNotNull", "max"), maxv=None, minv=None):
    fd = {"unit": unit, "color": {"mode": "palette-classic"},
          "custom": {"drawStyle": "line", "lineWidth": 2, "fillOpacity": 0, "showPoints": "never", "spanNulls": True,
                     "thresholdsStyle": {"mode": "line+area" if thresholds else "off"}}}
    if thresholds:
        fd["thresholds"] = thresholds
    if maxv is not None:
        fd["max"] = maxv
    if minv is not None:
        fd["min"] = minv
    return {"type": "timeseries", "title": title, "description": desc, "id": nid(), "datasource": DS,
            "gridPos": {"h": h, "w": w, "x": x, "y": y},
            "fieldConfig": {"defaults": fd, "overrides": []},
            "options": {"legend": {"displayMode": "table", "placement": "right", "showLegend": True,
                                   "calcs": list(legend_calcs), "sortBy": "Last *", "sortDesc": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}},
            "targets": [target(e, chr(65 + i), lg) for i, (e, lg) in enumerate(exprs)]}


def override(name, props):
    return {"matcher": {"id": "byName", "options": name}, "properties": [{"id": k, "value": v} for k, v in props.items()]}


panels = []

# ── Row 0: headline stats ────────────────────────────────────────────────────────────
TN_JOIN = f'* on ({K}) group_left max by ({K}) (kube_persistentvolumeclaim_info{{storageclass="truenas-nfs"}})'
panels += [
    stat("truenas-nfs volumes", 'count(kube_persistentvolumeclaim_info{storageclass="truenas-nfs"})', 0, 3,
         desc="PVCs on the democratic-csi truenas-nfs class (the default)."),
    stat("Allocated", f'sum(max by ({K}) (kube_persistentvolumeclaim_resource_requests_storage_bytes) {TN_JOIN})',
         3, 3, "bytes", desc="Sum of requested sizes (TrueNAS refquotas) of truenas-nfs PVCs."),
    stat("Used", f'sum(max by ({K}) ({USED}) {TN_JOIN})', 6, 3, "bytes",
         desc="Actual data on mounted truenas-nfs PVCs (TrueNAS compression makes this lower than what apps wrote)."),
    stat("Fullest volume", f'max(max by ({K}) ({PCT}))', 9, 3, "percent", PCT_THRESH, decimals=0,
         desc="Highest usage of any mounted PVC. Alerts: PVCFillingUp >85%, PVCAlmostFull >95%.",
         color_mode="background"),
    stat("Volumes over 85%", f'count(max by ({K}) ({PCT}) > 85) or vector(0)', 12, 3, "none",
         {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "orange", "value": 1}]},
         color_mode="background"),
    stat("Storage alerts firing",
         'count(ALERTS{alertname=~"PVC.*", alertstate="firing"}) or vector(0)', 15, 3, "none",
         {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]},
         desc="PVCFillingUp, PVCAlmostFull, PVCWillFillIn3Days, PVCInodesFilling.", color_mode="background"),
    stat("Old nfs-storage PVCs left", 'count(kube_persistentvolumeclaim_info{storageclass="nfs-storage"}) or vector(0)',
         18, 3, "none", {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "blue", "value": 1}]},
         desc="Pre-migration copies kept for rollback until 2027-01-01 (homelab/ops#42), plus hf-cache-pvc.",
         color_mode="background"),
    stat("Unmounted PVCs",
         f'count(max by ({K}) (kube_persistentvolumeclaim_info) unless on ({K}) '
         f'max by ({K}) (kube_pod_spec_volumes_persistentvolumeclaims_info)) or vector(0)',
         21, 3, "none", desc="PVCs no pod uses (old migration copies, stopped apps like ollama)."),
]

# ── TrueNAS (INFNAS) section, from monitoring/truenas-exporter (homelab/ops#46) ─────────
TN_Y, TN_H = 4, 12
RED_GREEN = [{"type": "value", "options": {"0": {"text": "Device errors", "color": "red", "index": 0},
                                           "1": {"text": "Healthy", "color": "green", "index": 1}}}]
POOL_PCT = "truenas_pool_usable_used_bytes / (truenas_pool_usable_used_bytes + truenas_pool_usable_available_bytes) * 100"
panels += [
    stat("Pool health", "min(truenas_pool_healthy)", 0, 3, y=TN_Y, mappings=RED_GREEN, color_mode="background",
         thresholds={"mode": "absolute", "steps": [{"color": "red", "value": None}, {"color": "green", "value": 1}]},
         desc="ZFS 'healthy' flag of the INFNAS pool(s). Device errors = ZFS saw a read/write/checksum error (alert TrueNASPoolUnhealthy)."),
    stat("Pool status", "truenas_pool_status", 3, 4, y=TN_Y, legend="{{pool}}: {{status}} · {{status_code}}", text_mode="name",
         desc="ZFS pool state and status code (OK when there is none)."),
    stat("Pool used", f"max({POOL_PCT})", 7, 3, "percent", y=TN_Y, decimals=1, color_mode="background",
         thresholds={"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "orange", "value": 70}, {"color": "red", "value": 80}]},
         desc="Usable space used on the pool (live data + snapshots, all shares). Alert at 80%."),
    stat("Pool free", "sum(truenas_pool_usable_available_bytes)", 10, 3, "bytes", y=TN_Y,
         desc="Space still available to datasets."),
    stat("Last scrub", "time() - max(truenas_pool_scrub_last_end_timestamp_seconds)", 13, 3, "s", y=TN_Y, decimals=0,
         thresholds={"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "orange", "value": 40 * 86400}]},
         desc="Time since the last scrub finished (task: every 35 days; alert after 40)."),
    stat("Snapshot space", "sum(truenas_dataset_used_by_snapshots_bytes)", 16, 3, "bytes", y=TN_Y,
         desc="Space held only by snapshots of the k8s volumes (counts against the pool, not PVC quotas)."),
    stat("TrueNAS critical alerts", 'sum(truenas_alerts{level=~"CRITICAL|ALERT|EMERGENCY"}) or vector(0)', 19, 3, "none", y=TN_Y,
         color_mode="background", thresholds={"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]},
         desc="TrueNAS's own alerts, including dismissed ones."),
    stat("Exporter", "max(truenas_up) or vector(0)", 22, 2, y=TN_Y, color_mode="background",
         mappings=[{"type": "value", "options": {"0": {"text": "DOWN", "color": "red", "index": 0}, "1": {"text": "up", "color": "green", "index": 1}}}],
         thresholds={"mode": "absolute", "steps": [{"color": "red", "value": None}, {"color": "green", "value": 1}]},
         desc="monitoring/truenas-exporter last collection succeeded."),
]
DK = "pool, disk, vdev, status"
panels += [
    table("Pool disks (ZFS error counters)",
          [target(f'max by ({DK}) (truenas_pool_disk_errors{{type="{t}"}})', t, instant=True) for t in ("read", "write", "checksum")],
          0, TN_Y + 4, 9, 8,
          {"excludeByName": {"Time": True}, "indexByName": {"pool": 0, "disk": 1, "status": 2, "Value #read": 3, "Value #write": 4, "Value #checksum": 5, "vdev": 6},
           "renameByName": {"pool": "Pool", "disk": "Disk", "status": "State", "Value #read": "Read err", "Value #write": "Write err",
                            "Value #checksum": "Checksum err", "vdev": "vdev"}},
          [override(n, {"custom.cellOptions": {"type": "color-background", "mode": "basic"},
                        "thresholds": {"mode": "absolute", "steps": [{"color": "transparent", "value": None}, {"color": "red", "value": 1}]}})
           for n in ("Read err", "Write err", "Checksum err")],
          desc="Counters stay until `zpool clear`. INFNAS disks are virtual (Proxmox): errors usually mean I/O trouble on the host's storage."),
    table("Snapshot tasks",
          [target('max by (task_id, naming_schema, state) (truenas_snapshot_task_state)', "state", instant=True),
           target('max by (task_id, naming_schema) (time() - truenas_snapshot_task_last_run_timestamp_seconds)', "age", instant=True)],
          9, TN_Y + 4, 8, 8,
          {"excludeByName": {"Time": True, "Value #state": True},
           "indexByName": {"task_id": 0, "naming_schema": 1, "state": 2, "Value #age": 3},
           "renameByName": {"task_id": "Task", "naming_schema": "Schedule", "state": "Last state", "Value #age": "Last run"}},
          [override("Last run", {"unit": "s", "decimals": 0}),
           override("Last state", {"custom.cellOptions": {"type": "color-text"},
                                   "mappings": [{"type": "value", "options": {"FINISHED": {"color": "green", "index": 0},
                                                                              "ERROR": {"color": "red", "index": 1},
                                                                              "PENDING": {"color": "blue", "index": 2, "text": "PENDING (not run yet)"}}}]})],
          desc="TrueNAS periodic snapshot tasks on Share/k8s/vols (hourly kept 2d, daily kept 14d)."),
    table("TrueNAS alerts",
          [target('sum by (level, klass, dismissed) (truenas_alerts)', "a", instant=True)],
          17, TN_Y + 4, 7, 8,
          {"excludeByName": {"Time": True}, "indexByName": {"level": 0, "klass": 1, "dismissed": 2, "Value": 3},
           "renameByName": {"level": "Level", "klass": "Alert", "dismissed": "Dismissed", "Value": "Count"}},
          [override("Level", {"custom.cellOptions": {"type": "color-text"},
                              "mappings": [{"type": "value", "options": {"CRITICAL": {"color": "red", "index": 0},
                                                                         "WARNING": {"color": "orange", "index": 1},
                                                                         "INFO": {"color": "blue", "index": 2}}}]})],
          desc="Active alerts in the TrueNAS UI (bell icon). Dismissed ones are still listed here.", sort={"field": "Level"}),
]


def _shift(ps, dy):
    for pnl in ps:
        pnl["gridPos"]["y"] += dy


_before_tn = len(panels)


def by_pv(metric):
    """TrueNAS per-dataset metric (label volume = PV name) re-labelled onto the PVC label set."""
    return (f'max by ({K}, storageclass, volumename) (label_replace({metric}, "volumename", "$1", "volume", "(.*)") '
            f'* on (volumename) group_left ({K}, storageclass) {INFO})')


# ── Row 1: per-volume table ──────────────────────────────────────────────────────────
table_targets = [
    target(INFO, "info", instant=True),
    target(pvc("kube_persistentvolumeclaim_resource_requests_storage_bytes"), "size", instant=True),
    target(pvc(USED), "used", instant=True),
    target(pvc(AVAIL), "free", instant=True),
    target(pvc(PCT), "pct", instant=True),
    target(pvc(f"{USED} - {USED} offset 7d"), "growth", instant=True),
    target(pvc(DAYS_LEFT), "days", instant=True),
    target(pvc("kube_pod_spec_volumes_persistentvolumeclaims_info"), "pods", instant=True),
    target(by_pv("truenas_dataset_snapshots"), "snaps", instant=True),
    target(by_pv("truenas_dataset_used_by_snapshots_bytes"), "snapspace", instant=True),
]
# "pods" must count pods, not take max: redo it without the max-by wrapper
table_targets[-1]["expr"] = (f'count by ({K}) (kube_pod_spec_volumes_persistentvolumeclaims_info) '
                             f'* on ({K}) group_left (storageclass, volumename) {INFO}')

panels.append({
    "type": "table", "title": "Volumes", "id": nid(), "datasource": DS,
    "description": "Every PVC. Usage columns are empty for volumes no pod mounts (kubelet only reports mounted "
                   "volumes). 'Days until full' uses the last day's trend and is blank when usage is flat or "
                   "shrinking. 'TrueNAS dataset' = Share/k8s/vols/<this> for truenas-nfs volumes.",
    "gridPos": {"h": 14, "w": 24, "x": 0, "y": 4},
    "targets": table_targets,
    "transformations": [
        {"id": "merge", "options": {}},
        {"id": "organize", "options": {
            "excludeByName": {"Time": True, "Value #info": True},
            "indexByName": {"namespace": 0, "persistentvolumeclaim": 1, "storageclass": 2, "Value #pods": 3,
                            "Value #size": 4, "Value #used": 5, "Value #free": 6, "Value #pct": 7,
                            "Value #growth": 8, "Value #days": 9, "Value #snaps": 10, "Value #snapspace": 11,
                            "volumename": 12},
            "renameByName": {"namespace": "Namespace", "persistentvolumeclaim": "PVC", "storageclass": "Class",
                             "Value #pods": "Pods", "Value #size": "Size", "Value #used": "Used",
                             "Value #free": "Free", "Value #pct": "Use %", "Value #growth": "Growth 7d",
                             "Value #days": "Days until full", "Value #snaps": "Snapshots",
                             "Value #snapspace": "Snapshot space", "volumename": "TrueNAS dataset / PV"}}},
        {"id": "sortBy", "options": {"sort": [{"field": "Use %", "desc": True}]}},
    ],
    "fieldConfig": {
        "defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}, "filterable": True},
                     "thresholds": {"mode": "absolute", "steps": [{"color": "text", "value": None}]}},
        "overrides": [
            override("Size", {"unit": "bytes", "custom.width": 90}),
            override("Used", {"unit": "bytes", "custom.width": 90}),
            override("Free", {"unit": "bytes", "custom.width": 90}),
            override("Growth 7d", {"unit": "bytes", "custom.width": 100}),
            override("Snapshots", {"custom.width": 90}),
            override("Snapshot space", {"unit": "bytes", "custom.width": 120}),
            override("Pods", {"custom.width": 60,
                              "mappings": [{"type": "special", "options": {"match": "null", "result": {"text": "unused", "color": "blue"}}}],
                              "custom.cellOptions": {"type": "color-text"}, "color": {"mode": "fixed", "fixedColor": "text"}}),
            override("Use %", {"unit": "percent", "min": 0, "max": 100, "decimals": 1, "thresholds": PCT_THRESH,
                               "custom.cellOptions": {"type": "gauge", "mode": "basic", "valueDisplayMode": "text"},
                               "custom.width": 220}),
            override("Days until full", {"unit": "d", "decimals": 0, "custom.width": 120,
                                         "thresholds": {"mode": "absolute", "steps": [
                                             {"color": "red", "value": None}, {"color": "orange", "value": 3},
                                             {"color": "green", "value": 14}]},
                                         "custom.cellOptions": {"type": "color-text"}}),
            override("Class", {"custom.width": 110,
                               "mappings": [{"type": "value", "options": {
                                   "truenas-nfs": {"color": "green", "index": 0},
                                   "nfs-storage": {"color": "blue", "index": 1, "text": "nfs-storage (old)"}}}],
                               "custom.cellOptions": {"type": "color-text"}}),
        ]},
    "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}},
})

# ── Row 2+: trends ───────────────────────────────────────────────────────────────────
LEG = "{{namespace}}/{{persistentvolumeclaim}}"
panels += [
    ts("Usage % over time", [(pvc(PCT), LEG)], 18, 9, 0, 12, "percent",
       desc="Dashed areas: 85% (PVCFillingUp) and 95% (PVCAlmostFull).", thresholds=PCT_THRESH, maxv=100, minv=0),
    ts("Used space over time", [(f"topk(10, {pvc(USED)})", LEG)], 18, 9, 12, 12, "bytes",
       desc="The 10 largest volumes."),
    ts("Growth rate (per day)", [(pvc(f"deriv({USED}[6h]) * 86400"), LEG)], 27, 8, 0, 12, "bytes",
       desc="How fast each volume is growing, from the last 6h trend (negative = shrinking, e.g. retention cleanup)."),
    ts("Inode usage %", [(pvc("kubelet_volume_stats_inodes_used / kubelet_volume_stats_inodes * 100"), LEG)],
       27, 8, 12, 12, "percent", desc="Running out of inodes fails writes even with free space. Alert at 90%.",
       thresholds={"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": 90}]},
       minv=0),
    ts("TrueNAS pool space", [("truenas_pool_usable_used_bytes", "{{pool}} used"),
                              ("truenas_pool_usable_available_bytes", "{{pool}} available")], 35, 8, 0, 12, "bytes",
       desc="Usable space of the INFNAS pool (all shares, incl. snapshots)."),
    ts("Snapshot space by volume", [(f"topk(10, {by_pv('truenas_dataset_used_by_snapshots_bytes')})", LEG)], 35, 8, 12, 12, "bytes",
       desc="Space held only by snapshots, per volume (the 10 largest). Grows with churn (e.g. Prometheus TSDB compaction)."),
]

_shift(panels[_before_tn:], TN_H)

dashboard = {
    "uid": "storage", "title": "Storage", "tags": ["storage", "truenas", "kubernetes"], "editable": True,
    "description": "Kubernetes volumes and the INFNAS pool (democratic-csi truenas-nfs, truenas-exporter). Built from manifests/grafana/provisioning.yaml; edits in the UI are not kept.",
    "timezone": "browser", "refresh": "1m", "schemaVersion": 39, "graphTooltip": 1,
    "time": {"from": "now-7d", "to": "now"},
    "links": [{"title": "TrueNAS (INFNAS)", "type": "link", "url": "https://10.0.0.16/ui/datasets", "targetBlank": True,
               "icon": "external link", "tooltip": "Datasets → Share/k8s/vols (snapshots, restore)"}],
    "templating": {"list": [
        {"name": "namespace", "label": "Namespace", "type": "query", "datasource": DS,
         "query": {"query": "label_values(kube_persistentvolumeclaim_info, namespace)", "refId": "ns"},
         "definition": "label_values(kube_persistentvolumeclaim_info, namespace)",
         "multi": True, "includeAll": True, "allValue": ".*", "refresh": 2, "sort": 1,
         "current": {"selected": True, "text": ["All"], "value": ["$__all"]}},
        {"name": "storageclass", "label": "Class", "type": "query", "datasource": DS,
         "query": {"query": "label_values(kube_persistentvolumeclaim_info, storageclass)", "refId": "sc"},
         "definition": "label_values(kube_persistentvolumeclaim_info, storageclass)",
         "multi": True, "includeAll": True, "allValue": ".*", "refresh": 2, "sort": 1,
         "current": {"selected": True, "text": ["All"], "value": ["$__all"]}},
    ]},
    "panels": panels,
}
print(json.dumps(dashboard, separators=(",", ":")))
