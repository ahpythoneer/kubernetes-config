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


def stat(title, expr, x, w, unit="none", thresholds=None, desc="", decimals=None, color_mode="value"):
    fd = {"unit": unit, "color": {"mode": "thresholds"},
          "thresholds": thresholds or {"mode": "absolute", "steps": [{"color": "text", "value": None}]}}
    if decimals is not None:
        fd["decimals"] = decimals
    return {"type": "stat", "title": title, "description": desc, "id": nid(), "datasource": DS,
            "gridPos": {"h": 4, "w": w, "x": x, "y": 0},
            "fieldConfig": {"defaults": fd, "overrides": []},
            "options": {"colorMode": color_mode, "graphMode": "none", "justifyMode": "center", "textMode": "value",
                        "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}},
            "targets": [target(expr, "A", instant=True)]}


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
                            "Value #growth": 8, "Value #days": 9, "volumename": 10},
            "renameByName": {"namespace": "Namespace", "persistentvolumeclaim": "PVC", "storageclass": "Class",
                             "Value #pods": "Pods", "Value #size": "Size", "Value #used": "Used",
                             "Value #free": "Free", "Value #pct": "Use %", "Value #growth": "Growth 7d",
                             "Value #days": "Days until full", "volumename": "TrueNAS dataset / PV"}}},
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
]

dashboard = {
    "uid": "storage", "title": "Storage", "tags": ["storage", "truenas", "kubernetes"], "editable": True,
    "description": "Kubernetes volumes on TrueNAS (democratic-csi truenas-nfs). Built from manifests/grafana/provisioning.yaml; edits in the UI are not kept.",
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
