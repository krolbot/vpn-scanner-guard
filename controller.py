#!/usr/bin/python3
"""One controller, one validated data artifact, the enrolled Strike fleet."""

import datetime
import fcntl
import hashlib
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from build_artifact import artifact, build_targets, rules
from guard_common import reject_overlap, validate

CODE = pathlib.Path(__file__).resolve().parent
ROOT = pathlib.Path.home() / "vpn-projects/strike-vpn/scanner-guard"
MAIN = "strike-main-server"
SSH = [
    "ssh",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "ConnectTimeout=12",
    "-o",
    "IdentitiesOnly=yes",
    "-o",
    "IdentityAgent=none",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
]


def invoke(args, text=None, timeout=120):
    p = subprocess.run(
        args, input=text, text=True, capture_output=True, timeout=timeout
    )
    if p.returncode:
        raise RuntimeError("step_failed_" + args[0])
    return p.stdout


def save(name, value):
    fd, tmp = tempfile.mkstemp(dir=ROOT, prefix="." + name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(value, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, ROOT / name)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def panel():
    nodes = json.loads(invoke(["remna-api", "-p", "strike-vpn", "get", "/api/nodes"]))[
        "response"
    ]
    if not nodes or any(
        not n["uuid"] or not re.fullmatch("[A-Za-z0-9_-]+", n["name"]) for n in nodes
    ):
        raise ValueError("invalid_fleet")
    for key in ("uuid", "name", "address"):
        if len({n[key] for n in nodes}) != len(nodes):
            raise ValueError("ambiguous_fleet")
    if any(n["isDisabled"] or n["isConnecting"] or not n["isConnected"] for n in nodes):
        raise RuntimeError("panel_health")
    return sorted(nodes, key=lambda n: n["uuid"])


def bindings(nodes, inventory):
    if (
        inventory["project"] != "strike-vpn"
        or inventory["main_server"]["ssh_alias"] != MAIN
        or inventory["ssh_aliases"]["panel"] != MAIN
    ):
        raise ValueError("project_identity")
    result = {}
    for n in nodes:
        found = [
            a
            for a in inventory["ssh_aliases"]["nodes"]
            if (inventory["nodes_meta"].get(a, {}).get("remnawave") or {}).get(
                "node_uuid"
            )
            == n["uuid"]
        ]
        if len(found) != 1 or not re.fullmatch(
            "strike-vpn-node-[a-zA-Z0-9-]+", found[0]
        ):
            raise ValueError("unmapped_or_duplicate_uuid")
        a = found[0]
        meta = inventory["nodes_meta"][a]
        if meta["remnawave"]["node_name"] != n["name"] or meta[
            "ip"
        ] != socket.gethostbyname(n["address"]):
            raise ValueError("inventory_endpoint")
        result[n["uuid"]] = a
    return result


def endpoint(alias, expected):
    cfg = dict(
        x.split(" ", 1) for x in invoke(SSH + ["-G", alias]).splitlines() if " " in x
    )
    if (
        cfg["user"] != "root"
        or not cfg.get("identityfile")
        or socket.gethostbyname(cfg["hostname"]) != expected
    ):
        raise RuntimeError("ssh_endpoint")


def inspect_fleet():
    inventory = json.loads((ROOT.parent / "inventory.json").read_text())
    nodes = panel()
    aliases = bindings(nodes, inventory)
    main = inventory["main_server"]["ip"]
    endpoint(MAIN, main)

    def inspect(n):
        alias = aliases[n["uuid"]]
        endpoint(alias, inventory["nodes_meta"][alias]["ip"])
        row = json.loads(
            invoke(SSH + [alias, "python3 -"], (CODE / "preflight.py").read_text())
        )
        if (
            row["uid"]
            or row["failed_units"]["out"].strip()
            or any(
                row[k]["rc"]
                for k in (
                    "iptables",
                    "ip6tables",
                    "ufw_status",
                    "ufw_service",
                    "failed_units",
                )
            )
        ):
            raise RuntimeError("preflight_health")
        if not {"remnanode", "caddy"} <= {
            c["name"] for c in row["containers"] if c["running"]
        }:
            raise RuntimeError("container_health")
        if (
            "Status: active" not in row["ufw_status"]["out"]
            or "ENABLED=yes" not in row["before_files"]["/etc/ufw/ufw.conf"]
            or "ActiveState=active" not in row["ufw_service"]["out"]
        ):
            raise RuntimeError("ufw_health")
        return dict(row, alias=alias, node=n["name"])

    with ThreadPoolExecutor(4) as pool:
        rows = list(pool.map(inspect, nodes))
    targets, protected = build_targets(rows, nodes, main)
    if len({t["ip"] for t in targets}) != len(nodes):
        raise RuntimeError("duplicate_endpoint")
    for t, row in zip(targets, rows):
        check_listeners(t, row)
    return targets, protected, {r["node"]: r for r in rows}


def check_listeners(t, row):
    ports = {
        (x[0], x[4].rsplit(":", 1)[-1])
        for line in row["listeners"].splitlines()
        if len(x := line.split()) >= 5 and not x[4].startswith(("127.", "[::1]"))
    }
    if not all(
        (proto, str(port)) in ports
        for proto in ("tcp", "udp")
        for port in t["policy"][proto]
    ):
        raise RuntimeError("listener_missing")


def enrolled(accepted, live):
    old = {t["uuid"]: t for t in accepted}
    if (
        not old
        or len(old) != len(accepted)
        or len({t["uuid"] for t in live}) != len(live)
    ):
        raise ValueError("invalid_enrollment")
    active = []
    pending = []
    for t in live:
        if t["uuid"] not in old:
            pending.append(t["node"])
            continue
        if old[t["uuid"]] != t:
            raise RuntimeError("review_changed_target")
        active.append(t)
    if len(active) != len(old):
        raise RuntimeError("review_removed_target")
    return active, pending


def probes(targets):
    code = "TARGETS=" + repr(targets) + "\n" + (CODE / "probe_checker.py").read_text()
    # JSON data is embedded as a Python literal, never in a shell command.
    response = json.loads(invoke(SSH + [MAIN, "python3 -"], code, timeout=240))
    if not response["ok"] or response["nodes"] != len(targets):
        raise RuntimeError("probe_coverage")
    return response


def remote_verify(t):
    result = json.loads(
        invoke(
            SSH + [t["alias"], "python3 -"],
            (CODE / "verify_node.py").read_text(),
            timeout=90,
        )
    )
    if not result["ok"] or result["failed_units"].strip():
        raise RuntimeError("node_health")
    if result["policy"] != t["policy"]:
        raise RuntimeError("node_policy_drift")
    expected = {
        "/usr/local/libexec/strike-rkn-apply": "node_apply.py",
        "/usr/local/lib/strike-rkn/guard_common.py": "guard_common.py",
    }
    for remote, local in expected.items():
        if (
            result["script_hashes"][remote]
            != hashlib.sha256((CODE / local).read_bytes()).hexdigest()
        ):
            raise RuntimeError("node_code_drift")
    check_listeners(t, result)
    for f in (4, 6):
        if result["rules"][str(f)] != rules(f, t["policy"]):
            raise RuntimeError("selector_mismatch")
    return result


def code_hashes():
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(CODE.glob("*.py"))
    }


def send_data(t, data, baseline):
    result = json.loads(
        invoke(
            SSH + [t["alias"], "python3 /usr/local/libexec/strike-rkn-apply refresh"],
            json.dumps(data),
        )
    )
    after = remote_verify(t)
    if (
        not result["ok"]
        or after["artifact_id"] != data["artifact_id"]
        or after["containers"] != baseline["containers"]
    ):
        raise RuntimeError("node_postcheck")
    return after


def refresh():
    manifest_bytes = (ROOT / "manifest.json").read_bytes()
    if (ROOT / "CHECKSUMS").read_text().splitlines()[0] != hashlib.sha256(
        manifest_bytes
    ).hexdigest() + "  manifest.json":
        raise RuntimeError("manifest_hash")
    manifest = json.loads(manifest_bytes)
    if manifest["files"] != code_hashes():
        raise RuntimeError("controller_code_drift")
    previous = validate(json.loads((ROOT / "artifact.json").read_text()))
    if manifest["protected_inventory_hash"] != previous["protected_hash"]:
        raise RuntimeError("protected_inventory_drift")
    live, protected, _ = inspect_fleet()
    targets, pending = enrolled(manifest["targets"], live)
    candidate = artifact(previous["protected"], previous)
    # Additional approved inventory addresses must be safe even before enrollment.
    reject_overlap(previous["lists"], protected)
    reject_overlap(candidate["lists"], protected)
    before = {t["node"]: remote_verify(t) for t in targets}
    if any(v["artifact_id"] != previous["artifact_id"] for v in before.values()):
        raise RuntimeError("fleet_artifact_drift")
    baseline = probes(targets)
    done = []
    reports = []
    try:
        for t in targets:
            done.append(t)
            after = send_data(t, candidate, before[t["node"]])
            reports.append(
                {
                    "node": t["node"],
                    "artifact_id": after["artifact_id"],
                    "counts": after["counts"],
                }
            )
        if inspect_fleet()[:2] != (live, protected):
            raise RuntimeError("topology_changed_during_run")
        final = probes(targets)
        if final["route_count"] != baseline["route_count"]:
            raise RuntimeError("route_count_changed")
        save("artifact.json", candidate)
    except Exception:
        failed = []
        for t in reversed(done):
            try:
                send_data(t, previous, before[t["node"]])
            except Exception:
                failed.append(t["node"])
        save(
            "rollback-status.json",
            {"failed_nodes": failed, "target_artifact_id": previous["artifact_id"]},
        )
        raise
    report = {
        "ok": not pending and protected == previous["protected"],
        "data_updated": True,
        "last_checked_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "revision": candidate["source"]["revision"],
        "artifact_id": candidate["artifact_id"],
        "nodes": reports,
        "checker_routes": final["route_count"],
        "source_counts": {f: len(v) for f, v in candidate["lists"].items()},
        "code_self_update": False,
        "pending_enrollment": pending,
        "topology_review": protected != previous["protected"],
    }
    save("refresh-status.json", report)
    print(json.dumps(report))
    if pending or report["topology_review"]:
        raise RuntimeError("topology_review_required")


def lock_run():
    lock = open(ROOT / "refresh.lock", "a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return lock


if __name__ == "__main__":
    try:
        with lock_run():
            refresh()
    except Exception as e:
        reason = (
            str(e)
            if isinstance(e, (RuntimeError, ValueError))
            and re.fullmatch("[a-z0-9_-]{1,60}", str(e))
            else "unexpected_failure"
        )
        result = {
            "ok": False,
            "failed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "error_class": type(e).__name__,
            "reason": reason,
        }
        save("refresh-failure.json", result)
        print(json.dumps(result))
        sys.exit(1)
