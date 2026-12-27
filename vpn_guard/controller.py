"""One controller, one validated data artifact, one enrolled fleet."""

import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor

from .build_artifact import artifact, build_targets, node_code, rules
from .guard_common import reject_overlap, validate
from .project import CODE, Project, config_dir, identifier

SSH = [
    "ssh",
    "-o",
    "BatchMode=yes",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "ForwardAgent=no",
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
        if args[0] == "ssh":
            raise RuntimeError(
                "ssh_connection_failed"
                if p.returncode == 255
                else "remote_check_failed"
            )
        raise RuntimeError("step_failed_" + args[0])
    return p.stdout


def save(project, name, value):
    fd, tmp = tempfile.mkstemp(dir=project.root, prefix="." + name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(value, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, project.root / name)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def panel(project):
    nodes = json.loads(invoke(["remna-api", "-p", project.name, "get", "/api/nodes"]))[
        "response"
    ]
    if not nodes or any(
        not n["uuid"] or not re.fullmatch("[A-Za-z0-9][A-Za-z0-9 _-]*", n["name"]) for n in nodes
    ):
        raise ValueError("invalid_fleet")
    for key in ("uuid", "name", "address"):
        if len({n[key] for n in nodes}) != len(nodes):
            raise ValueError("ambiguous_fleet")
    down = [
        n for n in nodes if n["isDisabled"] or n["isConnecting"] or not n["isConnected"]
    ]
    if len(down) == len(nodes):
        raise RuntimeError("panel_health")
    serving = [n for n in nodes if n not in down]
    return sorted(serving, key=lambda n: n["uuid"]), sorted(
        ({"uuid": n["uuid"], "node": n["name"], "address": n["address"]} for n in down),
        key=lambda n: n["uuid"],
    )


def bindings(project, nodes, inventory):
    if (
        inventory["project"] != project.name
        or inventory["main_server"]["ssh_alias"] != project.panel["main_alias"]
        or inventory["ssh_aliases"]["panel"] != project.panel["main_alias"]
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
            re.escape(project.panel["node_prefix"]) + "[a-zA-Z0-9-]+", found[0]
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


def inspect_fleet(project):
    if project.nodes:
        nodes = [dict(n, uuid=n["alias"], address=n["ip"]) for n in project.nodes]
        aliases = {n["uuid"]: n["alias"] for n in nodes}
        main = None
        unavailable = []
    else:
        inventory = json.loads(
            (config_dir() / f"{project.name}.inventory.json").read_text()
        )
        nodes, unavailable = panel(project)
        aliases = bindings(project, nodes, inventory)
        # A front the panel does not know about (CDN origin) is named in the reviewed inventory.
        nodes = [
            dict(n, domain=identifier(d))
            if (d := inventory["nodes_meta"][aliases[n["uuid"]]].get("domain"))
            else n
            for n in nodes
        ]
        main = inventory["main_server"]["ip"]
        if project.panel.get("checker"):
            endpoint(project.panel["main_alias"], main)

    def inspect(n):
        alias = aliases[n["uuid"]]
        endpoint(
            alias, n["ip"] if project.nodes else inventory["nodes_meta"][alias]["ip"]
        )
        row = json.loads(
            invoke(SSH + [alias, "python3 -"], project.script("preflight.py"))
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
        if not set(project.containers) <= {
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
    targets, protected = build_targets(project, rows, nodes, main)
    # A node the panel reports down keeps its address protected but is never touched.
    protected = sorted(
        set(protected)
        | {
            str(ipaddress.ip_network(a[4][0], strict=False))
            for n in unavailable
            for a in socket.getaddrinfo(n["address"], None)
        }
    )
    if len({t["ip"] for t in targets}) != len(nodes):
        raise RuntimeError("duplicate_endpoint")
    for t, row in zip(targets, rows):
        check_listeners(t, row)
    return targets, protected, {r["node"]: r for r in rows}, unavailable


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


def widen(protected, previous, unavailable):
    """An incomplete fleet never narrows protection: addresses it hides stay protected."""
    return sorted(
        set(protected) | set(previous["protected"] if previous and unavailable else ())
    )


def enrolled(accepted, live, unavailable=()):
    suspended = {n["uuid"] for n in unavailable}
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
    if len(active) + len(suspended & old.keys()) != len(old):
        raise RuntimeError("review_removed_target")
    return active, pending


def cover(t):
    cover = []
    for check in t["tls_checks"]:
        domain, port, connect_ip = check["domain"], check["port"], check["ip"]
        code = (
            "import subprocess,json;p=subprocess.run("
            + repr(
                [
                    "curl",
                    "-q",
                    "--noproxy",
                    "*",
                    "-fsS",
                    "--connect-timeout",
                    "5",
                    "--max-time",
                    "12",
                    "--resolve",
                    f"{domain}:{port}:" + connect_ip,
                    f"https://{domain}:{port}/",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                ]
            )
            + ',capture_output=True,text=True);print(json.dumps({"rc":p.returncode,"http":p.stdout}))'
        )
        p = json.loads(invoke(SSH + [t["alias"], "python3 -"], code, timeout=25))
        if p != {"rc": 0, "http": "200"}:
            raise RuntimeError("tls_check")
        cover.append(port)
    if not cover:
        raise RuntimeError("no_cover")
    return cover


def probes(project, targets):
    if not project.panel.get("checker"):
        for target in targets:
            cover(target)
        return {"route_count": 0}
    code = "TARGETS=" + repr(targets) + "\n" + project.script("probe_checker.py")
    # JSON data is embedded as a Python literal, never in a shell command.
    response = json.loads(
        invoke(SSH + [project.panel["main_alias"], "python3 -"], code, timeout=240)
    )
    if not response["ok"] or response["nodes"] != len(targets):
        raise RuntimeError("probe_coverage")
    return response


def stale_code(project, result):
    return any(
        result["script_hashes"][path] != hashlib.sha256(text.encode()).hexdigest()
        for path, (text, _) in node_code(project).items()
    )


def remote_verify(project, t, *, code=True):
    result = json.loads(
        invoke(
            SSH + [t["alias"], "python3 -"],
            project.script("verify_node.py"),
            timeout=90,
        )
    )
    if not result["ok"] or result["failed_units"].strip():
        raise RuntimeError("node_health")
    if not set(project.containers) <= {
        c["name"] for c in result["containers"] if c["running"]
    }:
        raise RuntimeError("container_health")
    if unlabeled(result["policy"]) != unlabeled(t["policy"]):
        raise RuntimeError("node_policy_drift")
    if code and stale_code(project, result):
        raise RuntimeError("node_code_drift")
    check_listeners(t, result)
    for f in (4, 6):
        if result["rules"][str(f)] != rules(project, f, t["policy"]):
            raise RuntimeError("selector_mismatch")
    return result


def unlabeled(policy):
    """The node label is display text from the fleet source; renaming it changes no rule."""
    return dict(policy, node=None)


def code_hashes():
    return {
        str(p.relative_to(CODE)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted([*CODE.glob("*.py"), *(CODE / "remote").glob("*.py.in")])
    }


def send_data(project, t, data, baseline):
    result = json.loads(
        invoke(
            SSH
            + [
                t["alias"],
                f"python3 /usr/local/libexec/{project.namespace}-apply refresh",
            ],
            json.dumps(data),
        )
    )
    after = remote_verify(project, t)
    if (
        not result["ok"]
        or after["artifact_id"] != data["artifact_id"]
        or after["containers"] != baseline["containers"]
    ):
        raise RuntimeError("node_postcheck")
    return after


STATE = ("manifest.json", "artifact.json", "CHECKSUMS")


def accepted(project, *, review=False):
    if not any((project.root / name).exists() for name in STATE):
        if review:
            return {}, None
        raise RuntimeError("plan_and_apply_required")
    if not all((project.root / name).is_file() for name in STATE):
        raise RuntimeError("incomplete_state")
    manifest_bytes = (project.root / "manifest.json").read_bytes()
    if (project.root / "CHECKSUMS").read_text().partition("\n")[0] != hashlib.sha256(
        manifest_bytes
    ).hexdigest() + "  manifest.json":
        raise RuntimeError("manifest_hash")
    manifest = json.loads(manifest_bytes)
    if manifest["project"] != project.name or manifest["format"] not in (2, 3):
        raise RuntimeError("accepted_state_mismatch")
    if manifest["format"] == 3 and manifest["namespace"] != project.namespace:
        raise RuntimeError("namespace_change")
    if not review and manifest.get("config_hash") != project.fingerprint:
        raise RuntimeError("config_review_required")
    if not review and manifest["files"] != code_hashes():
        raise RuntimeError("controller_code_drift")
    previous = validate(json.loads((project.root / "artifact.json").read_text()))
    if manifest["protected_inventory_hash"] != previous["protected_hash"]:
        raise RuntimeError("protected_inventory_drift")
    return manifest, previous


def refresh(project):
    manifest, previous = accepted(project)
    live, fresh, _, unavailable = inspect_fleet(project)
    protected = widen(fresh, previous, unavailable)
    targets, pending = enrolled(manifest["targets"], live, unavailable)
    candidate = artifact(previous["protected"], previous)
    # Additional approved inventory addresses must be safe even before enrollment.
    reject_overlap(previous["lists"], protected)
    reject_overlap(candidate["lists"], protected)
    before = {t["node"]: remote_verify(project, t) for t in targets}
    if any(v["artifact_id"] != previous["artifact_id"] for v in before.values()):
        raise RuntimeError("fleet_artifact_drift")
    baseline = probes(project, targets)
    if Project.load(project.name).fingerprint != project.fingerprint:
        raise RuntimeError("config_review_required")
    done = []
    reports = []
    try:
        for t in targets:
            done.append(t)
            after = send_data(project, t, candidate, before[t["node"]])
            reports.append(
                {
                    "node": t["node"],
                    "artifact_id": after["artifact_id"],
                    "counts": after["counts"],
                }
            )
        if inspect_fleet(project)[:2] != (live, fresh):
            raise RuntimeError("topology_changed_during_run")
        final = probes(project, targets)
        if final["route_count"] != baseline["route_count"]:
            raise RuntimeError("route_count_changed")
        save(project, "artifact.json", candidate)
    except BaseException:
        failed = []
        for t in reversed(done):
            try:
                send_data(project, t, previous, before[t["node"]])
            except Exception:
                failed.append(t["node"])
        save(
            project,
            "rollback-status.json",
            {"failed_nodes": failed, "target_artifact_id": previous["artifact_id"]},
        )
        if failed:
            raise RuntimeError("rollback_incomplete")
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
        "unavailable": [n["node"] for n in unavailable],
        "topology_review": protected != previous["protected"],
    }
    save(project, "refresh-status.json", report)
    if pending or report["topology_review"]:
        raise RuntimeError("topology_review_required")
    return report


def lock_run(project):
    lock = open(project.root / "refresh.lock", "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        raise
    return lock
