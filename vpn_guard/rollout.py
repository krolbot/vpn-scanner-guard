"""Review a fleet change with no writes, then apply its exact digest serially."""

import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import tempfile
from pathlib import Path

from .build_artifact import artifact, node_code, payload
from .controller import (
    SSH,
    STATE,
    accepted,
    code_hashes,
    cover,
    inspect_fleet,
    invoke,
    probes,
    remote_verify,
    save,
    send_data,
    stale_code,
    unlabeled,
    widen,
)
from .guard_common import digest, validate

# Re-addressing keeps an enrolled node: its rules depend on ports, not its address.
ENDPOINT = ("ip", "address", "domains", "tls_checks")


def same_node(old, new, ignore=ENDPOINT):
    return bool(old) and all(
        old.get(k) == new.get(k) for k in old.keys() | new.keys() if k not in ignore
    )


def rebind_identity(known, targets, unavailable):
    """Match accepted targets to live ones by alias when the fleet source changed their uuid or name."""
    rebound = {}
    for t in targets:
        old = next((o for o in known.values() if o["alias"] == t["alias"]), None)
        if (
            old
            and old["uuid"] != t["uuid"]
            and t["uuid"] not in known
            and same_node(
                dict(old, policy=unlabeled(old["policy"])),
                dict(t, policy=unlabeled(t["policy"])),
                ENDPOINT + ("uuid", "node"),
            )
        ):
            rebound[old["uuid"]] = dict(
                old, uuid=t["uuid"], node=t["node"], policy=t["policy"]
            )
    if rebound and unavailable:
        raise RuntimeError("rebind_requires_connected_fleet")
    changes = [
        {
            "alias": known[u]["alias"],
            "uuid": [u, n["uuid"]],
            "node": [known[u]["node"], n["node"]],
        }
        for u, n in sorted(rebound.items())
    ]
    moved = {u: rebound.get(u, t) for u, t in known.items()}
    return {t["uuid"]: t for t in moved.values()}, changes


def topology(previous, protected):
    candidate = dict(previous, protected=protected, protected_hash=digest(protected))
    del candidate["artifact_id"]
    candidate["artifact_id"] = digest(candidate)
    return validate(candidate)


def check_new(project, row):
    if (
        any(
            project.namespace.upper() in row[k]["out"]
            for k in ("iptables", "ip6tables")
        )
        or row["owned_path_conflicts"]
        or any(
            re.search(r"# BEGIN [A-Z0-9-]+ DECLARATION", v)
            or project.namespace.upper() in v
            for v in row["before_files"].values()
        )
    ):
        raise ValueError("partial_install")
    if not row["tools"]["ipset"]:
        sim = row["package_simulation"]
        packages = [
            l.split()[1] for l in sim["out"].splitlines() if l.startswith("Inst ")
        ]
        if (
            sim["rc"]
            or "ipset" not in packages
            or set(packages) - {"ipset", "libipset13"}
            or "Remv " in sim["out"]
        ):
            raise ValueError("unsafe_packages")


def plan(project):
    old, previous = accepted(project, review=True)
    targets, protected, rows, unavailable = inspect_fleet(project)
    known = {t["uuid"]: t for t in old.get("targets", [])}
    if previous and (not known or len(known) != len(old["targets"])):
        raise ValueError("invalid_enrollment")
    known, rebound = rebind_identity(known, targets, unavailable)
    protected = widen(protected, previous, unavailable)
    suspended = {n["uuid"] for n in unavailable}
    # A node absent from the source of the fleet (panel or config) is retired.
    retired = set(known) - {t["uuid"] for t in targets} - suspended
    candidate = topology(previous, protected) if previous else artifact(protected)
    packages = {}
    lagging = {}
    upgrades = {}
    backups = {}
    before = {}
    coverage = {}
    for t in targets:
        k = t["node"]
        row = rows[k]
        coverage[k] = cover(t)
        if row["installed"]:
            if not previous or not same_node(known.get(t["uuid"]), t):
                raise RuntimeError("unrecognized_installation")
            v = remote_verify(project, t, code=False)
            if v["artifact_id"] != previous["artifact_id"]:
                lagging[k] = v["artifact_id"]
            if stale_code(project, v):
                folder = (
                    f"{project.namespace}-code-{digest(node_hashes(project))[:16]}"
                    f"-{len(row['backup_names'])}"
                )
                if folder in row["backup_names"]:
                    raise RuntimeError("backup_collision")
                upgrades[k] = "/root/vpn-ops-backups/" + folder
            if k in old.get("node_backups", {}):
                backups[k] = old["node_backups"][k]
        else:
            if t["uuid"] in known:
                raise RuntimeError("missing_installation")
            check_new(project, row)
            p = payload(project, row, candidate, t["policy"])
            p["hashes"] = {
                path: hashlib.sha256(base64.b64decode(info["content"])).hexdigest()
                for path, info in p["files"].items()
            }
            folder = (
                f"{project.namespace}-"
                + candidate["artifact_id"][:16]
                + "-"
                + str(len(row["backup_names"]))
            )
            if folder in row["backup_names"]:
                raise RuntimeError("backup_collision")
            p["backup"] = "/root/vpn-ops-backups/" + folder
            packages[k] = p
            backups[k] = p["backup"]
        before[k] = row["containers"]
    routes = (
        probes(project, targets)["route_count"] if project.panel.get("checker") else 0
    )
    manifest = dict(
        format=3,
        project=project.name,
        namespace=project.namespace,
        config_hash=project.fingerprint,
        refresh={
            "owner": "vpn-scanner-guard@" + project.name,
            "schedule": "03:17 UTC + 0-4h",
            "lock": "refresh.lock",
            "timeout_sec": 900,
            "request_timeout_sec": 30,
            "data_only": True,
            "executable_self_update": False,
        },
        acceptance=[
            "fresh SSH",
            "sets and UFW rules",
            "journal",
            "controlled drop on install",
            "HTTPS",
        ]
        + (["checker routes"] if project.panel.get("checker") else []),
        targets=targets + [known[u] for u in sorted(suspended & known.keys())],
        unavailable=[n["node"] for n in unavailable],
        retired=sorted(known[u]["node"] for u in retired),
        rebound=rebound,
        node_code=node_hashes(project),
        node_upgrades=upgrades,
        catch_up=lagging,
        files=code_hashes(),
        node_backups=backups,
        protected_inventory_hash=candidate["protected_hash"],
        protected_count=len(protected),
        protected_overlap=False,
        source=candidate["source"],
        artifact_id=candidate["artifact_id"],
        previous_id=previous["artifact_id"] if previous else None,
        install_payloads={k: digest(p) for k, p in packages.items()},
        inverse_rollback="python3 <node_backup>/rollback.py rollback",
        baseline=before,
        cover_ports=coverage,
        checker_routes=routes,
    )
    return manifest, packages, previous, candidate, rows


def node_artifact(project, t):
    return validate(
        json.loads(
            invoke(SSH + [t["alias"], f"cat /etc/{project.namespace}/artifact.json"])
        )
    )


def catch_up(project, t, accepted, original):
    """Bring a node that missed accepted updates to the accepted artifact."""
    topo = topology(original, accepted["protected"])
    if topo != original:
        rebind(project, t, original, topo)
    send_data(project, t, accepted, remote_verify(project, t, code=False))


def undo_catch_up(project, t, accepted, original):
    topo = topology(original, accepted["protected"])
    send_data(project, t, topo, remote_verify(project, t, code=False))
    if topo != original:
        rebind(project, t, topo, original)


def rebind(project, t, previous, candidate):
    code = project.script("rebind.py")
    request = {"from": previous["artifact_id"], "candidate": candidate}
    v = json.loads(
        invoke(
            SSH + [t["alias"], "python3 -c " + shlex.quote(code)], json.dumps(request)
        )
    )
    if v["artifact_id"] != candidate["artifact_id"]:
        raise RuntimeError("rebind_failed")


def node_hashes(project):
    return {
        path: hashlib.sha256(text.encode()).hexdigest()
        for path, (text, _) in node_code(project).items()
    }


def upgrade(project, t, action, backup):
    request = {
        "action": action,
        "backup": backup,
        "files": {
            path: {"content": base64.b64encode(text.encode()).decode(), "mode": mode}
            for path, (text, mode) in node_code(project).items()
        },
    }
    result = json.loads(
        invoke(
            SSH
            + [
                t["alias"],
                "python3 -c " + shlex.quote(project.script("upgrade_node.py")),
            ],
            json.dumps(request),
            timeout=150,
        )
    )
    if not result.get("upgraded" if action == "upgrade" else "restored"):
        raise RuntimeError("node_upgrade")


def install(project, t, p):
    stage = f"/root/vpn-ops-stage/{project.namespace}-" + digest(p)[:16] + ".py"
    code = project.script("install_node.py")
    write = (
        "import pathlib,sys,hashlib;p=pathlib.Path("
        + repr(stage)
        + ');p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);data=sys.stdin.buffer.read();p.open("xb").write(data);p.chmod(0o700);print(hashlib.sha256(p.read_bytes()).hexdigest())'
    )
    if (
        invoke(
            SSH + [t["alias"], "umask 077; python3 -c " + shlex.quote(write)], code
        ).strip()
        != hashlib.sha256(code.encode()).hexdigest()
    ):
        raise RuntimeError("installer_checksum")
    try:
        result = json.loads(
            invoke(SSH + [t["alias"], "python3 " + stage], json.dumps(p), timeout=320)
        )
        if not result["installed"] or result["backup"] != p["backup"]:
            raise RuntimeError("install_failed")
    finally:
        invoke(SSH + [t["alias"], "rm -f -- " + stage])


def undo_install(project, t, p):
    backup = p["backup"]
    path = backup + "/rollback.py"
    invoke(
        SSH
        + [
            t["alias"],
            f'if test -f {path} && ! test -f {backup}/rolled-back;then systemctl stop {project.namespace}-install-rollback.timer || true; python3 {path} rollback || exit 1;fi; test ! -f /etc/{project.namespace}/artifact.json && ufw status | grep -q "Status: active" && ! iptables -S | grep -q {project.namespace.upper()} && ! ip6tables -S | grep -q {project.namespace.upper()}',
        ]
    )


def apply(project, manifest, packages, previous, candidate, rows):
    targets = [
        t for t in manifest["targets"] if t["node"] not in manifest["unavailable"]
    ]
    changed = []
    caught = []
    upgraded = []
    reports = []
    evidence = project.root / "evidence"
    evidence.mkdir(mode=0o700, exist_ok=True)
    backup = Path(
        tempfile.mkdtemp(dir=evidence, prefix="before-" + digest(manifest) + "-")
    )
    if previous:
        for name in STATE:
            shutil.copy2(project.root / name, backup / name)
    save(project, "rollout-plan.json", manifest)
    try:
        for t in sorted(targets, key=lambda t: t["node"] not in packages):
            k = t["node"]
            proof = None
            if k in manifest["catch_up"]:
                original = node_artifact(project, t)
                if original["artifact_id"] != manifest["catch_up"][k]:
                    raise RuntimeError("node_state_changed")
                caught.append((t, original))
                catch_up(project, t, previous, original)
            if k in manifest["node_upgrades"]:
                upgraded.append(t)
                upgrade(project, t, "upgrade", manifest["node_upgrades"][k])
            if k in packages:
                invoke(SSH + [t["alias"], "test ! -e " + packages[k]["backup"]])
                changed.append(t)
                install(project, t, packages[k])
            elif previous != candidate:
                changed.append(t)
                rebind(project, t, previous, candidate)
            if invoke(SSH + [t["alias"], "id -u"]).strip() != "0":
                raise RuntimeError("fresh_ssh")
            after = remote_verify(project, t)
            if (
                after["artifact_id"] != candidate["artifact_id"]
                or after["containers"] != rows[k]["containers"]
            ):
                raise RuntimeError("node_postcheck")
            if any(
                hashlib.sha256(rows[k]["before_files"][f].encode()).hexdigest() != h
                for f, h in after["file_hashes"].items()
            ):
                raise RuntimeError("foreign_ufw_change")
            if k in packages:
                proof = json.loads(
                    invoke(
                        SSH + [t["alias"], "python3 -"],
                        project.script("proof_node.py"),
                        timeout=100,
                    )
                )
                if (
                    not proof["ok"]
                    or not proof["test_state_removed"]
                    or remote_verify(project, t)["artifact_id"]
                    != candidate["artifact_id"]
                ):
                    raise RuntimeError("controlled_drop")
            ports = cover(t)
            routes = (
                probes(project, [t])["route_count"]
                if project.panel.get("checker")
                else 0
            )
            if k in packages:
                invoke(
                    SSH
                    + [
                        t["alias"],
                        f"systemctl stop {project.namespace}-install-rollback.timer && ! systemctl is-active --quiet {project.namespace}-install-rollback.timer",
                    ]
                )
            report = dict(
                node=k,
                ports=ports,
                proof=proof,
                routes=routes,
                artifact_id=after["artifact_id"],
            )
            reports.append(report)
        live, fresh, _, down = inspect_fleet(project)
        if (live, widen(fresh, previous, down)) != (
            targets,
            candidate["protected"],
        ) or probes(project, targets)["route_count"] != manifest["checker_routes"]:
            raise RuntimeError("fleet_postcheck")
        save(project, "rollout-verified.json", reports)
        save(project, "artifact.json", candidate)
        save(project, "manifest.json", manifest)
        with tempfile.NamedTemporaryFile(mode="w", dir=project.root, delete=False) as f:
            f.write(
                hashlib.sha256(
                    (project.root / "manifest.json").read_bytes()
                ).hexdigest()
                + "  manifest.json\n"
            )
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, project.root / "CHECKSUMS")
        return reports
    except BaseException:
        failed = []
        for t in reversed(changed):
            k = t["node"]
            try:
                if k in packages:
                    undo_install(project, t, packages[k])
                else:
                    rebind(project, t, candidate, previous)
            except Exception:
                failed.append(k)
        for t, original in reversed(caught):
            try:
                undo_catch_up(project, t, previous, original)
            except Exception:
                failed.append(t["node"])
        for t in reversed(upgraded):
            try:
                upgrade(project, t, "restore", manifest["node_upgrades"][t["node"]])
            except Exception:
                failed.append(t["node"])
        for name in STATE:
            if previous:
                shutil.copy2(backup / name, project.root / name)
            else:
                (project.root / name).unlink(missing_ok=True)
        save(
            project,
            "rollback-status.json",
            {"failed_nodes": failed, "target_artifact_id": manifest["previous_id"]},
        )
        if failed:
            raise RuntimeError("rollback_incomplete")
        raise
