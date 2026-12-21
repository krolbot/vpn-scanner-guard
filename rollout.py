"""Review a fleet change with no writes, then apply its exact digest serially."""

import argparse
import base64
import hashlib
import json
import os
import shlex
import shutil
import tempfile

from build_artifact import payload
from controller import (
    CODE,
    ROOT,
    SSH,
    code_hashes,
    inspect_fleet,
    invoke,
    lock_run,
    probes,
    remote_verify,
    save,
)
from guard_common import digest, validate


def cover(t):
    cover = []
    for check in t["tls_checks"]:
        domain, port, connect_ip = check["domain"], check["port"], check["ip"]
        code = (
            "import subprocess,json;p=subprocess.run("
            + repr(
                [
                    "curl",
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


def topology(previous, protected):
    candidate = dict(previous, protected=protected, protected_hash=digest(protected))
    del candidate["artifact_id"]
    candidate["artifact_id"] = digest(candidate)
    return validate(candidate)


def check_new(row):
    if (
        any("STRIKE-RKN" in row[k]["out"] for k in ("iptables", "ip6tables"))
        or row["owned_path_conflicts"]
        or any("STRIKE-RKN" in v for v in row["before_files"].values())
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


def plan():
    old = json.loads((ROOT / "manifest.json").read_text())
    previous = validate(json.loads((ROOT / "artifact.json").read_text()))
    if (
        old["protected_inventory_hash"] != previous["protected_hash"]
        or old["project"] != "strike-vpn"
    ):
        raise RuntimeError("accepted_state_mismatch")
    targets, protected, rows = inspect_fleet()
    candidate = topology(previous, protected)
    packages = {}
    backups = {}
    before = {}
    coverage = {}
    for t in targets:
        k = t["node"]
        row = rows[k]
        coverage[k] = cover(t)
        if row["installed"]:
            v = remote_verify(t)
            if v["artifact_id"] != previous["artifact_id"]:
                raise RuntimeError("fleet_artifact_drift")
            if k in old.get("node_backups", {}):
                backups[k] = old["node_backups"][k]
        else:
            check_new(row)
            p = payload(row, candidate, t["policy"])
            p["hashes"] = {
                path: hashlib.sha256(base64.b64decode(info["content"])).hexdigest()
                for path, info in p["files"].items()
            }
            folder = (
                "strike-rkn-"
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
    probe = probes(targets)
    manifest = {k: old[k] for k in ("project", "refresh", "acceptance")}
    manifest.update(
        format=2,
        targets=targets,
        files=code_hashes(),
        node_backups=backups,
        protected_inventory_hash=candidate["protected_hash"],
        protected_count=len(protected),
        protected_overlap=False,
        source=candidate["source"],
        artifact_id=candidate["artifact_id"],
        previous_id=previous["artifact_id"],
        install_payloads={k: digest(p) for k, p in packages.items()},
        inverse_rollback="python3 <node_backup>/rollback.py rollback",
        baseline=before,
        cover_ports=coverage,
        checker_routes=probe["route_count"],
    )
    return manifest, packages, previous, candidate, rows


def rebind(t, previous, candidate):
    code = (CODE / "rebind.py").read_text()
    request = {"from": previous["artifact_id"], "candidate": candidate}
    v = json.loads(
        invoke(
            SSH + [t["alias"], "python3 -c " + shlex.quote(code)], json.dumps(request)
        )
    )
    if v["artifact_id"] != candidate["artifact_id"]:
        raise RuntimeError("rebind_failed")


def install(t, p):
    stage = "/root/vpn-ops-stage/strike-rkn-" + digest(p)[:16] + ".py"
    code = (CODE / "install_node.py").read_text()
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


def undo_install(t, p):
    backup = p["backup"]
    path = backup + "/rollback.py"
    invoke(
        SSH
        + [
            t["alias"],
            f'if test -f {path} && ! test -f {backup}/rolled-back;then systemctl stop strike-rkn-install-rollback.timer || true; python3 {path} rollback || exit 1;fi; test ! -f /etc/strike-rkn/artifact.json && ufw status | grep -q "Status: active" && ! iptables -S | grep -q STRIKE-RKN && ! ip6tables -S | grep -q STRIKE-RKN',
        ]
    )


def apply(manifest, packages, previous, candidate, rows):
    targets = manifest["targets"]
    changed = []
    reports = []
    backup = ROOT / "evidence" / ("before-" + digest(manifest))
    backup.mkdir(mode=0o700, parents=True, exist_ok=False)
    files = ["manifest.json", "artifact.json", "CHECKSUMS"]
    for name in files:
        shutil.copy2(ROOT / name, backup / name)
    save("rollout-plan.json", manifest)
    try:
        for t in sorted(targets, key=lambda t: t["node"] not in packages):
            k = t["node"]
            proof = None
            if k in packages:
                invoke(SSH + [t["alias"], "test ! -e " + packages[k]["backup"]])
                changed.append(t)
                install(t, packages[k])
            elif previous != candidate:
                changed.append(t)
                rebind(t, previous, candidate)
            if invoke(SSH + [t["alias"], "id -u"]).strip() != "0":
                raise RuntimeError("fresh_ssh")
            after = remote_verify(t)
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
                        (CODE / "proof_node.py").read_text(),
                        timeout=100,
                    )
                )
                if (
                    not proof["ok"]
                    or not proof["test_state_removed"]
                    or remote_verify(t)["artifact_id"] != candidate["artifact_id"]
                ):
                    raise RuntimeError("controlled_drop")
            ports = cover(t)
            check = probes([t])
            if k in packages:
                invoke(
                    SSH
                    + [
                        t["alias"],
                        "systemctl stop strike-rkn-install-rollback.timer && ! systemctl is-active --quiet strike-rkn-install-rollback.timer",
                    ]
                )
            report = dict(
                node=k,
                ports=ports,
                proof=proof,
                routes=check["route_count"],
                artifact_id=after["artifact_id"],
            )
            reports.append(report)
            print(json.dumps(report), flush=True)
        if (
            inspect_fleet()[:2] != (targets, candidate["protected"])
            or probes(targets)["route_count"] != manifest["checker_routes"]
        ):
            raise RuntimeError("fleet_postcheck")
        save("rollout-verified.json", reports)
        save("artifact.json", candidate)
        save("manifest.json", manifest)
        with tempfile.NamedTemporaryFile(mode="w", dir=ROOT, delete=False) as f:
            for name in ("manifest.json", *manifest["files"]):
                f.write(
                    hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                    + "  "
                    + name
                    + "\n"
                )
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, ROOT / "CHECKSUMS")
    except BaseException:
        failed = []
        for t in reversed(changed):
            k = t["node"]
            try:
                if k in packages:
                    undo_install(t, packages[k])
                else:
                    rebind(t, candidate, previous)
            except Exception:
                failed.append(k)
        for name in files:
            shutil.copy2(backup / name, ROOT / name)
        save(
            "rollback-status.json",
            {"failed_nodes": failed, "target_artifact_id": previous["artifact_id"]},
        )
        print("rollback failures", failed, flush=True)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", metavar="REVIEWED_SHA256")
    args = parser.parse_args()
    with lock_run():
        data = plan()
        m, packages, previous, candidate, rows = data
        print(
            json.dumps(
                {
                    "approval": digest(m),
                    "targets": [t["node"] for t in m["targets"]],
                    "install": list(packages),
                    "protected": len(candidate["protected"]),
                    "routes": m["checker_routes"],
                    "covers": m["cover_ports"],
                    "files_checked": len(m["files"]),
                    "artifact_id": m["artifact_id"],
                }
            ),
            flush=True,
        )
        if args.apply:
            if args.apply != digest(m):
                raise RuntimeError("plan_changed")
            apply(*data)
