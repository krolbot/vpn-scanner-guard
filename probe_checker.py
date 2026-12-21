"""Read-only real tunnel checks on the existing main-server checker."""

import concurrent.futures
import json
import pathlib
import subprocess

TARGETS = globals()["TARGETS"]  # Supplied on stdin by controller.probes.
pid = json.loads(
    subprocess.check_output(["docker", "inspect", "xray-checker"], text=True)
)[0]["State"]["Pid"]
cfg = json.loads(pathlib.Path(f"/proc/{pid}/root/app/xray_config.json").read_text())
outs = {x["tag"]: x for x in cfg["outbounds"]}
ins = {x["tag"]: x for x in cfg["inbounds"]}
routes = []
for rule in cfg["routing"]["rules"]:
    o = outs.get(rule.get("outboundTag"), {})
    settings = o.get("settings", {})
    addresses = {v.get("address") for v in settings.get("vnext", [])} | {
        settings.get("address")
    }
    matches = [
        t
        for t in TARGETS
        if addresses.intersection([t["ip"], t["address"], *t["domains"]])
    ]
    if not matches:
        continue
    if len(matches) != 1:
        raise RuntimeError("ambiguous_checker_route")
    it = rule.get("inboundTag", [])
    it = [it] if isinstance(it, str) else it
    for tag in it:
        i = ins.get(tag)
        if i and i.get("protocol") == "socks":
            routes.append((matches[0]["node"], o, i["port"]))


def probe(pair):
    node, o, port = pair
    s = o.get("streamSettings", {})
    samples = []
    for k in range(2):
        p = subprocess.run(
            [
                "nsenter",
                "--target",
                str(pid),
                "--net",
                "curl",
                "-4sS",
                "--connect-timeout",
                "5",
                "--max-time",
                "15",
                "--socks5-hostname",
                f"127.0.0.1:{port}",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "https://www.gstatic.com/generate_204",
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        samples.append({"rc": p.returncode, "http": p.stdout.strip()})
    return {
        "node": node,
        "protocol": o.get("protocol"),
        "network": s.get("network"),
        "security": s.get("security"),
        "samples": samples,
        "ok": all(x["rc"] == 0 and x["http"] == "204" for x in samples),
    }


with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
    results = list(ex.map(probe, routes))
covered = {r["node"] for r in results}
expected = {t["node"] for t in TARGETS}
ok = covered == expected and all(r["ok"] for r in results)
if (
    json.loads(
        subprocess.check_output(["docker", "inspect", "xray-checker"], text=True)
    )[0]["State"]["Pid"]
    != pid
    or json.loads(pathlib.Path(f"/proc/{pid}/root/app/xray_config.json").read_text())
    != cfg
):
    raise RuntimeError("checker_generation_changed")
print(
    json.dumps(
        {
            "ok": ok,
            "nodes": len(covered),
            "routes": results,
            "route_count": len(results),
        }
    )
)
raise SystemExit(0 if ok else 1)
