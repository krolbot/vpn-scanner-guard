"""Reviewed topology change only: never replace network lists or touch kernel sets."""

import fcntl
import json
import runpy
import sys

node = runpy.run_path("/usr/local/libexec/strike-rkn-apply")
root = node["ROOT"]
with open("/run/lock/strike-rkn.lock", "a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    request = json.load(sys.stdin)
    current = json.loads((root / "artifact.json").read_text())
    node["verify"](current)
    next_data = node["validate"](request["candidate"])
    if current["artifact_id"] not in (request["from"], next_data["artifact_id"]):
        raise ValueError("unexpected_state")
    if any(current[key] != next_data[key] for key in ("format", "source", "lists")):
        raise ValueError("data_change_in_topology")
    status = json.loads((root / "status.json").read_text())
    previous = {
        p: p.read_text() for p in (root / "artifact.json", root / "status.json")
    }
    try:
        node["atomic"](
            root / "artifact.json",
            json.dumps(next_data, sort_keys=True, indent=2) + "\n",
        )
        node["atomic"](
            root / "status.json",
            json.dumps(dict(status, artifact_id=next_data["artifact_id"])) + "\n",
        )
        print(json.dumps(node["verify"]()))
    except Exception:
        for p, body in previous.items():
            node["atomic"](p, body)
        raise
