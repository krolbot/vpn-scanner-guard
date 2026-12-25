#!/bin/bash
set -euo pipefail
image=${1:?image required}
# Run offline with the same permissions as Compose and no host credentials.
cid=$(docker run -d --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /config:uid=1000,gid=1000,mode=700 --tmpfs /data:uid=1000,gid=1000,mode=700 "$image")
trap 'docker rm -f "$cid" >/dev/null' EXIT
docker exec "$cid" ssh -V
docker exec -i "$cid" python - <<'PY'
import json
from pathlib import Path
from subprocess import run
from vpn_guard.project import CODE

assert len(list((CODE / "remote").glob("*.py.in"))) == 8
assert not list(CODE.rglob("*.json"))
assert not (CODE / "config.toml").exists()

def call(*args, expected=0):
    p = run(["vpn-scanner-guard", "--json", *args], capture_output=True, text=True)
    assert p.returncode == expected, p
    return json.loads(p.stdout)

path = Path("/config/config.toml")
path.touch(mode=0o600)
text = call("template")["template"].replace("203.0.113.10", "1.1.1.1").replace("protected = []", 'protected = ["192.0.2.8/32"]')
path.write_text(text)
first = call("validate")
assert first["namespace"] == "demo-guard"
second = call("-p", "second", "template")["template"].replace("203.0.113.10", "1.0.0.1").replace("edge1", "edge2").replace("protected = []", 'protected = ["192.0.2.8/32"]')
tmp = path.with_suffix(".tmp")
tmp.touch(mode=0o600)
tmp.write_text(text + "\n" + second)
tmp.replace(path)
assert call("projects")["projects"] == ["demo", "second"]
assert call("-p", "demo", "validate") == first
assert call("status", expected=1)["reason"] == "select_project"
assert not call("-p", "second", "status")["enrolled"]
PY
sleep 32
docker logs "$cid"
test "$(docker logs "$cid" | grep -c 'awaiting_approval')" -eq 2
docker logs "$cid" | grep -q '"state": "update_failed"'
docker stop --time 5 "$cid" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$cid")" = 0
