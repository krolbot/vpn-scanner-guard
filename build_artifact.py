import base64
import hashlib
import ipaddress
import json
import pathlib
import re
import socket
import urllib.request

from guard_common import MAX_DOWNLOAD, PATHS, REPOSITORY, digest, parse_list, validate

ROOT = pathlib.Path(__file__).parent


def fetch(url, limit):
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "strike-rkn-data/1",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read(limit + 1)
    if len(body) > limit:
        raise ValueError("download_size")
    return body


def artifact(protected, previous=None):
    rows = json.loads(
        fetch(
            "https://api.github.com/repos/" + REPOSITORY + "/commits?per_page=1",
            1024 * 1024,
        )
    )
    rev = rows[0]["sha"]
    if not re.fullmatch("[0-9a-f]{40}", rev):
        raise ValueError("revision")
    source = {"repository": REPOSITORY, "revision": rev, "files": {}}
    lists = {}
    for family in (4, 6):
        body = fetch(
            "https://raw.githubusercontent.com/"
            + REPOSITORY
            + "/"
            + rev
            + "/"
            + PATHS[family],
            MAX_DOWNLOAD,
        )
        ns = parse_list(body, family)
        key = str(family)
        lists[key] = ns
        source["files"][key] = {
            "path": PATHS[family],
            "sha256": hashlib.sha256(body).hexdigest(),
            "count": len(ns),
            "body_b64": base64.b64encode(body).decode(),
        }
    value = {
        "format": 1,
        "source": source,
        "lists": lists,
        "protected": sorted(set(protected)),
        "protected_hash": digest(sorted(set(protected))),
    }
    value["artifact_id"] = digest(value)
    validate(value, previous)
    return value


def rules(family, policy):
    chain = "STRIKE-RKN"
    before = "ufw-before-input" if family == 4 else "ufw6-before-input"
    name = "strike-rkn-v" + str(family)
    result = [
        f"-A {before} -j {chain}",
        f"-A {chain} -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
    ]
    for protocol, ports in [("tcp", policy["tcp"]), ("udp", policy["udp"])]:
        if not ports:
            continue
        selector = f"-p {protocol} -m multiport --dports " + ",".join(map(str, ports))
        common = f"-A {chain} {selector} -m conntrack --ctstate NEW -m set --match-set {name} src"
        result.extend(
            [
                common
                + f' -m limit --limit 10/minute --limit-burst 5 -j LOG --log-prefix "STRIKE-RKN{family} DROP " --log-level 6',
                common + " -j DROP",
            ]
        )
    result.append(f"-A {chain} -j RETURN")
    return result


def patch_ufw(text, family, policy):
    for kind in ["DECLARATION", "RULES"]:
        begin = f"# BEGIN STRIKE-RKN {kind}\n"
        end = f"# END STRIKE-RKN {kind}\n"
        if text.count(begin) != text.count(end) or text.count(begin) > 1:
            raise ValueError("partial_or_duplicate_marker")
        if begin in text:
            text = re.sub(
                re.escape(begin) + ".*?" + re.escape(end), "", text, count=1, flags=re.S
            )
    if text.count("*filter\n") != 1:
        raise ValueError("filter_table")
    decl = "# BEGIN STRIKE-RKN DECLARATION\n:STRIKE-RKN - [0:0]\n# END STRIKE-RKN DECLARATION\n"
    text = text.replace("*filter\n", "*filter\n" + decl, 1)
    idx = re.search(r"^-A ", text, re.M)
    if idx is None:
        raise ValueError("ufw_rules_missing")
    block = (
        "# BEGIN STRIKE-RKN RULES\n"
        + "\n".join(rules(family, policy))
        + "\n# END STRIKE-RKN RULES\n"
    )
    return text[: idx.start()] + block + text[idx.start() :]


def pack(content, mode=0o600):
    return {"content": base64.b64encode(content.encode()).decode(), "mode": mode}


def payload(pre, data, policy):
    rsyslog = pre["rsyslog_active"]["out"].strip() == "active"
    filetext = {
        "/usr/local/lib/strike-rkn/guard_common.py": (
            (ROOT / "guard_common.py").read_text(),
            0o644,
        ),
        "/usr/local/libexec/strike-rkn-apply": (
            (ROOT / "node_apply.py").read_text(),
            0o700,
        ),
        "/etc/strike-rkn/artifact.json": (json.dumps(data, indent=2) + "\n", 0o600),
        "/etc/strike-rkn/policy.json": (json.dumps(policy, indent=2) + "\n", 0o600),
        "/etc/systemd/system/strike-rkn-sets.service": (
            "[Unit]\nDescription=Restore validated Strike scanner-source sets\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=ufw.service\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /usr/local/libexec/strike-rkn-apply restore\nRemainAfterExit=yes\n\n[Install]\nWantedBy=multi-user.target\n",
            0o644,
        ),
        "/etc/systemd/system/ufw.service.d/strike-rkn.conf": (
            "[Unit]\nRequires=strike-rkn-sets.service\nAfter=strike-rkn-sets.service\n",
            0o644,
        ),
        "/etc/systemd/journald.conf.d/90-strike-rkn-bounds.conf": (
            "[Journal]\nSystemMaxUse=512M\nRuntimeMaxUse=128M\n",
            0o644,
        ),
    }
    if rsyslog:
        filetext["/etc/rsyslog.d/10-strike-rkn-journal-only.conf"] = (
            '# Kernel messages are retained by the bounded system journal; avoid duplicate syslog files.\nif ($msg contains "STRIKE-RKN4 DROP " or $msg contains "STRIKE-RKN6 DROP ") then stop\n',
            0o644,
        )
    for family, name in [(4, "before.rules"), (6, "before6.rules")]:
        path = "/etc/ufw/" + name
        candidate = patch_ufw(pre["before_files"][path], family, policy)
        assert patch_ufw(candidate, family, policy) == candidate
        clean = candidate
        for kind in ["DECLARATION", "RULES"]:
            clean = re.sub(
                r"# BEGIN STRIKE-RKN "
                + kind
                + r"\n.*?# END STRIKE-RKN "
                + kind
                + r"\n",
                "",
                clean,
                flags=re.S,
            )
        assert clean == pre["before_files"][path], "foreign_bytes_changed"
        filetext[path] = (candidate, 0o640)
    return {
        "artifact_id": data["artifact_id"],
        "before_hashes": {
            p: hashlib.sha256(pre["before_files"][p].encode()).hexdigest()
            for p in [
                "/etc/ufw/before.rules",
                "/etc/ufw/before6.rules",
                "/etc/ufw/user.rules",
                "/etc/ufw/user6.rules",
                "/etc/ufw/ufw.conf",
            ]
        },
        "files": {p: pack(text, mode) for p, (text, mode) in filetext.items()},
        "rsyslog": rsyslog,
    }


def build_targets(rows, live, main):
    protected = [str(ipaddress.ip_network(main))]
    targets = []
    for n in live:
        for a in socket.getaddrinfo(n["address"], None):
            ip = ipaddress.ip_address(a[4][0])
            protected.append(str(ipaddress.ip_network(str(ip), strict=False)))
    for r in rows:
        if not r["ssh_source"]:
            raise ValueError("missing_ssh_source")
        protected.append(str(ipaddress.ip_network(r["ssh_source"], strict=False)))
        for a in r["addresses"]:
            for p in a.get("addr_info", []):
                ip = ipaddress.ip_address(p["local"])
                if ip.is_global:
                    protected.append(str(ipaddress.ip_network(str(ip), strict=False)))
        for family in [4, 6]:
            for line in r["iptables" if family == 4 else "ip6tables"][
                "out"
            ].splitlines():
                m = re.search(r"(?:^| )-s (\S+)", line)
                if m:
                    net = ipaddress.ip_network(m[1], strict=False)
                    if net.is_global:
                        protected.append(str(net))
        n = next(n for n in live if n["name"] == r["node"])
        public = [i["rawInbound"] for i in n["configProfile"]["activeInbounds"]]
        udp = [i["port"] for i in public if i["protocol"] == "hysteria"]
        tcp = [80, 443] + [
            i["port"]
            for i in public
            if i.get("streamSettings", {}).get("security") == "reality"
        ]
        policy = {
            "project": "strike-vpn",
            "node": n["name"],
            "tcp": sorted(set(tcp)),
            "udp": sorted(set(udp)),
            "state": "NEW",
            "hook": "INPUT",
            "excluded": ["SSH", "node control API", "monitoring", "OUTPUT", "FORWARD"],
            "logging": {
                "backend": "journald",
                "system_max_bytes": 512 * 1024 * 1024,
                "runtime_max_bytes": 128 * 1024 * 1024,
                "rate": "10/minute",
                "burst": 5,
            },
            "source_minimum": {"4": 100, "6": 1},
            "delta_range": [0.5, 2.0],
            "prefix_minimum": {"4": 8, "6": 16},
            "max_entries": 65536,
            "max_download": MAX_DOWNLOAD,
        }
        domains = []
        for i in public:
            s = i.get("streamSettings", {})
            domains += s.get("realitySettings", {}).get("serverNames", [])
            if s.get("tlsSettings", {}).get("serverName"):
                domains.append(s["tlsSettings"]["serverName"])
        domains = sorted(set(domains))
        primary = socket.gethostbyname(n["address"])
        tls_checks = [{"domain": d, "port": 443, "ip": primary} for d in domains]
        for inbound in public:
            settings = inbound.get("streamSettings", {})
            if settings.get("security") != "reality":
                continue
            listen = inbound.get("listen")
            if listen in [None, "0.0.0.0", "::", "*"]:
                listen = primary
            ip = ipaddress.ip_address(listen)
            if ip.version != 4:
                raise ValueError("review_ipv6_only_reality_probe")
            tls_checks.extend(
                {"domain": d, "port": inbound["port"], "ip": str(ip)}
                for d in settings.get("realitySettings", {}).get("serverNames", [])
            )
        if any(
            i["protocol"] != "hysteria"
            and i.get("streamSettings", {}).get("security") != "reality"
            and i.get("listen") not in ("127.0.0.1", "::1")
            for i in public
        ):
            raise ValueError("unreviewed_public_listener")
        if (
            not set(tcp) <= {80, 443, 8443}
            or set(tcp) & {22, n["port"]}
            or set(udp) - {443}
        ):
            raise ValueError("unsafe_selector")
        local = {p["local"] for a in r["addresses"] for p in a.get("addr_info", [])}
        if primary not in local or any(c["ip"] not in local for c in tls_checks):
            raise ValueError("bind_mismatch")
        targets.append(
            {
                "ip": primary,
                "node": n["name"],
                "uuid": n["uuid"],
                "address": n["address"],
                "alias": r["alias"],
                "domains": domains,
                "tls_checks": tls_checks,
                "policy": policy,
            }
        )
    return targets, sorted(set(protected))
