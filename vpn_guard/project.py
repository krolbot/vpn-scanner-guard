import hashlib
import ipaddress
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

CODE = Path(__file__).resolve().parent


def project_dir(name):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,12}[a-z0-9]", name):
        raise ValueError("invalid_project_name")
    return Path.home() / ".config" / "vpn-scanner-guard" / name


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}", value
    ):
        raise ValueError("invalid_alias_or_name")
    return value


def validate_nodes(nodes):
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("nodes_required")
    for node in nodes:
        if not isinstance(node, dict) or set(node) != {
            "name",
            "alias",
            "ip",
            "domain",
            "tcp",
            "udp",
        }:
            raise ValueError("invalid_node_fields")
        for field in ("name", "alias", "domain"):
            identifier(node[field])
        try:
            address = ipaddress.IPv4Address(str(node["ip"]))
        except ipaddress.AddressValueError:
            raise ValueError("public_ipv4_required") from None
        if not address.is_global or address.is_multicast:
            raise ValueError("public_ipv4_required")
        for proto, allowed in (("tcp", {80, 443, 8443}), ("udp", {443})):
            ports = node[proto]
            if (
                not isinstance(ports, list)
                or any(type(p) is not int or p not in allowed for p in ports)
                or len(set(ports)) != len(ports)
            ):
                raise ValueError("unsafe_selector")
        if 443 not in node["tcp"]:
            raise ValueError("https_listener_required")
    for field in ("name", "alias", "ip"):
        if len({n[field].lower() for n in nodes}) != len(nodes):
            raise ValueError("duplicate_" + field)


@dataclass(frozen=True)
class Project:
    name: str
    root: Path
    namespace: str
    fingerprint: str
    protected: list[str]
    containers: list[str]
    optional: list[str]
    nodes: list[dict]
    panel: dict

    @classmethod
    def load(cls, name):
        root = project_dir(name)
        path = root / "config.toml"
        if not path.is_file():
            raise ValueError("missing_config_run_init")
        if (
            root.stat().st_uid != os.getuid()
            or path.stat().st_uid != os.getuid()
            or root.is_symlink()
            or path.is_symlink()
            or root.stat().st_mode & 0o077
            or path.stat().st_mode & 0o022
        ):
            raise ValueError("unsafe_project_permissions")
        raw = path.read_bytes()
        cfg = tomllib.loads(raw.decode())
        if cfg.get("project") != name:
            raise ValueError("project_identity")
        if set(cfg) - {
            "project",
            "namespace",
            "protected",
            "nodes",
            "containers",
            "optional_containers",
            "remnawave",
        }:
            raise ValueError("unknown_config_field")
        namespace = cfg.get("namespace", "")
        if (
            not isinstance(namespace, str)
            or not re.fullmatch(r"[a-z][a-z0-9-]+-(guard|rkn)", namespace)
            or len(namespace) > 20
        ):
            raise ValueError("invalid_namespace")
        required, optional = (
            cfg.get("containers", []),
            cfg.get("optional_containers", []),
        )
        if (
            not isinstance(required, list)
            or not isinstance(optional, list)
            or len({identifier(x) for x in required + optional})
            != len(required + optional)
        ):
            raise ValueError("invalid_containers")
        protected = cfg.get("protected", [])
        if not isinstance(protected, list) or not all(
            isinstance(v, str) for v in protected
        ):
            raise ValueError("invalid_protected")
        protected = [str(ipaddress.ip_network(v)) for v in protected]
        if ("nodes" in cfg) == ("remnawave" in cfg):
            raise ValueError("choose_nodes_or_remnawave")
        if "nodes" in cfg:
            if not protected:
                raise ValueError("management_networks_required")
            validate_nodes(cfg["nodes"])
        else:
            panel = cfg["remnawave"]
            if (
                not isinstance(panel, dict)
                or set(panel) != {"main_alias", "node_prefix", "checker"}
                or not required
            ):
                raise ValueError("invalid_remnawave_config")
            for value in panel.values():
                identifier(value)
        return cls(
            name,
            root,
            namespace,
            hashlib.sha256(raw).hexdigest(),
            protected,
            required,
            optional,
            cfg.get("nodes", []),
            cfg.get("remnawave", {}),
        )

    def script(self, filename):
        if filename == "guard_common.py":
            return (CODE / filename).read_text()
        text = (CODE / "remote" / (filename + ".in")).read_text()
        return (
            text.replace("@namespace@", self.namespace)
            .replace("@chain@", self.namespace.upper())
            .replace("@label@", self.namespace.split("-")[0].capitalize())
            .replace("@containers@", repr(self.containers + self.optional))
            .replace("@checker@", self.panel.get("checker", ""))
        )
