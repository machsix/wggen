#!/usr/bin/env python3
"""Generate WireGuard configurations from a YAML network description."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import ipaddress
import os
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import yaml


class ConfigError(Exception):
    """An invalid network description or key."""


@dataclass(frozen=True)
class Node:
    name: str
    group: str
    address: ipaddress.IPv4Address
    endpoint: str | None
    private_key: str | None
    postup: str | None
    postdown: str | None


@dataclass(frozen=True)
class Network:
    server_subnet: ipaddress.IPv4Network
    client_subnet: ipaddress.IPv4Network
    vpn_subnet: ipaddress.IPv4Network
    relay: str
    listen_port: int
    seed: str
    servers: dict[str, Node]
    clients: dict[str, Node]
    vpns: dict[str, Node]

    @property
    def nodes(self) -> dict[str, Node]:
        return {**self.servers, **self.clients, **self.vpns}


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ConfigError(f"{label} must be a mapping")
    return value


def _endpoint(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{label} must be a non-empty host:port endpoint")
    text = value.strip()
    host: str
    port_text: str
    if text.startswith("["):
        match = re.fullmatch(r"\[([^]]+)]:(\d+)", text)
        if not match:
            raise ConfigError(f"invalid endpoint for {label}: {text}")
        host, port_text = match.groups()
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ConfigError(f"invalid endpoint host for {label}: {host}") from exc
    else:
        if text.count(":") != 1:
            raise ConfigError(f"invalid endpoint for {label}: {text}")
        host, port_text = text.rsplit(":", 1)
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            if not _HOSTNAME_RE.fullmatch(host):
                raise ConfigError(f"invalid endpoint host for {label}: {host}")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ConfigError(f"invalid endpoint port for {label}: {port_text}") from exc
    if not 1 <= port <= 65535:
        raise ConfigError(f"endpoint port for {label} must be between 1 and 65535")
    return text


def _private_key(value: Any, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError(f"private_key for {label} must be a string")
    key = value.strip()
    try:
        decoded = base64.b64decode(key, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConfigError(f"private_key for {label} is not valid base64") from exc
    if len(decoded) != 32:
        raise ConfigError(f"private_key for {label} must encode exactly 32 bytes")
    return key


def _optional_command(value: Any, field: str, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{field} for {label} must be a non-empty string")
    if "\n" in value or "\r" in value:
        raise ConfigError(f"{field} for {label} must be a single-line command")
    return value.strip()


def load_network(path: Path) -> Network:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    root = _mapping(raw, "YAML root")

    def subnet(name: str) -> ipaddress.IPv4Network:
        try:
            network = ipaddress.ip_network(root.get(name), strict=True)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{name} must be a valid IPv4 CIDR") from exc
        if not isinstance(network, ipaddress.IPv4Network):
            raise ConfigError(f"{name} must be an IPv4 CIDR")
        return network

    server_subnet = subnet("server_subnet")
    client_subnet = subnet("client_subnet")
    vpn_subnet = subnet("vpn_subnet")
    subnets = {
        "server_subnet": server_subnet,
        "client_subnet": client_subnet,
        "vpn_subnet": vpn_subnet,
    }
    for name, network in subnets.items():
        for other_name, other in subnets.items():
            if name < other_name and network.overlaps(other):
                raise ConfigError(f"{name} and {other_name} must not overlap")

    relay = root.get("relay")
    if not isinstance(relay, str) or not relay:
        raise ConfigError("relay must name a server")
    listen_port = root.get("listen_port", 51820)
    if not isinstance(listen_port, int) or isinstance(listen_port, bool) or not 1 <= listen_port <= 65535:
        raise ConfigError("listen_port must be an integer between 1 and 65535")
    seed_value = root.get("seed")
    if not isinstance(seed_value, (str, int)) or isinstance(seed_value, bool) or str(seed_value) == "":
        raise ConfigError("seed must be a non-empty string or integer")
    seed = str(seed_value)

    def nodes(group: str, network: ipaddress.IPv4Network) -> dict[str, Node]:
        result: dict[str, Node] = {}
        for name, value in _mapping(root.get(group, {}), group).items():
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name):
                raise ConfigError(f"invalid {group} node name: {name!r}")
            data = _mapping(value, f"{group}.{name}")
            try:
                address = ipaddress.ip_address(data.get("address"))
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"{group}.{name}.address must be a valid IPv4 address") from exc
            if not isinstance(address, ipaddress.IPv4Address) or address not in network:
                raise ConfigError(f"{group}.{name} address {address} is outside {network}")
            if address == network.network_address or address == network.broadcast_address:
                raise ConfigError(f"{group}.{name} address {address} is not a usable host address")
            endpoint = _endpoint(data.get("endpoint"), f"{group}.{name}") if group == "server" else None
            result[name] = Node(
                name,
                group,
                address,
                endpoint,
                _private_key(data.get("private_key"), name),
                _optional_command(data.get("postup"), "postup", name),
                _optional_command(data.get("postdown"), "postdown", name),
            )
        return result

    servers = nodes("server", server_subnet)
    clients = nodes("client", client_subnet)
    vpns = nodes("vpn", vpn_subnet)
    duplicates = (servers.keys() & clients.keys()) | (servers.keys() & vpns.keys()) | (clients.keys() & vpns.keys())
    if duplicates:
        raise ConfigError(f"node names must be unique across groups: {', '.join(sorted(duplicates))}")
    if relay not in servers:
        raise ConfigError(f"relay {relay!r} does not exist in server")
    by_address: dict[ipaddress.IPv4Address, str] = {}
    for node in [*servers.values(), *clients.values(), *vpns.values()]:
        if node.address in by_address:
            raise ConfigError(f"duplicate IP {node.address}: {by_address[node.address]} and {node.name}")
        by_address[node.address] = node.name
    return Network(server_subnet, client_subnet, vpn_subnet, relay, listen_port, seed, servers, clients, vpns)


def _x25519_public(private: bytes) -> bytes:
    """Return an RFC 7748 X25519 public key, using only Python integers."""
    scalar = bytearray(private)
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    k = int.from_bytes(scalar, "little")
    prime = 2**255 - 19
    x_1, x_2, z_2, x_3, z_3, swap = 9, 1, 0, 9, 1, 0
    for bit in range(254, -1, -1):
        k_t = (k >> bit) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        a = (x_2 + z_2) % prime
        aa = a * a % prime
        b = (x_2 - z_2) % prime
        bb = b * b % prime
        e = (aa - bb) % prime
        c = (x_3 + z_3) % prime
        d = (x_3 - z_3) % prime
        da = d * a % prime
        cb = c * b % prime
        x_3 = (da + cb) ** 2 % prime
        z_3 = x_1 * (da - cb) ** 2 % prime
        x_2 = aa * bb % prime
        z_2 = e * (aa + 121665 * e) % prime
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    return (x_2 * pow(z_2, prime - 2, prime) % prime).to_bytes(32, "little")


def resolve_keys(network: Network) -> tuple[dict[str, str], dict[str, str]]:
    private: dict[str, str] = {}
    public: dict[str, str] = {}
    for name, node in network.nodes.items():
        if node.private_key is not None:
            key = node.private_key
        else:
            material_bytes = bytearray(hashlib.sha256(f"wggen:v1\0{network.seed}\0{name}".encode()).digest())
            material_bytes[0] &= 248
            material_bytes[31] &= 127
            material_bytes[31] |= 64
            material = bytes(material_bytes)
            key = base64.b64encode(material).decode("ascii")
        raw_private = base64.b64decode(key, validate=True)
        pub = base64.b64encode(_x25519_public(raw_private)).decode("ascii")
        private[name] = key
        public[name] = pub
    owners: dict[str, str] = {}
    for name, key in public.items():
        if key in owners:
            raise ConfigError(f"duplicate public key for {owners[key]} and {name}")
        owners[key] = name
    return private, public


def _peer(node: Node, public_key: str, allowed: list[str], keepalive: bool = False) -> list[str]:
    lines = ["[Peer]", f"# {node.name}", f"PublicKey = {public_key}", f"AllowedIPs = {', '.join(allowed)}"]
    if node.endpoint:
        lines.append(f"Endpoint = {node.endpoint}")
    if keepalive:
        lines.append("PersistentKeepalive = 25")
    return lines


def render(network: Network, node: Node, private: Mapping[str, str], public: Mapping[str, str]) -> str:
    lines = ["[Interface]", f"Address = {node.address}/32", f"PrivateKey = {private[node.name]}"]
    if node.group == "server":
        lines.append(f"ListenPort = {network.listen_port}")
        if node.name == network.relay:
            lines.append("PostUp = sysctl -w net.ipv4.ip_forward=1")
        if node.postup:
            lines.append(f"PostUp = {node.postup}")
        if node.postdown:
            lines.append(f"PostDown = {node.postdown}")
        for peer in network.servers.values():
            if peer.name != node.name:
                allowed = [f"{peer.address}/32"]
                if peer.name == network.relay:
                    allowed.append(str(network.vpn_subnet))
                lines += ["", *_peer(peer, public[peer.name], allowed)]
        for peer in network.clients.values():
            lines += ["", *_peer(peer, public[peer.name], [f"{peer.address}/32"])]
        if node.name == network.relay:
            for peer in network.vpns.values():
                lines += ["", *_peer(peer, public[peer.name], [f"{peer.address}/32"])]
    elif node.group == "client":
        if node.postup:
            lines.append(f"PostUp = {node.postup}")
        if node.postdown:
            lines.append(f"PostDown = {node.postdown}")
        relay = network.servers[network.relay]
        relay_allowed = [f"{relay.address}/32", str(network.client_subnet), str(network.vpn_subnet)]
        lines += ["", *_peer(relay, public[relay.name], relay_allowed, keepalive=True)]
        for peer in network.servers.values():
            if peer.name != relay.name:
                lines += ["", *_peer(peer, public[peer.name], [f"{peer.address}/32"], keepalive=True)]
    else:
        if node.postup:
            lines.append(f"PostUp = {node.postup}")
        if node.postdown:
            lines.append(f"PostDown = {node.postdown}")
        relay = network.servers[network.relay]
        allowed = [str(network.server_subnet), str(network.client_subnet), str(network.vpn_subnet)]
        lines += ["", *_peer(relay, public[relay.name], allowed, keepalive=True)]
    return "\n".join(lines) + "\n"


def generate(network: Network, output: Path, private: Mapping[str, str], public: Mapping[str, str]) -> None:
    resolved_output = output.resolve()
    cwd = Path.cwd().resolve()
    if resolved_output == Path(resolved_output.anchor) or resolved_output == cwd or resolved_output in cwd.parents:
        raise ConfigError(f"refusing to clean unsafe output directory: {output}")
    if output.is_symlink():
        raise ConfigError(f"refusing to clean symlinked output directory: {output}")
    if output.exists():
        if not output.is_dir():
            raise ConfigError(f"output path exists and is not a directory: {output}")
        try:
            shutil.rmtree(output)
        except OSError as exc:
            raise ConfigError(f"cannot clean output directory {output}: {exc}") from exc
    for node in network.nodes.values():
        target = output / node.name / "wg0.conf"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render(network, node, private, public), encoding="utf-8", newline="\n")
        os.chmod(target, 0o600)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    for command in ("validate", "generate"):
        sub = commands.add_parser(command)
        sub.add_argument("yaml", type=Path, help="network YAML file")
        if command == "generate":
            sub.add_argument("-o", "--output", type=Path, required=True, help="output directory")
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        network = load_network(args.yaml)
        private, public = resolve_keys(network)
        if args.command == "generate":
            generate(network, args.output, private, public)
            print(f"Generated {len(network.nodes)} configurations in {args.output}")
        else:
            print(f"Valid: {args.yaml} ({len(network.nodes)} nodes)")
        return 0
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
