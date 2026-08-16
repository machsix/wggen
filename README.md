# wggen

`wggen.py` generates a small WireGuard network from one declarative YAML file. Servers connect directly to every other server and client. Clients connect directly to all servers, while client-to-client traffic uses one designated relay server. A third `vpn` group uses the relay as a central hub. No NAT or masquerading rules are added automatically.

## Requirements

- Python 3.10+
- PyYAML: `python -m pip install -r requirements.txt`

## Usage

Copy `network.example.yaml` to `network.yaml`, edit it, then run:

```console
python wggen.py validate network.yaml
python wggen.py generate network.yaml -o generated/
```

The second command cleans the output directory and then writes one `wg0.conf` per node beneath `generated/`. Do not point `-o` at a directory containing files you need to keep. Filesystem roots, the current directory, its ancestors, and symlinked output directories are rejected. Both commands resolve keys so that validation can detect duplicate public keys.

When a node has `private_key` in YAML, that key is used directly. Otherwise the generator deterministically derives its private key from `seed` and the node name using SHA-256. Public keys are derived with a small pure-Python RFC 7748 X25519 implementation. No key files or other state are created, and neither `wg` nor OpenSSL is invoked. Generated configuration files are set to mode `0600`.

Use a long, randomly generated secret for `seed` in a real deployment. Anyone who learns or can guess it can derive every generated private key. Changing the seed or a node name changes that node's key.

### Browser version

Open `html/index.html` directly, serve the `html` directory through a local static web server, or deploy the repository with GitHub Pages. For example:

```console
python -m http.server 8000 --directory html
```

Then visit `http://localhost:8000`. The browser version validates YAML, generates and previews every configuration, renders the network topology, provides an import QR code for each node, and downloads all configurations as a ZIP. The editor saves its YAML in browser local storage so it survives reloads. Processing happens entirely in the browser; it does not send the YAML or generated keys to a server. The page loads its YAML, ZIP, Mermaid, and QR libraries from public CDNs, so the first load requires an internet connection.

To publish the frontend with GitHub Pages, open the repository's **Settings → Pages** and set **Source** to **GitHub Actions**. The included workflow deploys the contents of `html/` whenever files in that directory change on `master`. It can also be started manually from the **Actions** tab.

## Example topology

The following topology is generated from `network.example.yaml`. Solid lines are direct WireGuard peerings. Dashed arrows are routed traffic paths through A0; they are not direct peerings.

```mermaid
flowchart TB
    subgraph servers["Server subnet: 10.10.1.0/25"]
        A0["A0 — relay<br/>10.10.1.1<br/>a0.example.com:51820"]
        A1["A1<br/>10.10.1.2<br/>a1.example.com:51820"]
    end

    subgraph clients["Client subnet: 10.10.2.0/25"]
        B0["B0<br/>10.10.2.1"]
        B1["B1<br/>10.10.2.2"]
    end

    subgraph vpn["VPN subnet: 10.10.3.0/25"]
        C0["C0<br/>10.10.3.1"]
    end

    A0 ---|direct peer| A1
    A0 ---|direct peer| B0
    A0 ---|direct peer| B1
    A1 ---|direct peer| B0
    A1 ---|direct peer| B1
    A0 ---|hub-and-spoke peer| C0
    B0 -. "client traffic via A0" .-> B1
    C0 -. "via A0" .-> A1
    C0 -. "via A0" .-> B0
    C0 -. "via A0" .-> B1
```

## Routing

- Server-to-server routes are direct `/32` peers.
- Every server has a `/32` peer for every client, without an endpoint.
- Every client has direct `/32` routes to non-relay servers and uses `PersistentKeepalive = 25` for all server peers.
- The relay peer on each client owns the entire client subnet plus the relay server's `/32`. This sends client-to-client traffic through the relay without conflicting with other server peers.
- Nodes in `vpn_subnet` peer only with the relay and route all three configured subnets through it.
- The relay has a `/32` peer for each `vpn` node. Other servers and clients route the whole `vpn_subnet` through their relay peer.
- The relay configuration enables IPv4 forwarding with a `PostUp` command. It does not add NAT rules automatically.

Each node may also define optional, single-line `postup` and `postdown` commands. They are emitted verbatim as wg-quick `PostUp` and `PostDown` directives. On the relay, its custom `postup` runs after the automatic IP-forwarding command.

The hosts must also allow forwarded WireGuard traffic in their firewall. The relay's forwarding setting is applied when the interface comes up; make it persistent with the operating system's sysctl configuration if required.

## Validation

Validation checks CIDRs, address membership, usable and unique IPs, node names, relay selection, server endpoints and ports, the seed, key shape, and duplicate derived public keys. The three subnets must not overlap.

## License

This project is licensed under the [MIT License](LICENSE).
