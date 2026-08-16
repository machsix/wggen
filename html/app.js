const DEFAULT_YAML = `# subnet of server nodes with public endpoints
server_subnet: 10.10.1.0/25
# subnet of client nodes that connect to servers directly
client_subnet: 10.10.2.0/25
# hub-and-spoke nodes that always connect to the relay
vpn_subnet: 10.10.3.0/25
relay: A0
listen_port: 51820
seed: 847392615

server:
  A0:
    address: 10.10.1.1
    endpoint: a0.example.com:51820
    postup: iptables -I FORWARD -i %i -j ACCEPT
    postdown: iptables -D FORWARD -i %i -j ACCEPT
  A1:
    address: 10.10.1.2
    endpoint: a1.example.com:51820

client:
  B0:
    address: 10.10.2.1
  B1:
    address: 10.10.2.2

vpn:
  C0:
    address: 10.10.3.1
`;

class ConfigError extends Error {}

const encoder = new TextEncoder();
const storageKey = "wggen.networkYaml.v1";
const hostnamePattern = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const nodeNamePattern = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;

function mapping(value, label) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new ConfigError(`${label} must be a mapping`);
  return value;
}

function parseIPv4(value, label) {
  if (typeof value !== "string" || !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)) throw new ConfigError(`${label} must be a valid IPv4 address`);
  const octets = value.split(".").map(Number);
  if (octets.some((part) => part > 255)) throw new ConfigError(`${label} must be a valid IPv4 address`);
  const number = octets.reduce((result, part) => ((result << 8) | part) >>> 0, 0);
  return { text: value, number };
}

function numberToIPv4(value) {
  return [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join(".");
}

function parseCIDR(value, label) {
  if (typeof value !== "string" || !value.includes("/")) throw new ConfigError(`${label} must be a valid IPv4 CIDR`);
  const [addressText, prefixText, extra] = value.split("/");
  const prefix = Number(prefixText);
  if (extra !== undefined || !/^\d{1,2}$/.test(prefixText) || prefix < 0 || prefix > 32) throw new ConfigError(`${label} must be a valid IPv4 CIDR`);
  const address = parseIPv4(addressText, label);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (address.number & mask) >>> 0;
  if (address.number !== network) throw new ConfigError(`${label} must be a valid IPv4 CIDR`);
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return { text: `${numberToIPv4(network)}/${prefix}`, prefix, network, broadcast };
}

function overlaps(left, right) {
  return left.network <= right.broadcast && right.network <= left.broadcast;
}

function parseEndpoint(value, label) {
  if (typeof value !== "string" || !value.trim()) throw new ConfigError(`${label} must be a non-empty host:port endpoint`);
  const text = value.trim();
  let host;
  let portText;
  if (text.startsWith("[")) {
    const match = text.match(/^\[([^\]]+)]:(\d+)$/);
    if (!match || !match[1].includes(":")) throw new ConfigError(`invalid endpoint for ${label}: ${text}`);
    [, host, portText] = match;
  } else {
    const pieces = text.split(":");
    if (pieces.length !== 2) throw new ConfigError(`invalid endpoint for ${label}: ${text}`);
    [host, portText] = pieces;
    try { parseIPv4(host, "endpoint host"); } catch { if (!hostnamePattern.test(host)) throw new ConfigError(`invalid endpoint host for ${label}: ${host}`); }
  }
  const port = Number(portText);
  if (!/^\d+$/.test(portText) || port < 1 || port > 65535) throw new ConfigError(`endpoint port for ${label} must be between 1 and 65535`);
  return text;
}

function base64ToBytes(value, label) {
  try {
    if (typeof value !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(value)) throw new Error();
    const binary = atob(value);
    if (binary.length !== 32) throw new Error();
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  } catch {
    throw new ConfigError(`private_key for ${label} must be valid base64 encoding exactly 32 bytes`);
  }
}

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function optionalCommand(value, field, label) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || !value.trim()) throw new ConfigError(`${field} for ${label} must be a non-empty string`);
  if (/\r|\n/.test(value)) throw new ConfigError(`${field} for ${label} must be a single-line command`);
  return value.trim();
}

function loadNetwork(text) {
  let root;
  try { root = mapping(window.jsyaml.load(text), "YAML root"); }
  catch (error) { if (error instanceof ConfigError) throw error; throw new ConfigError(`invalid YAML: ${error.message}`); }
  const serverSubnet = parseCIDR(root.server_subnet, "server_subnet");
  const clientSubnet = parseCIDR(root.client_subnet, "client_subnet");
  const vpnSubnet = parseCIDR(root.vpn_subnet, "vpn_subnet");
  const subnets = [["server_subnet", serverSubnet], ["client_subnet", clientSubnet], ["vpn_subnet", vpnSubnet]];
  for (let i = 0; i < subnets.length; i++) for (let j = i + 1; j < subnets.length; j++) {
    if (overlaps(subnets[i][1], subnets[j][1])) throw new ConfigError(`${subnets[i][0]} and ${subnets[j][0]} must not overlap`);
  }
  if (typeof root.relay !== "string" || !root.relay) throw new ConfigError("relay must name a server");
  const listenPort = root.listen_port ?? 51820;
  if (!Number.isInteger(listenPort) || listenPort < 1 || listenPort > 65535) throw new ConfigError("listen_port must be an integer between 1 and 65535");
  if ((typeof root.seed !== "string" && typeof root.seed !== "number") || typeof root.seed === "boolean" || String(root.seed) === "") throw new ConfigError("seed must be a non-empty string or integer");

  function parseNodes(group, subnet) {
    const result = new Map();
    for (const [name, value] of Object.entries(mapping(root[group] ?? {}, group))) {
      if (!nodeNamePattern.test(name)) throw new ConfigError(`invalid ${group} node name: ${JSON.stringify(name)}`);
      const data = mapping(value, `${group}.${name}`);
      const address = parseIPv4(data.address, `${group}.${name}.address`);
      if (address.number < subnet.network || address.number > subnet.broadcast) throw new ConfigError(`${group}.${name} address ${address.text} is outside ${subnet.text}`);
      if (address.number === subnet.network || address.number === subnet.broadcast) throw new ConfigError(`${group}.${name} address ${address.text} is not a usable host address`);
      const privateKey = data.private_key == null ? null : String(data.private_key).trim();
      if (privateKey !== null) base64ToBytes(privateKey, name);
      result.set(name, {
        name, group, address: address.text,
        endpoint: group === "server" ? parseEndpoint(data.endpoint, `${group}.${name}`) : null,
        privateKey,
        postup: optionalCommand(data.postup, "postup", name),
        postdown: optionalCommand(data.postdown, "postdown", name),
      });
    }
    return result;
  }

  const servers = parseNodes("server", serverSubnet);
  const clients = parseNodes("client", clientSubnet);
  const vpns = parseNodes("vpn", vpnSubnet);
  const allEntries = [...servers, ...clients, ...vpns];
  const names = new Set();
  for (const [name] of allEntries) { if (names.has(name)) throw new ConfigError(`node names must be unique across groups: ${name}`); names.add(name); }
  if (!servers.has(root.relay)) throw new ConfigError(`relay ${JSON.stringify(root.relay)} does not exist in server`);
  const addresses = new Map();
  for (const [, node] of allEntries) {
    if (addresses.has(node.address)) throw new ConfigError(`duplicate IP ${node.address}: ${addresses.get(node.address)} and ${node.name}`);
    addresses.set(node.address, node.name);
  }
  return { serverSubnet, clientSubnet, vpnSubnet, relay: root.relay, listenPort, seed: String(root.seed), servers, clients, vpns, nodes: new Map(allEntries) };
}

function littleEndianToBigInt(bytes) {
  let result = 0n;
  for (let index = bytes.length - 1; index >= 0; index--) result = (result << 8n) | BigInt(bytes[index]);
  return result;
}

function bigIntToLittleEndian(value, length) {
  const result = new Uint8Array(length);
  for (let index = 0; index < length; index++) { result[index] = Number(value & 255n); value >>= 8n; }
  return result;
}

function modPow(base, exponent, modulus) {
  let result = 1n;
  while (exponent > 0n) { if (exponent & 1n) result = result * base % modulus; base = base * base % modulus; exponent >>= 1n; }
  return result;
}

function x25519Public(privateBytes) {
  const scalar = privateBytes.slice();
  scalar[0] &= 248; scalar[31] &= 127; scalar[31] |= 64;
  const k = littleEndianToBigInt(scalar);
  const prime = (1n << 255n) - 19n;
  let x1 = 9n, x2 = 1n, z2 = 0n, x3 = 9n, z3 = 1n, swap = 0n;
  for (let bit = 254n; bit >= 0n; bit--) {
    const kt = (k >> bit) & 1n;
    swap ^= kt;
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    swap = kt;
    const a = (x2 + z2) % prime, aa = a * a % prime;
    const b = (x2 - z2 + prime) % prime, bb = b * b % prime;
    const e = (aa - bb + prime) % prime;
    const c = (x3 + z3) % prime, d = (x3 - z3 + prime) % prime;
    const da = d * a % prime, cb = c * b % prime;
    x3 = (da + cb) ** 2n % prime;
    z3 = x1 * ((da - cb + prime) % prime) ** 2n % prime;
    x2 = aa * bb % prime;
    z2 = e * (aa + 121665n * e) % prime;
  }
  if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  return bigIntToLittleEndian(x2 * modPow(z2, prime - 2n, prime) % prime, 32);
}

async function resolveKeys(network) {
  const privateKeys = new Map(), publicKeys = new Map(), owners = new Map();
  for (const [name, node] of network.nodes) {
    let privateBytes;
    if (node.privateKey) privateBytes = base64ToBytes(node.privateKey, name);
    else {
      privateBytes = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(`wggen:v1\0${network.seed}\0${name}`)));
      privateBytes[0] &= 248; privateBytes[31] &= 127; privateBytes[31] |= 64;
    }
    const privateKey = bytesToBase64(privateBytes);
    const publicKey = bytesToBase64(x25519Public(privateBytes));
    if (owners.has(publicKey)) throw new ConfigError(`duplicate public key for ${owners.get(publicKey)} and ${name}`);
    owners.set(publicKey, name); privateKeys.set(name, privateKey); publicKeys.set(name, publicKey);
  }
  return { privateKeys, publicKeys };
}

function peer(node, publicKey, allowed, keepalive = false) {
  const lines = ["[Peer]", `# ${node.name}`, `PublicKey = ${publicKey}`, `AllowedIPs = ${allowed.join(", ")}`];
  if (node.endpoint) lines.push(`Endpoint = ${node.endpoint}`);
  if (keepalive) lines.push("PersistentKeepalive = 25");
  return lines;
}

function render(network, node, privateKeys, publicKeys) {
  const lines = ["[Interface]", `Address = ${node.address}/32`, `PrivateKey = ${privateKeys.get(node.name)}`];
  if (node.group === "server") {
    lines.push(`ListenPort = ${network.listenPort}`);
    if (node.name === network.relay) lines.push("PostUp = sysctl -w net.ipv4.ip_forward=1");
    if (node.postup) lines.push(`PostUp = ${node.postup}`);
    if (node.postdown) lines.push(`PostDown = ${node.postdown}`);
    for (const server of network.servers.values()) if (server.name !== node.name) {
      const allowed = [`${server.address}/32`];
      if (server.name === network.relay) allowed.push(network.vpnSubnet.text);
      lines.push("", ...peer(server, publicKeys.get(server.name), allowed));
    }
    for (const client of network.clients.values()) lines.push("", ...peer(client, publicKeys.get(client.name), [`${client.address}/32`]));
    if (node.name === network.relay) for (const vpn of network.vpns.values()) lines.push("", ...peer(vpn, publicKeys.get(vpn.name), [`${vpn.address}/32`]));
  } else if (node.group === "client") {
    if (node.postup) lines.push(`PostUp = ${node.postup}`);
    if (node.postdown) lines.push(`PostDown = ${node.postdown}`);
    const relay = network.servers.get(network.relay);
    lines.push("", ...peer(relay, publicKeys.get(relay.name), [`${relay.address}/32`, network.clientSubnet.text, network.vpnSubnet.text], true));
    for (const server of network.servers.values()) if (server.name !== relay.name) lines.push("", ...peer(server, publicKeys.get(server.name), [`${server.address}/32`], true));
  } else {
    if (node.postup) lines.push(`PostUp = ${node.postup}`);
    if (node.postdown) lines.push(`PostDown = ${node.postdown}`);
    const relay = network.servers.get(network.relay);
    lines.push("", ...peer(relay, publicKeys.get(relay.name), [network.serverSubnet.text, network.clientSubnet.text, network.vpnSubnet.text], true));
  }
  return `${lines.join("\n")}\n`;
}

function topologyDefinition(network) {
  const ids = new Map([...network.nodes.keys()].map((name, index) => [name, `node${index}`]));
  const safe = (value) => String(value).replace(/\\/g, "\\\\").replace(/"/g, "&quot;");
  const lines = ["flowchart TB"];
  const group = (title, nodes) => {
    lines.push(`  subgraph group${lines.length}["${safe(title)}"]`);
    for (const node of nodes.values()) {
      const relay = node.name === network.relay ? " — relay" : "";
      lines.push(`    ${ids.get(node.name)}["${safe(node.name + relay)}<br/>${node.address}"]`);
    }
    lines.push("  end");
  };
  group(`Server subnet: ${network.serverSubnet.text}`, network.servers);
  group(`Client subnet: ${network.clientSubnet.text}`, network.clients);
  group(`VPN subnet: ${network.vpnSubnet.text}`, network.vpns);
  const servers = [...network.servers.values()];
  const clients = [...network.clients.values()];
  const vpns = [...network.vpns.values()];
  for (let left = 0; left < servers.length; left++) for (let right = left + 1; right < servers.length; right++) lines.push(`  ${ids.get(servers[left].name)} ---|direct peer| ${ids.get(servers[right].name)}`);
  for (const server of servers) for (const client of clients) lines.push(`  ${ids.get(server.name)} ---|direct peer| ${ids.get(client.name)}`);
  for (const vpn of vpns) lines.push(`  ${ids.get(network.relay)} ---|hub peer| ${ids.get(vpn.name)}`);
  for (let left = 0; left < clients.length; left++) for (let right = left + 1; right < clients.length; right++) lines.push(`  ${ids.get(clients[left].name)} -. "via ${safe(network.relay)}" .-> ${ids.get(clients[right].name)}`);
  for (const vpn of vpns) for (const node of [...servers, ...clients]) if (node.name !== network.relay) lines.push(`  ${ids.get(vpn.name)} -. "via ${safe(network.relay)}" .-> ${ids.get(node.name)}`);
  return lines.join("\n");
}

const yamlInput = document.querySelector("#yaml-input");
const fileInput = document.querySelector("#file-input");
const status = document.querySelector("#status");
const summary = document.querySelector("#summary");
const tabs = document.querySelector("#tabs");
const preview = document.querySelector("#preview code");
const downloadButton = document.querySelector("#download-button");
const topology = document.querySelector("#topology");
const topologyModal = document.querySelector("#topology-modal");
const topologyZoom = document.querySelector("#topology-zoom");
const topologyClose = document.querySelector("#topology-close");
const qrCode = document.querySelector("#qr-code");
const qrNode = document.querySelector("#qr-node");
let generated = new Map();
let diagramSequence = 0;

function setStatus(message, type) { status.textContent = message; status.className = `status ${type}`; }

function highlightConfig(config) {
  const fragment = document.createDocumentFragment();
  const lines = config.split("\n");
  lines.forEach((line, index) => {
    if (/^\[[^\]]+]$/.test(line)) {
      const section = document.createElement("span");
      section.className = "syntax-section"; section.textContent = line; fragment.append(section);
    } else if (line.startsWith("#")) {
      const comment = document.createElement("span");
      comment.className = "syntax-comment"; comment.textContent = line; fragment.append(comment);
    } else {
      const match = line.match(/^([A-Za-z]+)(\s*=\s*)(.*)$/);
      if (match) {
        const key = document.createElement("span");
        key.className = "syntax-key"; key.textContent = match[1];
        const operator = document.createElement("span");
        operator.className = "syntax-operator"; operator.textContent = match[2];
        const value = document.createElement("span");
        value.className = `syntax-value syntax-${match[1].toLowerCase()}`; value.textContent = match[3];
        fragment.append(key, operator, value);
      } else fragment.append(document.createTextNode(line));
    }
    if (index < lines.length - 1) fragment.append(document.createTextNode("\n"));
  });
  preview.replaceChildren(fragment);
}

async function validateAndResolve() {
  if (!window.jsyaml) throw new ConfigError("The YAML parser failed to load. Check your internet connection and reload.");
  const network = loadNetwork(yamlInput.value);
  const keys = await resolveKeys(network);
  return { network, keys };
}

function selectTab(name) {
  for (const tab of tabs.children) tab.setAttribute("aria-selected", String(tab.dataset.name === name));
  const config = generated.get(name) ?? "";
  highlightConfig(config);
  qrNode.textContent = name;
  qrCode.replaceChildren();
  if (!window.QRCode) {
    qrCode.className = "qr-placeholder";
    qrCode.textContent = "QR library unavailable.";
    return;
  }
  try {
    qrCode.className = "";
    new window.QRCode(qrCode, { text: config, width: 196, height: 196, colorDark: "#07110a", colorLight: "#ffffff", correctLevel: window.QRCode.CorrectLevel.L });
  } catch (error) {
    qrCode.className = "qr-placeholder";
    qrCode.textContent = `This configuration is too large for a QR code: ${error.message}`;
  }
}

async function drawTopology(network) {
  if (!window.mermaid) {
    topology.className = "topology-placeholder";
    topology.textContent = "Mermaid failed to load.";
    return;
  }
  try {
    const id = `wggen-topology-${++diagramSequence}`;
    const { svg, bindFunctions } = await window.mermaid.render(id, topologyDefinition(network));
    topology.className = "";
    topology.innerHTML = svg;
    bindFunctions?.(topology);
  } catch (error) {
    topology.className = "topology-placeholder";
    topology.textContent = `Could not render topology: ${error.message}`;
  }
}

function openTopology() {
  const svg = topology.querySelector("svg");
  if (!svg) return;
  topologyZoom.replaceChildren(svg.cloneNode(true));
  topologyModal.showModal();
}

topology.addEventListener("click", openTopology);
topology.addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === " ") { event.preventDefault(); openTopology(); }
});
topologyClose.addEventListener("click", () => topologyModal.close());
topologyModal.addEventListener("click", (event) => {
  if (event.target === topologyModal) topologyModal.close();
});

document.querySelector("#validate-button").addEventListener("click", async () => {
  setStatus("Validating network and resolving keys…", "neutral");
  try {
    const { network } = await validateAndResolve();
    setStatus(`Valid configuration · ${network.nodes.size} nodes · relay ${network.relay}`, "success");
  } catch (error) { setStatus(`Error: ${error.message}`, "error"); }
});

document.querySelector("#generate-button").addEventListener("click", async () => {
  setStatus("Generating keys and configurations…", "neutral");
  try {
    const { network, keys } = await validateAndResolve();
    generated = new Map(); tabs.replaceChildren();
    for (const [name, node] of network.nodes) {
      generated.set(name, render(network, node, keys.privateKeys, keys.publicKeys));
      const tab = document.createElement("button");
      tab.type = "button"; tab.className = "tab"; tab.dataset.name = name; tab.textContent = name; tab.setAttribute("role", "tab"); tab.setAttribute("aria-selected", "false");
      tab.addEventListener("click", () => selectTab(name)); tabs.append(tab);
    }
    const first = generated.keys().next().value;
    if (first) selectTab(first);
    summary.className = "summary";
    summary.textContent = `${network.nodes.size} configurations ready · ${network.servers.size} server · ${network.clients.size} client · ${network.vpns.size} VPN`;
    downloadButton.disabled = generated.size === 0;
    await drawTopology(network);
    setStatus(`Generated ${generated.size} configurations locally.`, "success");
  } catch (error) { setStatus(`Error: ${error.message}`, "error"); }
});

downloadButton.addEventListener("click", async () => {
  if (!window.JSZip) { setStatus("Error: ZIP support failed to load. Check your internet connection and reload.", "error"); return; }
  const zip = new window.JSZip();
  for (const [name, config] of generated) zip.file(`${name}/wg0.conf`, config);
  const blob = await zip.generateAsync({ type: "blob", compression: "DEFLATE" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob); link.download = "wggen-configs.zip"; link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});

fileInput.addEventListener("change", async () => {
  const [file] = fileInput.files;
  if (!file) return;
  yamlInput.value = await file.text();
  try { localStorage.setItem(storageKey, yamlInput.value); } catch { /* Storage can be disabled. */ }
  setStatus(`Loaded ${file.name}.`, "neutral");
});

yamlInput.addEventListener("input", () => {
  try { localStorage.setItem(storageKey, yamlInput.value); } catch { /* Storage can be disabled. */ }
});

try { yamlInput.value = localStorage.getItem(storageKey) ?? DEFAULT_YAML; }
catch { yamlInput.value = DEFAULT_YAML; }

if (window.mermaid) window.mermaid.initialize({ startOnLoad: false, securityLevel: "strict", theme: "dark", flowchart: { htmlLabels: true, curve: "basis" } });
