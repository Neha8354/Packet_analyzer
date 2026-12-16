export const MAX_BYTES = 32 * 1024 * 1024;

const MAGIC = new Map([
  [0xa1b2c3d4, false], [0xd4c3b2a1, true],
  [0xa1b23c4d, false], [0x4d3cb2a1, true],
]);
const protocols = new Map([[1, "ICMP"], [6, "TCP"], [17, "UDP"], [58, "ICMPv6"]]);

function ipv6Address(frame, offset) {
  const groups = Array.from({ length: 8 }, (_, index) => frame.getUint16(offset + index * 2));
  let bestStart = 0;
  let bestLength = 1;
  for (let i = 0; i < groups.length;) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    const start = i;
    while (i < groups.length && groups[i] === 0) i++;
    if (i - start > bestLength) {
      bestStart = start;
      bestLength = i - start;
    }
  }
  const hex = groups.map(group => group.toString(16));
  if (bestLength === 1) return hex.join(":");
  return hex.slice(0, bestStart).join(":") + "::" +
    hex.slice(bestStart + bestLength).join(":");
}

const dnsTypes = new Map([[1, "A"], [2, "NS"], [5, "CNAME"], [12, "PTR"], [15, "MX"], [16, "TXT"], [28, "AAAA"], [33, "SRV"], [65, "HTTPS"]]);
const dnsCodes = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"];

function ipv4Address(frame, offset) {
  return Array.from({ length: 4 }, (_, index) => frame.getUint8(offset + index)).join(".");
}

function macAddress(frame, offset) {
  return Array.from({ length: 6 }, (_, index) =>
    frame.getUint8(offset + index).toString(16).padStart(2, "0")
  ).join(":");
}

function arpFrame(frame, start, preview) {
  const protocol = "ARP";
  if (!preview || start + 28 > frame.byteLength || frame.getUint16(start) !== 1 ||
      frame.getUint16(start + 2) !== 0x0800 || frame.getUint16(start + 4) !== 0x0604) return { protocol };
  const source = ipv4Address(frame, start + 14);
  const destination = ipv4Address(frame, start + 24);
  const senderMac = macAddress(frame, start + 8);
  const opcode = frame.getUint16(start + 6);
  let details = "ARP operation " + opcode;
  if (opcode === 1) details = `ARP request: Who has ${destination}? Tell ${source} (${senderMac}).`;
  if (opcode === 2) details = `ARP reply: ${source} is at ${senderMac}.`;
  return { protocol, source, destination, details };
}

const dhcpTypes = new Map([
  [1, "Discover"], [2, "Offer"], [3, "Request"], [4, "Decline"],
  [5, "ACK"], [6, "NAK"], [7, "Release"], [8, "Inform"],
]);

function dhcpDetails(message) {
  if (message.byteLength < 244 || message.getUint32(236) !== 0x63825363) return undefined;
  const operation = message.getUint8(0);
  if (operation !== 1 && operation !== 2) return undefined;
  const options = new Map();
  for (let offset = 240; offset < message.byteLength;) {
    const code = message.getUint8(offset++);
    if (code === 0) continue;
    if (code === 255) break;
    if (offset === message.byteLength) return undefined;
    const length = message.getUint8(offset++);
    if (offset + length > message.byteLength) return undefined;
    if (!options.has(code) && ((code === 53 && length === 1) ||
        ((code === 50 || code === 51 || code === 54) && length === 4))) options.set(code, offset);
    offset += length;
  }

  if (!options.has(53)) return undefined;
  const type = dhcpTypes.get(message.getUint8(options.get(53)));
  if (!type) return undefined;
  const fields = [];
  if (message.getUint16(1) === 0x0106) fields.push("client MAC " + macAddress(message, 28));
  if (options.has(50)) fields.push("requested IP " + ipv4Address(message, options.get(50)));
  if (message.getUint32(16) !== 0) fields.push((type === "ACK" ? "assigned IP " : "offered IP ") + ipv4Address(message, 16));
  if (options.has(54)) fields.push("server " + ipv4Address(message, options.get(54)));
  if (options.has(51)) fields.push("lease " + message.getUint32(options.get(51)) + " s");
  return "DHCP " + type + (fields.length ? ": " + fields.join(" · ") : "");
}

function dnsName(message, offset, limit = message.byteLength) {
  const labels = [];
  let next;
  let expandedLength = 1;
  let hops = 0;
  while (offset < limit) {
    const size = message.getUint8(offset);
    if (size === 0) return { name: labels.join(".") || ".", next: next ?? offset + 1 };
    if ((size & 0xc0) === 0xc0) {
      if (offset + 2 > limit || ++hops > 32) return null;
      const target = message.getUint16(offset) & 0x3fff;
      if (target < 12 || target >= offset) return null;
      next ??= offset + 2;
      limit = offset;
      offset = target;
      continue;
    }
    expandedLength += size + 1;
    if (size > 63 || expandedLength > 255 || offset + 1 + size > limit) return null;
    let label = "";
    for (let i = 1; i <= size; i++) {
      const byte = message.getUint8(offset + i);
      const char = String.fromCharCode(byte);
      label += /[A-Za-z0-9_-]/.test(char) ? char : "\\" + String(byte).padStart(3, "0");
    }
    labels.push(label);
    offset += size + 1;
  }
  return null;
}

function dnsDetails(message) {
  const size = message.byteLength;
  if (size < 12 || message.getUint16(4) !== 1) return undefined;
  const flags = message.getUint16(2);
  if ((flags & 0x7800) !== 0) return undefined;
  const question = dnsName(message, 12);
  if (!question || question.next + 4 > size) return undefined;
  const type = message.getUint16(question.next);
  const subject = question.name + " " + (dnsTypes.get(type) ?? "TYPE" + type);
  if ((flags & 0x8000) === 0) return "DNS query: " + subject;

  const code = flags & 15;
  const answerCount = message.getUint16(6);
  const reply = "DNS reply: " + subject;
  if (flags & 0x0200) return reply + " — truncated";
  if (code) return reply + " — " + (dnsCodes[code] ?? "RCODE " + code);
  if (answerCount === 0) return reply + " — no answers";

  const answers = [];
  let offset = question.next + 4;
  const inspected = Math.min(answerCount, 12);
  for (let i = 0; i < inspected; i++) {
    const owner = dnsName(message, offset);
    if (!owner || owner.next + 10 > size) return undefined;
    const recordType = message.getUint16(owner.next);
    const recordClass = message.getUint16(owner.next + 2);
    const length = message.getUint16(owner.next + 8);
    const data = owner.next + 10;
    offset = data + length;
    if (offset > size) return undefined;
    if (recordClass !== 1) continue;
    if (recordType === 1 && length === 4) answers.push(ipv4Address(message, data));
    if (recordType === 28 && length === 16) answers.push(ipv6Address(message, data));
    if (recordType === 5) {
      const alias = dnsName(message, data, offset);
      if (alias?.next === offset) answers.push("CNAME " + alias.name);
    }
  }
  const count = answerCount + (answerCount === 1 ? " answer" : " answers");
  return reply + " — " + (answers.length ? answers.join(", ") + " (" + count + ")" : count);
}

function ipv6Transport(frame, start, end) {
  let id = frame.getUint8(start + 6);
  let offset = start + 40;
  while (id === 0 || id === 43 || id === 44 || id === 51 || id === 60) {
    if (offset + 8 > end) return null;
    const next = frame.getUint8(offset);
    if (id === 44 && (frame.getUint16(offset + 2) & 0xfff8) !== 0) {
      return { id: next, offset, firstFragment: false };
    }
    const field = frame.getUint8(offset + 1);
    const length = id === 44 ? 8 : id === 51 ? (field + 2) * 4 : (field + 1) * 8;
    if ((id === 51 && length < 12) || offset + length > end) return null;
    id = next;
    offset += length;
  }
  return { id, offset, firstFragment: true };
}

function packetFrame(frame, preview) {
  if (frame.byteLength < 14) return { protocol: "Incomplete" };
  let type = frame.getUint16(12);
  let start = 14;
  while (type === 0x8100 || type === 0x88a8) {
    if (start + 4 > frame.byteLength) return { protocol: "Incomplete" };
    type = frame.getUint16(start + 2);
    start += 4;
  }
  if (type === 0x0806) return arpFrame(frame, start, preview);
  if (type !== 0x0800 && type !== 0x86dd) return { protocol: "Other Ethernet" };

  const v4 = type === 0x0800;
  const minimum = v4 ? 20 : 40;
  if (start + minimum > frame.byteLength) return { protocol: "Incomplete" };
  const header = frame.getUint8(start);
  if (header >> 4 !== (v4 ? 4 : 6)) return { protocol: "Incomplete" };
  const length = v4 ? (header & 15) * 4 : minimum;
  if (length < minimum || start + length > frame.byteLength) return { protocol: "Incomplete" };

  const ipEnd = start + (v4 ? frame.getUint16(start + 2) : 40 + frame.getUint16(start + 4));
  if (ipEnd < start + length) return { protocol: "Incomplete" };
  const end = Math.min(ipEnd, frame.byteLength);
  const transport = v4
    ? {
        id: frame.getUint8(start + 9),
        offset: start + length,
        firstFragment: (frame.getUint16(start + 6) & 0x1fff) === 0,
      }
    : ipv6Transport(frame, start, end);
  if (!transport) return { protocol: "Incomplete" };
  const { id, offset, firstFragment } = transport;
  const protocol = protocols.get(id) ?? "IP " + id;
  if (!preview) return { protocol };

  const address = v4 ? ipv4Address : ipv6Address;
  const sourceAddress = address(frame, start + (v4 ? 12 : 8));
  const destinationAddress = address(frame, start + (v4 ? 16 : 24));
  let source = sourceAddress;
  let destination = destinationAddress;
  let sourcePort;
  let destinationPort;
  let application;
  let details;

  if (firstFragment && ((id === 6 && offset + 20 <= end) ||
      (id === 17 && offset + 8 <= end && frame.getUint16(offset + 4) >= 8))) {
    sourcePort = frame.getUint16(offset);
    destinationPort = frame.getUint16(offset + 2);
    source = (v4 ? sourceAddress : "[" + sourceAddress + "]") + ":" + sourcePort;
    destination = (v4 ? destinationAddress : "[" + destinationAddress + "]") + ":" + destinationPort;
    if (id === 17) {
      const length = frame.getUint16(offset + 4);
      const dns = sourcePort === 53 || destinationPort === 53;
      const dhcp = v4 && ((sourcePort === 67 && (destinationPort === 68 || destinationPort === 67)) ||
        (sourcePort === 68 && destinationPort === 67));
      if ((dns || dhcp) && offset + length <= end) {
        const message = new DataView(frame.buffer, frame.byteOffset + offset + 8, length - 8);
        details = dns ? dnsDetails(message) : dhcpDetails(message);
        if (details) application = dns ? "DNS" : "DHCP";
      }
    }
  }
  return { protocol, source, destination, sourceAddress, destinationAddress, sourcePort, destinationPort, application, details };
}

export function analyzeCapture(buffer) {
  if (buffer.byteLength > MAX_BYTES) throw new Error("Choose a file up to 32 MiB.");
  if (buffer.byteLength < 24) throw new Error("The PCAP header is incomplete.");
  const view = new DataView(buffer);
  const little = MAGIC.get(view.getUint32(0));
  if (little === undefined) throw new Error("Choose a classic .pcap file.");
  if ((view.getUint32(20, little) & 0xffff) !== 1) throw new Error("Choose an Ethernet capture.");

  const snapLen = view.getUint32(16, little);
  const counts = new Map();
  const rows = [];
  let packets = 0;
  let bytes = 0;

  for (let pos = 24; pos < buffer.byteLength;) {
    if (pos + 16 > buffer.byteLength) throw new Error("A packet record header is incomplete.");
    const captured = view.getUint32(pos + 8, little);
    pos += 16;
    if (captured > snapLen || pos + captured > buffer.byteLength) {
      throw new Error("A packet record has an invalid or incomplete capture length.");
    }

    const preview = rows.length < 100;
    const frame = new DataView(buffer, pos, captured);
    const packet = packetFrame(frame, preview);
    counts.set(packet.protocol, (counts.get(packet.protocol) ?? 0) + 1);
    packets++;
    bytes += captured;
    if (preview) rows.push({ ...packet, number: packets, captured });
    pos += captured;
  }

  return { packets, bytes, counts: Object.fromEntries(counts), rows };
}
