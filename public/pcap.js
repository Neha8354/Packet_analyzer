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
  if (type === 0x0806) return { protocol: "ARP" };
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

  const address = offset => v4
    ? Array.from({ length: 4 }, (_, index) => frame.getUint8(offset + index)).join(".")
    : ipv6Address(frame, offset);
  const sourceAddress = address(start + (v4 ? 12 : 8));
  const destinationAddress = address(start + (v4 ? 16 : 24));
  let source = sourceAddress;
  let destination = destinationAddress;
  let sourcePort;
  let destinationPort;

  if (firstFragment && ((id === 6 && offset + 20 <= end) ||
      (id === 17 && offset + 8 <= end && frame.getUint16(offset + 4) >= 8))) {
    sourcePort = frame.getUint16(offset);
    destinationPort = frame.getUint16(offset + 2);
    source = (v4 ? sourceAddress : "[" + sourceAddress + "]") + ":" + sourcePort;
    destination = (v4 ? destinationAddress : "[" + destinationAddress + "]") + ":" + destinationPort;
  }
  return { protocol, source, destination, sourceAddress, destinationAddress, sourcePort, destinationPort };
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
