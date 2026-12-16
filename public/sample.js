const lookups = [
  { name: "www.example.com", type: 1, answer: [203, 0, 113, 10] },
  { name: "api.example.net", type: 28, answer: [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20] },
  { name: "missing.example.org", type: 1 },
];
const pattern = [6, 17, 1, 0, 0, 0, 0, 0, 0, 6, 17, 1, "DHCP", "DHCP", "DHCP", "DHCP", "ARP", "ARP"];
const clientMac = [0x02, 0, 0, 0, 0, 0x10];
const serverMac = [0x02, 0, 0, 0, 0, 1];
const broadcastMac = [255, 255, 255, 255, 255, 255];
const clientIp = 0xc000020a;
const serverIp = 0xc0000201;

function dnsMessage(index, reply) {
  const { name, type, answer } = lookups[index];
  const question = name.split(".").flatMap(label => [label.length, ...Array.from(label, ch => ch.charCodeAt(0))]);
  const data = reply ? answer : undefined;
  const bytes = new Uint8Array(12 + question.length + 5 + (data ? 12 + data.length : 0));
  const view = new DataView(bytes.buffer);
  view.setUint16(0, index + 1);
  view.setUint16(2, reply ? (data ? 0x8180 : 0x8183) : 0x0100);
  view.setUint16(4, 1);
  bytes.set(question, 12);
  const questionEnd = 12 + question.length + 5;
  view.setUint16(questionEnd - 4, type);
  view.setUint16(questionEnd - 2, 1);
  if (data) {
    view.setUint16(6, 1);
    view.setUint16(questionEnd, 0xc00c);
    view.setUint16(questionEnd + 2, type);
    view.setUint16(questionEnd + 4, 1);
    view.setUint32(questionEnd + 6, 60);
    view.setUint16(questionEnd + 10, data.length);
    bytes.set(data, questionEnd + 12);
  }
  return bytes;
}

function dhcpMessage(type) {
  const reply = type === 2 || type === 5;
  const bytes = new Uint8Array(300);
  const view = new DataView(bytes.buffer);
  bytes.set([reply ? 2 : 1, 1, 6]);
  view.setUint32(4, 0x12345678);
  view.setUint16(10, 0x8000);
  bytes.set(clientMac, 28);
  view.setUint32(236, 0x63825363);
  const options = [53, 1, type];
  if (reply) {
    view.setUint32(16, clientIp);
    options.push(51, 4, 0, 0, 14, 16);
  }
  if (type === 3) options.push(50, 4, 192, 0, 2, 10);
  if (type !== 1) options.push(54, 4, 192, 0, 2, 1);
  bytes.set([...options, 255], 240);
  return {
    protocol: 17, message: bytes, length: 42 + bytes.length,
    source: reply ? serverIp : 0, destination: 0xffffffff,
    sourcePort: reply ? 67 : 68, destinationPort: reply ? 68 : 67,
    sourceMac: reply ? serverMac : clientMac, destinationMac: broadcastMac,
  };
}

function writeArp(view, frame, reply) {
  const bytes = new Uint8Array(view.buffer, frame, 60);
  const sourceMac = reply ? serverMac : clientMac;
  bytes.set(reply ? clientMac : broadcastMac, 0);
  bytes.set(sourceMac, 6);
  view.setUint16(frame + 12, 0x0806);
  view.setUint16(frame + 14, 1);
  view.setUint16(frame + 16, 0x0800);
  view.setUint16(frame + 18, 0x0604);
  view.setUint16(frame + 20, reply ? 2 : 1);
  bytes.set(sourceMac, 22);
  view.setUint32(frame + 28, reply ? serverIp : clientIp);
  if (reply) bytes.set(clientMac, 32);
  view.setUint32(frame + 38, reply ? clientIp : serverIp);
}

export function sampleCapture({ little = true, count = pattern.length } = {}) {
  const frames = Array.from({ length: count }, (_, index) => {
    const entry = index % pattern.length;
    const protocol = pattern[entry];
    if (protocol === "ARP") return { arp: true, reply: entry === 17, length: 60 };
    if (protocol === "DHCP") return dhcpMessage([1, 2, 3, 5][entry - 12]);
    if (protocol) return { protocol, length: 54 };
    const lookup = entry - 3;
    const reply = lookup % 2 === 1;
    const message = dnsMessage(Math.floor(lookup / 2), reply);
    return { protocol: 17, message, reply, length: 42 + message.length };
  });
  const buffer = new ArrayBuffer(24 + frames.reduce((size, frame) => size + 16 + frame.length, 0));
  const view = new DataView(buffer);
  view.setUint32(0, 0xa1b2c3d4, little);
  view.setUint16(4, 2, little);
  view.setUint16(6, 4, little);
  view.setUint32(16, 65535, little);
  view.setUint32(20, 1, little);

  let record = 24;
  for (const packet of frames) {
    const { protocol, length, message, reply, arp } = packet;
    view.setUint32(record + 8, length, little);
    view.setUint32(record + 12, length, little);
    const frame = record + 16;
    record += 16 + length;
    if (arp) {
      writeArp(view, frame, reply);
      continue;
    }
    if (packet.sourceMac) {
      const ethernet = new Uint8Array(buffer, frame, 12);
      ethernet.set(packet.destinationMac, 0);
      ethernet.set(packet.sourceMac, 6);
    }
    view.setUint16(frame + 12, 0x0800);
    const ip = frame + 14;
    view.setUint8(ip, 0x45);
    view.setUint16(ip + 2, length - 14);
    view.setUint8(ip + 9, protocol);
    view.setUint8(ip + 8, 64);
    view.setUint32(ip + 12, packet.source ?? (reply ? 0xc6336402 : 0xc0000201));
    view.setUint32(ip + 16, packet.destination ?? (reply ? 0xc0000201 : 0xc6336402));
    if (protocol === 6 || protocol === 17) {
      view.setUint16(ip + 20, packet.sourcePort ?? (reply ? 53 : 53000));
      view.setUint16(ip + 22, packet.destinationPort ?? (reply ? 53000 : protocol === 6 ? 443 : message ? 53 : 50000));
    }
    if (protocol === 6) view.setUint8(ip + 32, 0x50);
    if (protocol === 17) view.setUint16(ip + 24, length - 34);
    if (message) new Uint8Array(buffer, frame + 42, message.length).set(message);
  }
  return buffer;
}
