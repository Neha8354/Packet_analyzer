const lookups = [
  { name: "www.example.com", type: 1, answer: [203, 0, 113, 10] },
  { name: "api.example.net", type: 28, answer: [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20] },
  { name: "missing.example.org", type: 1 },
];
const pattern = [6, 17, 1, 0, 0, 0, 0, 0, 0, 6, 17, 1];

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

export function sampleCapture({ little = true, count = pattern.length } = {}) {
  const frames = Array.from({ length: count }, (_, index) => {
    const entry = index % pattern.length;
    if (pattern[entry]) return { protocol: pattern[entry], length: 54 };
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
  for (const { protocol, length, message, reply } of frames) {
    view.setUint32(record + 8, length, little);
    view.setUint32(record + 12, length, little);
    const frame = record + 16;
    view.setUint16(frame + 12, 0x0800);
    const ip = frame + 14;
    view.setUint8(ip, 0x45);
    view.setUint16(ip + 2, length - 14);
    view.setUint8(ip + 9, protocol);
    view.setUint32(ip + 12, reply ? 0xc6336402 : 0xc0000201);
    view.setUint32(ip + 16, reply ? 0xc0000201 : 0xc6336402);
    if (protocol === 6 || protocol === 17) {
      view.setUint16(ip + 20, reply ? 53 : 53000);
      view.setUint16(ip + 22, reply ? 53000 : protocol === 6 ? 443 : message ? 53 : 50000);
    }
    if (protocol === 6) view.setUint8(ip + 32, 0x50);
    if (protocol === 17) view.setUint16(ip + 24, length - 34);
    if (message) new Uint8Array(buffer, frame + 42, message.length).set(message);
    record += 16 + length;
  }
  return buffer;
}
