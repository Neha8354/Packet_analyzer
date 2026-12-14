export function sampleCapture({ little = true, count = 3 } = {}) {
  const buffer = new ArrayBuffer(24 + count * (16 + 54));
  const view = new DataView(buffer);
  view.setUint32(0, 0xa1b2c3d4, little);
  view.setUint16(4, 2, little);
  view.setUint16(6, 4, little);
  view.setUint32(16, 65535, little);
  view.setUint32(20, 1, little);

  for (let i = 0; i < count; i++) {
    const record = 24 + i * 70;
    view.setUint32(record + 8, 54, little);
    view.setUint32(record + 12, 54, little);
    const frame = record + 16;
    view.setUint16(frame + 12, 0x0800);
    const ip = frame + 14;
    view.setUint8(ip, 0x45);
    view.setUint16(ip + 2, 40);
    const protocol = [6, 17, 1][i % 3];
    view.setUint8(ip + 9, protocol);
    view.setUint32(ip + 12, 0xc0000201);
    view.setUint32(ip + 16, 0xc6336402);
    view.setUint16(ip + 20, 53000);
    view.setUint16(ip + 22, protocol === 6 ? 443 : 53);
    if (protocol === 6) view.setUint8(ip + 32, 0x50);
    if (protocol === 17) view.setUint16(ip + 24, 20);
  }
  return buffer;
}
