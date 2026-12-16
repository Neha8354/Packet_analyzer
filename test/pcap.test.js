import assert from "node:assert/strict";
import test from "node:test";
import { analyzeCapture } from "../public/pcap.js";
import { sampleCapture } from "../public/sample.js";

for (const little of [true, false]) {
  test("reads the sample with " + (little ? "little" : "big") + "-endian PCAP headers", () => {
    const result = analyzeCapture(sampleCapture({ little }));
    assert.equal(result.packets, 12);
    assert.deepEqual(result.counts, { TCP: 2, UDP: 8, ICMP: 2 });
    assert.equal(result.rows[0].source, "192.0.2.1:53000");
    assert.equal(result.rows[0].destination, "198.51.100.2:443");
  });
}

test("counts beyond the preview and accepts a header-only capture", () => {
  const result = analyzeCapture(sampleCapture({ count: 120 }));
  assert.equal(result.packets, 120);
  assert.equal(result.rows.length, 100);
  assert.equal(analyzeCapture(sampleCapture({ count: 0 })).packets, 0);
});

test("decodes DNS queries, compressed address answers, and NXDOMAIN responses", () => {
  const { rows } = analyzeCapture(sampleCapture());
  assert.deepEqual(rows.flatMap(row => row.dns ? [row.dns] : []), [
    "DNS query: www.example.com A",
    "DNS reply: www.example.com A — 203.0.113.10 (1 answer)",
    "DNS query: api.example.net AAAA",
    "DNS reply: api.example.net AAAA — 2001:db8::14 (1 answer)",
    "DNS query: missing.example.org A",
    "DNS reply: missing.example.org A — NXDOMAIN",
  ]);
  assert.equal(rows[4].sourcePort, 53);
});

test("keeps UDP rows when DNS is malformed or lies beyond the UDP length", () => {
  const capture = sampleCapture({ count: 4 });
  const view = new DataView(capture);
  const udp = 24 + 3 * (16 + 54) + 16 + 34;
  const question = udp + 8 + 12;
  view.setUint16(question, 0xc00c);
  assert.equal(analyzeCapture(capture).rows[3].dns, undefined);
  view.setUint16(question, 0x0377);
  view.setUint16(udp + 4, 8);
  const row = analyzeCapture(capture).rows[3];
  assert.equal(row.protocol, "UDP");
  assert.equal(row.destinationPort, 53);
  assert.equal(row.dns, undefined);
});

test("reports an incomplete packet record", () => {
  assert.throws(() => analyzeCapture(sampleCapture().slice(0, -1)), /incomplete/);
});

test("reads UDP after IPv6 options and formats a compressed address", () => {
  const frame = new Uint8Array(14 + 40 + 8 + 8);
  const ipv6 = new DataView(frame.buffer);
  ipv6.setUint16(12, 0x86dd);
  ipv6.setUint8(14, 0x60);
  ipv6.setUint16(18, 16);
  ipv6.setUint8(20, 60);
  ipv6.setUint32(22, 0x20010db8);
  ipv6.setUint8(37, 1);
  ipv6.setUint32(38, 0x20010db8);
  ipv6.setUint8(53, 2);
  ipv6.setUint8(54, 17);
  ipv6.setUint16(62, 50000);
  ipv6.setUint16(64, 53);
  ipv6.setUint16(66, 8);

  const capture = new Uint8Array(40 + frame.length);
  capture.set(new Uint8Array(sampleCapture({ count: 0 })));
  const record = new DataView(capture.buffer);
  record.setUint32(32, frame.length, true);
  record.setUint32(36, frame.length, true);
  capture.set(frame, 40);

  const result = analyzeCapture(capture.buffer);
  assert.deepEqual(result.counts, { UDP: 1 });
  assert.equal(result.rows[0].source, "[2001:db8::1]:50000");
  assert.equal(result.rows[0].destination, "[2001:db8::2]:53");
});
