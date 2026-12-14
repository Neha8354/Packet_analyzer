import assert from "node:assert/strict";
import test from "node:test";
import { analyzeCapture } from "../public/pcap.js";
import { sampleCapture } from "../public/sample.js";

for (const little of [true, false]) {
  test("reads the sample with " + (little ? "little" : "big") + "-endian PCAP headers", () => {
    const result = analyzeCapture(sampleCapture({ little }));
    assert.equal(result.packets, 3);
    assert.deepEqual(result.counts, { TCP: 1, UDP: 1, ICMP: 1 });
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

test("reports an incomplete packet record", () => {
  assert.throws(() => analyzeCapture(sampleCapture().slice(0, -1)), /incomplete/);
});
