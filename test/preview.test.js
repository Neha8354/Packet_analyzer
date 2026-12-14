import assert from "node:assert/strict";
import test from "node:test";
import { analyzeCapture } from "../public/pcap.js";
import { sampleCapture } from "../public/sample.js";
import { filterPreview, previewCsv } from "../public/preview.js";

const { rows } = analyzeCapture(sampleCapture());

test("combines protocol and IP filtering", () => {
  assert.deepEqual(filterPreview(rows, "UDP", " 198.51.100.2 ").map(row => row.number), [2]);
});

test("matches a numeric port exactly", () => {
  assert.deepEqual(filterPreview(rows, "", "443").map(row => row.number), [1]);
  assert.deepEqual(filterPreview(rows, "", "44"), []);
});

test("exports just the selected rows", () => {
  const csv = previewCsv(filterPreview(rows, "UDP", ""));
  assert.match(csv, /"2","UDP","192\.0\.2\.1:53000","198\.51\.100\.2:53","54"/);
  assert.doesNotMatch(csv, /TCP|ICMP/);
});
