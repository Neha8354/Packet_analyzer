import assert from "node:assert/strict";
import test from "node:test";
import { analyzeCapture } from "../public/pcap.js";
import { sampleCapture } from "../public/sample.js";
import { filterPreview, previewCsv } from "../public/preview.js";

const { rows } = analyzeCapture(sampleCapture());

test("combines protocol and IP filtering", () => {
  assert.deepEqual(filterPreview(rows, "UDP", " 198.51.100.2 ").map(row => row.number), [2, 4, 5, 6, 7, 8, 9, 11]);
});

test("matches a numeric port exactly", () => {
  assert.deepEqual(filterPreview(rows, "", "443").map(row => row.number), [1, 10]);
  assert.deepEqual(filterPreview(rows, "", "44"), []);
});

test("exports just the selected rows", () => {
  const csv = previewCsv(filterPreview(rows, "DNS", "EXAMPLE.NET"));
  assert.equal(csv.trim().split("\r\n").length, 3);
  assert.match(csv, /DNS query: api\.example\.net AAAA/);
  assert.match(csv, /DNS reply: api\.example\.net AAAA — 2001:db8::14/);
  assert.doesNotMatch(csv, /TCP|ICMP|example\.com|example\.org/);
});
