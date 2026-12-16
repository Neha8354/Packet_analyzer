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

test("filters ARP and DHCP details and includes them in CSV output", () => {
  const arp = filterPreview(rows, "ARP", "02:00:00:00:00:01");
  assert.deepEqual(arp.map(row => row.number), [18]);
  assert.match(previewCsv(arp), /ARP reply: 192\.0\.2\.1 is at 02:00:00:00:00:01/);
  const dhcp = filterPreview(rows, "DHCP", "assigned ip");
  assert.deepEqual(dhcp.map(row => row.number), [16]);
  assert.match(previewCsv(dhcp), /DHCP ACK:.*assigned IP 192\.0\.2\.10/);
});
