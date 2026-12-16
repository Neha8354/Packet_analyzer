export function filterPreview(rows, protocol, search) {
  const term = search.trim().toLowerCase();
  const port = /^\d+$/.test(term) ? Number(term) : undefined;

  return rows.filter(row => {
    if (protocol === "DNS" ? !row.dns : protocol && row.protocol !== protocol) return false;
    if (!term) return true;
    if (port !== undefined) return row.sourcePort === port || row.destinationPort === port;
    return [row.sourceAddress, row.destinationAddress, row.source, row.destination, row.dns]
      .some(value => value?.toLowerCase().includes(term));
  });
}

export function previewCsv(rows) {
  const records = [["packet", "protocol", "source", "destination", "captured_bytes", "details"]];
  for (const row of rows) {
    records.push([row.number, row.protocol, row.source ?? "", row.destination ?? "", row.captured, row.dns ?? ""]);
  }
  return records.map(record => record.map(value =>
    "\"" + String(value).replaceAll("\"", "\"\"") + "\""
  ).join(",")).join("\r\n") + "\r\n";
}
