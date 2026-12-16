import { MAX_BYTES } from "./pcap.js";
import { sampleCapture } from "./sample.js";
import { filterPreview, previewCsv } from "./preview.js";

const input = document.querySelector("#capture");
const sample = document.querySelector("#sample");
const status = document.querySelector("#status");
const results = document.querySelector("#results");
const protocol = document.querySelector("#protocol");
const endpoint = document.querySelector("#endpoint");
const exportButton = document.querySelector("#export");
const number = new Intl.NumberFormat();
let preview = [];
let visibleRows = [];

function show(name, data) {
  document.querySelector("#filename").textContent = name;
  const metrics = [["Packets", data.packets], ["Captured bytes", data.bytes], ...Object.entries(data.counts)];
  document.querySelector("#metrics").replaceChildren(...metrics.map(([label, value]) => {
    const card = document.createElement("div");
    const term = document.createElement("dt");
    const definition = document.createElement("dd");
    term.textContent = label;
    definition.textContent = number.format(value);
    card.append(term, definition);
    return card;
  }));
  preview = data.rows;
  protocol.replaceChildren(new Option("All protocols", ""), ...Array.from(
    new Set(preview.map(packet => packet.protocol)), name => new Option(name, name)
  ));
  for (const application of new Set(preview.map(packet => packet.application).filter(Boolean))) {
    protocol.add(new Option(application, application));
  }
  endpoint.value = "";
  document.querySelector("#caption").textContent = "Preview of the first " +
    number.format(preview.length) + " of " + number.format(data.packets) + " packets";
  renderPreview();
  results.hidden = false;
}

function renderPreview() {
  visibleRows = filterPreview(preview, protocol.value, endpoint.value);
  exportButton.disabled = visibleRows.length === 0;
  document.querySelector("#preview-status").textContent = number.format(visibleRows.length) +
    " of " + number.format(preview.length) + " preview rows shown.";
  document.querySelector("#rows").replaceChildren(...visibleRows.map(packet => {
    const row = document.createElement("tr");
    for (const value of [packet.number, packet.protocol, packet.source ?? "—", packet.destination ?? "—", packet.captured, packet.details ?? "—"]) {
      row.insertCell().textContent = value;
    }
    return row;
  }));
}

protocol.addEventListener("change", renderPreview);
endpoint.addEventListener("input", renderPreview);
exportButton.addEventListener("click", () => {
  const file = new Blob([previewCsv(visibleRows)], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(file);
  const link = document.createElement("a");
  link.href = url;
  link.download = "packet-preview.csv";
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

async function openCapture(name, load) {
  results.hidden = true;
  input.disabled = sample.disabled = true;
  status.classList.remove("error");
  status.textContent = "Analyzing " + name + "…";
  let worker;
  try {
    const buffer = await load();
    worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
    const data = await new Promise((resolve, reject) => {
      worker.onmessage = ({ data }) => data.error ? reject(new Error(data.error)) : resolve(data.result);
      worker.onerror = () => reject(new Error("The capture worker did not start."));
      worker.postMessage(buffer, [buffer]);
    });
    show(name, data);
    status.textContent = "Analysis complete.";
  } catch (error) {
    status.textContent = error.message;
    status.classList.add("error");
  } finally {
    worker?.terminate();
    input.disabled = sample.disabled = false;
  }
}

input.addEventListener("change", () => {
  const file = input.files[0];
  input.value = "";
  if (!file) return;
  openCapture(file.name, () => {
    if (file.size > MAX_BYTES) throw new Error("Choose a file up to 32 MiB.");
    return file.arrayBuffer();
  });
});
sample.addEventListener("click", () => openCapture("Sample capture", sampleCapture));
