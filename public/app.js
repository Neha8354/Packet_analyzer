import { MAX_BYTES } from "./pcap.js";
import { sampleCapture } from "./sample.js";

const input = document.querySelector("#capture");
const sample = document.querySelector("#sample");
const status = document.querySelector("#status");
const results = document.querySelector("#results");
const number = new Intl.NumberFormat();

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
  document.querySelector("#caption").textContent = "Packet preview (" + data.rows.length + " of " + data.packets + ")";
  document.querySelector("#rows").replaceChildren(...data.rows.map(packet => {
    const row = document.createElement("tr");
    for (const value of [packet.number, packet.protocol, packet.source ?? "—", packet.destination ?? "—", packet.captured]) {
      row.insertCell().textContent = value;
    }
    return row;
  }));
  results.hidden = false;
}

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
