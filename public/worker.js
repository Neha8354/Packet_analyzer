import { analyzeCapture } from "./pcap.js";

self.addEventListener("message", event => {
  try {
    self.postMessage({ result: analyzeCapture(event.data) });
  } catch (error) {
    self.postMessage({ error: error.message });
  }
});
