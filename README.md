# Packet Analyzer

A browser-based viewer for classic Ethernet PCAP files. It counts packets by protocol and shows source and destination addresses, ports, and captured sizes. Analysis runs in a worker on the user's device.

## Use it

Open the deployed page and choose **Try sample** or select a `.pcap` file up to 32 MiB. The viewer shows up to 100 packet records and counts the entire capture. It supports classic PCAP with microsecond or nanosecond timestamps, IPv4, IPv6, TCP, UDP, ICMP, and Ethernet with VLAN tags. IPv6 packet headers with extension headers are counted by their immediate next-header value.

Use **Protocol** and **Search IP or port** to refine the first 100 packet records. **Download CSV** saves the rows currently shown.

## Run locally

From the repository root, run `python -m http.server 8000 --directory public` and open [localhost:8000](http://localhost:8000). Run `npm test` with Node.js 20 or later to execute the parser tests. The app has no package dependencies.

For Vercel, import this repository using the included static project configuration.
