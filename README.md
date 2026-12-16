# Packet Analyzer

A C++17 command-line tool for Ethernet PCAP analysis and filtering, with a browser viewer for quick packet inspection. The native engine reads classic PCAP, tracks bidirectional IPv4 and IPv6 flows, and can classify applications from visible TLS Client Hello SNI, HTTP Host headers, and DNS questions.

## Tech stack

- [C++17](native/) handles PCAP parsing, flow tracking, and filtering.
- [Python](tools/make_sample.py) generates a synthetic capture for testing.
- [JavaScript, HTML, and CSS](public/) power the browser viewer.

## C++ quick start

Build with a C++17 compiler and CMake 3.16 or later. Python 3 generates the sample capture.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
python tools/make_sample.py build/sample.pcap
./build/dpi_engine analyze build/sample.pcap -n 5
./build/dpi_engine stats build/sample.pcap
./build/dpi_engine dpi build/sample.pcap build/filtered.pcap --block-app YouTube --block-domain example.net
```

With a Visual Studio build, use the executable at `build/Release/dpi_engine.exe`. The `dpi_engine input.pcap output.pcap` form is also supported.

Use `--block-ip 192.0.2.10` or `--block-ip 2001:db8::1` to match either endpoint, `--block-app YouTube` to match the classified application, or `--block-domain example.net` to match a domain and its subdomains. Parallel mode uses `--threads 4`; the `--lbs 2 --fps 2` syntax also selects four workers. Workers are reused across bounded batches, and the filter writes accepted packets in capture order.

The CLI processes saved classic Ethernet captures, including VLAN-tagged frames and common IPv6 extension headers. Application names come from metadata visible within individual captured packets, so split handshakes may limit classification. Rules act when packets are processed, so earlier records can be written before a flow's domain becomes visible. The CLI replaces the destination PCAP only after processing and closing the complete output successfully.

## Browser viewer

Open the deployed page and choose **Try sample** or select a `.pcap` file up to 32 MiB. The viewer shows up to 100 packet records and counts the entire capture. It supports classic PCAP with microsecond or nanosecond timestamps, IPv4, IPv6, TCP, UDP, ICMP, and Ethernet with VLAN tags. It follows common IPv6 extension headers to identify the transport protocol and displays IPv6 addresses in compressed form.

Choose **Try sample** to load an 18-packet demo. The **DNS** filter shows six queries and replies with domain names, IPv4 and IPv6 answers, and a reply for a name that does not exist. The viewer reads standard single-question DNS over UDP port 53 and displays A, AAAA, and CNAME answers when present.

The **ARP** filter shows an Ethernet/IPv4 request and reply with IPv4 and MAC addresses. The **DHCP** filter shows Discover, Offer, Request, and ACK from a DHCPv4 lease, including the assigned IP and lease duration. DNS and DHCP are included in the UDP total. [ARP format](https://www.rfc-editor.org/rfc/rfc826) · [DHCPv4](https://www.rfc-editor.org/rfc/rfc2131) · [DHCPv4 options](https://www.rfc-editor.org/rfc/rfc2132)

Use **Protocol** and **Search IP, port, or packet details** to refine the first 100 packet records. **Download CSV** saves the rows currently shown, including protocol details.

### Run the browser viewer locally

From the repository root, run `python -m http.server 8000 --directory public` and open [localhost:8000](http://localhost:8000). Run `npm test` with Node.js 20 or later to execute the parser tests. The app has no package dependencies.

For Vercel, import this repository using the included static project configuration.
