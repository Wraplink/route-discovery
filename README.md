# OPNsense route discovery

Export a ZIP, PCAP, or PCAPNG from **Interfaces → Diagnostics → Packet Capture**.
Capture on the client-facing interface and start before reproducing the request.
Use one client IP per run. Docker provides Python, TShark, and curl.

Build the image from the project directory.

```sh
docker build -t route-discovery .
```

If your network blocks Docker Hub authentication, use the Debian Bookworm
slim image from a registry approved for your Docker daemon:

```sh
docker build --build-arg BASE_IMAGE=registry.example.com/library/debian:bookworm-slim -t route-discovery .
```

Replace the example image reference with your registry's full image reference.
The builder also needs access to the Debian package repositories. If your
development host cannot reach either service, build on an approved machine
with the same CPU architecture and export the finished image:

```sh
docker image save -o route-discovery.tar route-discovery:latest
```

Transfer the archive to the development host and load it there:

```sh
docker image load -i route-discovery.tar
```

Run Route Discovery on the affected Linux client using Docker host networking.
The tool accepts the exported ZIP, a raw PCAP, or a PCAPNG. The command uses
your Linux account's numeric ID so the container can read your capture.

```sh
docker run --rm --network host \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=${PWD}/capture.zip,target=/capture.zip,readonly" \
  route-discovery /capture.zip --client 192.168.1.20 > report.json
```

By default, the tool checks each captured TCP IP and port from the machine
running the command, equivalent to `telnet IP PORT`. After TCP connects on port
443, the tool also sends an unauthenticated GET to `/`.

| Live result | Report recommendation |
| --- | --- |
| Connection failed on port 443 | `dns_override` (DNS hijack) |
| Connection failed on any other port | `full_route` |
| TCP/443 connected and the GET returned 401, 403, or 404, or timed out | `dns_override` |
| All other results | None |

If an endpoint recommended for DNS hijack has no captured hostname, the report adds
`dns_override_needs_hostname`.

For UDP, the tool sends one empty datagram per captured IP and port and waits
up to `--timeout` seconds for a reply. The result appears in `probe.connectivity`.

| UDP result | Meaning |
| --- | --- |
| `udp_reply` | A datagram came back from the target IP and port. |
| `udp_refused` | The socket reported a refusal, typically after an ICMP port-unreachable message. |
| `udp_no_response` | The probe timed out. A reachable service may ignore an empty datagram and require a protocol-specific request. |
| `udp_error` | The socket reported another error. See `probe.error` for details. |

`reply_seen` still records whether the original capture contains a reply.
Live UDP results are diagnostic only.

For capture-only analysis, use `--offline` and Docker's `--network none`.
Capture-only reports contain no routing recommendations. The existing
`--probe` option still enables live checks explicitly.

Use `--http-path /api/status` to choose the request path and also probe connected
TCP endpoints on other ports where HTTP was decoded. The request uses the
captured IP and preserves a known hostname for HTTP and TLS. Use the actual
service path when possible, since an unauthenticated GET can return 401, 403,
or 404 on a reachable server. Captured HTTP statuses and DNS errors remain
diagnostic only.
The tool does not change OPNsense settings.

Hostname attribution uses visible HTTP Host or TLS SNI first, then earlier DNS
answers addressed to the client. Shared IPs can make DNS attribution ambiguous.
Encrypted or cached DNS may leave no visible name. TCP flows are included when
the initial outbound SYN is captured. Captured HTTP status codes are available
for decoded traffic. HTTPS usually requires a live probe to see the status.
