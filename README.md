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
running the command, equivalent to `telnet IP PORT`.

| TCP result | Report recommendation |
| --- | --- |
| Connected | None |
| Connection failed on port 443 | `dns_override` (DNS hijack) |
| Connection failed on any other port | `full_route` |

If a failed TCP/443 endpoint has no captured hostname, the report adds
`dns_override_needs_hostname`. UDP entries report whether a reply was seen
in the capture. They need a protocol-specific check to verify live reachability.

For capture-only analysis, use `--offline` and Docker's `--network none`.
Capture-only reports contain no routing recommendations. The existing
`--probe` option still enables live checks explicitly.

Use `--http-path /api/status` to also send an unauthenticated GET after TCP
connects on port 443 or when HTTP was decoded in the capture. The request
uses the captured IP and preserves a known hostname for HTTP and TLS.
HTTP statuses, HTTP/TLS errors, and captured DNS errors are diagnostic only.
The tool does not change OPNsense settings.

Hostname attribution uses visible HTTP Host or TLS SNI first, then earlier DNS
answers addressed to the client. Shared IPs can make DNS attribution ambiguous.
Encrypted or cached DNS may leave no visible name. TCP flows are included when
the initial outbound SYN is captured. Captured HTTP status codes are available
for decoded traffic. HTTPS usually requires a live probe to see the status.
