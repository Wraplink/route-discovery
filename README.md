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

Analyze an exported capture from the current directory. Pass the ZIP as exported. The tool ignores JSON metadata and reads the single
capture inside, even if the capture member has no extension. You can also pass
a raw PCAP or PCAPNG. The commands use your Linux account’s numeric ID so the
container can read a capture owned by your account.

```sh
docker run --rm --network none \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=${PWD}/capture.zip,target=/capture.zip,readonly" \
  route-discovery /capture.zip --client 192.168.1.20
```

Add live checks and save the JSON report. On a Linux Docker host, use host
networking to test from a machine with the same routing policy as the affected
client. Set `--dns` to the actual resolver used by that client. On other Docker
setups, probes reflect the container's network path.

```sh
docker run --rm --network host --dns 192.168.1.1 \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=${PWD}/capture.zip,target=/capture.zip,readonly" \
  route-discovery /capture.zip --client 192.168.1.20 \
  --probe --http-path /api/status > report.json
```

Every live TCP probe first opens a connection to the captured IP and port,
the same reachability check as `telnet IP PORT`. A successful connection sets
`probe.connectivity` to `connected` and leaves `recommendation` null, even if a
DNS lookup or a subsequent HTTP or TLS check fails. The result applies to that
IP and port from the probe's network path. DNS lookup results are reported separately.

After TCP connects, HTTP probes send an unauthenticated GET, use the selected
path for every HTTP endpoint, and don't
follow redirects. A named probe pins the connection to the captured IP while
preserving the hostname for HTTP and TLS. An HTTPS probe to a bare IP may fail
certificate validation. HTTP probe failures appear in `probe.http_error_kind`
and `probe.http_error`. UDP reports whether a reverse packet was observed. It needs an
application-specific request to verify live reachability.

The JSON distinguishes HTTP 401, 403, and 404 from DNS lookup and connectivity
failures. A 401 means authentication is required, a 403 means the server refused
the request, and a 404 means the requested resource was unavailable. Each
confirms that an HTTP server responded. Check the actual path and authentication
before using an HTTP status as a reason to change routing.

When a finding matches the requested policy, TCP/443 with a known hostname
suggests `dns_override`. UDP (including QUIC on 443) and other TCP ports suggest
`full_route`. The `domain` and `probe.dns_addresses` fields identify the hostname
and current addresses when available. A missing domain means the report can only
identify the captured IP. If a name is used for both TCP and UDP, a DNS override
can change the address seen by both. The tool does not change OPNsense settings.

Hostname attribution uses visible HTTP Host or TLS SNI first, then earlier DNS
answers addressed to the client. Shared IPs can make DNS attribution ambiguous.
Encrypted or cached DNS may leave no visible name. TCP flows are included when
the initial outbound SYN is captured. Captured HTTP status codes are available
for decoded traffic. HTTPS usually requires a live probe to see the status.
