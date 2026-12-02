#!/usr/bin/env python3
"""Analyze an OPNsense packet capture from one client's perspective."""

import argparse
from collections import defaultdict
from contextlib import contextmanager
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
import zipfile

FIELDS = (
    "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.stream", "udp.stream", "tcp.flags.syn", "tcp.flags.ack",
    "dns.flags.response", "dns.qry.name", "dns.a", "dns.aaaa",
    "tls.handshake.extensions_server_name", "http.host", "http.response.code",
    "dns.flags.rcode",
)


def hostname(value):
    name = value.lower().rstrip(".")
    labels = name.split(".")
    if len(name) <= 253 and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        try:
            ipaddress.ip_address(name)
        except ValueError:
            return name
    return None


CAPTURE_SIGNATURES = {
    bytes.fromhex(signature) for signature in (
        "a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a"
    )
}


@contextmanager
def capture_path(path):
    if not path.lower().endswith(".zip"):
        yield path
        return

    with zipfile.ZipFile(path) as archive:
        captures = []
        for entry in archive.infolist():
            if entry.is_dir() or entry.filename.lower().endswith(".json"):
                continue
            with archive.open(entry) as source:
                if source.read(4) in CAPTURE_SIGNATURES:
                    captures.append(entry)
        if len(captures) != 1:
            raise ValueError(
                f"Expected one PCAP or PCAPNG in the ZIP, found {len(captures)}"
            )
        with tempfile.NamedTemporaryFile() as temporary:
            with archive.open(captures[0]) as source:
                shutil.copyfileobj(source, temporary)
            temporary.flush()
            yield temporary.name


def capture(path):
    command = [
        "tshark", "-n", "-r", path, "-Y", "tcp or udp",
        "-T", "fields", "-E", "occurrence=a",
    ]
    for field in FIELDS:
        command.extend(("-e", field))
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True,
                          encoding="utf-8", errors="replace") as process:
        for line in process.stdout:
            yield dict(zip(FIELDS, line.rstrip("\r\n").split("\t")))
        if process.wait():
            raise ValueError("TShark could not read the capture")


def analyze(packets, client):
    dns = defaultdict(set)
    dns_errors = {}
    streams = {}
    for packet in packets:
        src = packet["ip.src"] or packet["ipv6.src"]
        dst = packet["ip.dst"] or packet["ipv6.dst"]
        if client not in (src, dst) or not src or not dst:
            continue
        if packet["dns.flags.response"] == "1" and dst == client:
            name = hostname(packet["dns.qry.name"])
            if name:
                if packet["dns.flags.rcode"] not in ("", "0"):
                    dns_errors[name] = packet["dns.flags.rcode"]
                else:
                    for field in ("dns.a", "dns.aaaa"):
                        for address in filter(None, packet[field].split(",")):
                            dns[str(ipaddress.ip_address(address))].add(name)
        transport = "tcp" if packet["tcp.dstport"] else "udp"
        stream = packet[f"{transport}.stream"]
        if not stream:
            continue
        key = (transport, stream)
        outbound = src == client
        if key not in streams:
            if not outbound:
                continue
            if transport == "tcp" and (
                packet["tcp.flags.syn"] != "1" or packet["tcp.flags.ack"] != "0"
            ):
                continue
            if transport == "udp" and packet["dns.flags.response"] == "1":
                continue
            port = int(packet[f"{transport}.dstport"].split(",")[0])
            address = str(ipaddress.ip_address(dst))
            streams[key] = {
                "protocol": transport, "ip": address, "port": port,
                "dns_names": sorted(dns[address]), "names": set(),
                "reply_seen": False, "http_statuses": set(), "http_seen": False,
            }
        row = streams[key]
        if outbound:
            sni = packet["tls.handshake.extensions_server_name"]
            host = packet["http.host"]
            row["http_seen"] |= bool(host)
            for value in sni.split(",") + host.split(","):
                if value:
                    try:
                        authority = urlsplit("//" + value)
                        name = hostname(authority.hostname or "")
                    except ValueError:
                        continue
                    if name:
                        row["names"].add(name)
        else:
            row["reply_seen"] = True
            row["http_statuses"].update(
                int(code) for code in packet["http.response.code"].split(",")
                if code.isdecimal()
            )

    for row in streams.values():
        row["http_statuses"] = sorted(row["http_statuses"])
        row["names"] = sorted(row["names"])
        candidates = row["names"] or row["dns_names"]
        row["domain"] = candidates[0] if len(candidates) == 1 else None
        row["policy_if_affected"] = (
            "dns_override" if row["protocol"] == "tcp" and row["port"] == 443
            else "full_route"
        )
    return list(streams.values()), dns_errors


def probe(row, timeout, path):
    domain, address, port = row["domain"], row["ip"], row["port"]
    result = {}
    if domain:
        try:
            addresses = {
                entry[4][0] for entry in socket.getaddrinfo(
                    domain + ".", None, type=socket.SOCK_STREAM
                )
            }
            result["dns_addresses"] = sorted(addresses)
            result["capture_ip_in_dns"] = address in addresses
        except socket.gaierror as error:
            result["dns_error"] = str(error)

    if row["protocol"] == "udp":
        result["connectivity"] = "observed_reply" if row["reply_seen"] else "unknown"
        return result

    try:
        with socket.create_connection((address, port), timeout=timeout):
            result["connectivity"] = "connected"
    except OSError as error:
        result["connectivity"] = (
            "timeout" if isinstance(error, TimeoutError) else "connection_error"
        )
        result["error"] = str(error)
        return result

    if port != 443 and not row["http_seen"]:
        return result

    ip_literal = f"[{address}]" if ":" in address else address
    scheme = "http" if row["http_seen"] else "https"
    command = [
        "curl", "-q", "--noproxy", "*", "--silent", "--show-error",
        "--max-time", str(timeout), "--output", "/dev/null",
        "--write-out", "%{http_code}", "--globoff",
    ]
    if domain:
        command.extend(("--resolve", f"{domain}:{port}:{ip_literal}"))
    command.extend(("--", f"{scheme}://{domain or ip_literal}:{port}{path}"))
    response = subprocess.run(command, capture_output=True, text=True, check=False)
    if response.returncode == 0:
        result["http_status"] = int(response.stdout)
        result["http_path"] = path
    else:
        result["http_error_kind"] = {
            7: "connection_error", 28: "timeout", 35: "tls_error", 60: "tls_error",
        }.get(response.returncode, "probe_error")
        result["http_error"] = response.stderr.strip()
    return result


def diagnose(row):
    result = row.get("probe", {})
    statuses = set(row["http_statuses"])
    if "http_status" in result:
        statuses.add(result["http_status"])
    findings = [
        label for status, label in (
            (401, "authentication_required"), (403, "forbidden"), (404, "not_found")
        ) if status in statuses
    ]
    if "dns_error" in result:
        findings.append("dns_lookup_failed")
    if result.get("connectivity") in ("connection_error", "timeout"):
        findings.append(result["connectivity"])
    policy = row["policy_if_affected"]
    recommendation = policy if findings and result.get("connectivity") != "connected" else None
    if recommendation == "dns_override" and not row["domain"]:
        recommendation = None
        findings.append("dns_override_needs_hostname")
    return findings, recommendation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="OPNsense .zip, .pcap, or .pcapng file")
    parser.add_argument("--client", required=True, type=ipaddress.ip_address)
    parser.add_argument("--probe", action="store_true", help="run live checks from this machine")
    parser.add_argument("--timeout", type=int, default=5, choices=range(1, 61),
                        metavar="SECONDS")
    parser.add_argument("--http-path", default="/", help="HTTP path to test, default /")
    args = parser.parse_args()
    if not args.http_path.startswith("/") or any(
        char.isspace() or ord(char) < 32 for char in args.http_path
    ):
        parser.error("--http-path must start with / and contain no whitespace")
    if not shutil.which("tshark"):
        parser.error("install TShark to read packet captures")
    if args.probe and not shutil.which("curl"):
        parser.error("install curl to run live probes")
    try:
        with capture_path(args.capture) as path:
            rows, dns_errors = analyze(capture(path), str(args.client))
        checks = {}
        for row in rows:
            if args.probe:
                key = tuple(row[field] for field in (
                    "protocol", "ip", "port", "domain", "http_seen"
                ))
                if row["protocol"] == "udp":
                    row["probe"] = probe(row, args.timeout, args.http_path)
                else:
                    if key not in checks:
                        checks[key] = probe(row, args.timeout, args.http_path)
                    row["probe"] = checks[key]
            row["findings"], row["recommendation"] = diagnose(row)
        json.dump({"flows": rows, "captured_dns_error_rcodes": dns_errors},
                  sys.stdout, indent=2)
        print()
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
