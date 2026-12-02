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


def http_probe_path(row, path):
    if row["protocol"] == "tcp":
        if row["port"] == 443:
            return path or "/"
        if row["http_seen"]:
            return path
    return None


def probe_udp(address, port, timeout):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((address, port))
            sock.send(b"")
            sock.recv(1)
    except TimeoutError:
        return {"connectivity": "udp_no_response"}
    except ConnectionRefusedError as error:
        return {"connectivity": "udp_refused", "error": str(error)}
    except OSError as error:
        return {"connectivity": "udp_error", "error": str(error)}
    return {"connectivity": "udp_reply"}


def probe(row, timeout, path):
    domain, address, port = row["domain"], row["ip"], row["port"]
    if row["protocol"] == "udp":
        return probe_udp(address, port, timeout)

    result = {}
    try:
        with socket.create_connection((address, port), timeout=timeout):
            result["connectivity"] = "connected"
    except OSError as error:
        result["connectivity"] = (
            "timeout" if isinstance(error, TimeoutError) else "connection_error"
        )
        result["error"] = str(error)
        return result

    if path is None:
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
    result["http_path"] = path
    if response.returncode == 0:
        result["http_status"] = int(response.stdout)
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
    http_findings = {401: "authentication_required", 403: "forbidden", 404: "not_found"}
    findings = [label for status, label in http_findings.items() if status in statuses]
    http_timeout = result.get("http_error_kind") == "timeout"
    if http_timeout:
        findings.append("http_timeout")

    recommendation = None
    if result.get("connectivity") in ("connection_error", "timeout"):
        findings.append(result["connectivity"])
        recommendation = row["policy_if_affected"]
    elif row["protocol"] == "tcp" and row["port"] == 443 and (
        result.get("http_status") in http_findings or http_timeout
    ):
        recommendation = "dns_override"
    if recommendation == "dns_override" and not row["domain"]:
        findings.append("dns_override_needs_hostname")
    return findings, recommendation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="OPNsense .zip, .pcap, or .pcapng file")
    parser.add_argument("--client", required=True, type=ipaddress.ip_address)
    checks_mode = parser.add_mutually_exclusive_group()
    checks_mode.add_argument("--probe", dest="probe", action="store_true",
                             help="run live TCP, UDP, and port 443 HTTP checks (default)")
    checks_mode.add_argument("--offline", dest="probe", action="store_false",
                             help="read the capture without running live checks")
    parser.set_defaults(probe=True)
    parser.add_argument("--timeout", type=int, default=5, choices=range(1, 61),
                        metavar="SECONDS")
    parser.add_argument("--http-path", help="HTTP path to check (default / on port 443)")
    args = parser.parse_args()
    if args.http_path is not None and (
        not args.http_path.startswith("/") or any(
            char.isspace() or ord(char) < 32 for char in args.http_path
        )
    ):
        parser.error("--http-path must start with / and contain no whitespace")
    if not shutil.which("tshark"):
        parser.error("install TShark to read packet captures")
    try:
        with capture_path(args.capture) as path:
            rows, dns_errors = analyze(capture(path), str(args.client))
        if args.probe and any(http_probe_path(row, args.http_path) for row in rows):
            if not shutil.which("curl"):
                parser.error("install curl to run live HTTP probes")
        checks = {}
        for row in rows:
            if args.probe:
                path = http_probe_path(row, args.http_path)
                key = (row["protocol"], row["ip"], row["port"])
                if path is not None:
                    key += (row["domain"], row["http_seen"])
                if key not in checks:
                    checks[key] = probe(row, args.timeout, path)
                row["probe"] = checks[key]
            row["findings"], row["recommendation"] = diagnose(row)
        json.dump({"flows": rows, "captured_dns_error_rcodes": dns_errors},
                  sys.stdout, indent=2)
        print()
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
