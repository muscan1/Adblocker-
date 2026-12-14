#!/usr/bin/env python3
"""A small DNS-based ad and tracker blocker for a home network."""

import argparse
import ipaddress
import socket
import socketserver
import struct
import threading
import time
import urllib.error
import urllib.request


DEFAULT_BLOCKLIST_URL = (
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
)
DNS_PORT = 53


def parse_blocklist(text):
    """Return domain names from a hosts-format or plain-domain blocklist."""
    domains = set()

    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("!"):
            continue

        parts = line.split()
        # Hosts files start with an IP address followed by one or more names.
        try:
            ipaddress.ip_address(parts[0])
        except ValueError:
            names = parts[:1]
        else:
            names = parts[1:]

        for name in names:
            name = name.rstrip(".").lower()
            if name and name not in {"localhost", "localhost.localdomain"}:
                domains.add(name)

    return domains


def load_blocklist(urls, file_paths, timeout):
    """Read block domains from web lists and local files."""
    domains = set()

    for url in urls:
        request = urllib.request.Request(
            url, headers={"User-Agent": "SimpleDNSBlocker/1.0"}
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                text = response.read(10_000_000).decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise RuntimeError(f"Could not download blocklist {url}: {error}") from error
        domains.update(parse_blocklist(text))

    for file_path in file_paths:
        try:
            with open(file_path, encoding="utf-8") as blocklist_file:
                domains.update(parse_blocklist(blocklist_file.read()))
        except OSError as error:
            raise RuntimeError(f"Could not read blocklist file {file_path}: {error}") from error

    if not domains:
        raise RuntimeError("The selected blocklists did not contain any domains.")
    return domains


def read_dns_name(packet, start):
    """Decode a DNS name and return it along with the next question position."""
    labels = []
    position = start
    next_position = None
    visited = set()

    while True:
        if position >= len(packet):
            raise ValueError("DNS name runs past the end of the packet")
        length = packet[position]

        if length & 0xC0 == 0xC0:
            if position + 1 >= len(packet):
                raise ValueError("Incomplete DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[position + 1]
            if pointer in visited:
                raise ValueError("DNS compression pointer loop")
            visited.add(pointer)
            if next_position is None:
                next_position = position + 2
            position = pointer
        elif length & 0xC0:
            raise ValueError("Invalid DNS label")
        elif length == 0:
            if next_position is None:
                next_position = position + 1
            break
        else:
            position += 1
            end = position + length
            if end > len(packet):
                raise ValueError("DNS label runs past the end of the packet")
            labels.append(packet[position:end].decode("ascii", errors="ignore"))
            position = end

    return ".".join(labels).lower(), next_position


def get_question(packet):
    """Read a DNS query's domain and the end of its question section."""
    if len(packet) < 12:
        raise ValueError("DNS packet is too short")

    _, flags, question_count = struct.unpack("!HHH", packet[:6])
    if flags & 0x8000 or question_count != 1:
        raise ValueError("Expected a DNS query with exactly one question")

    name, position = read_dns_name(packet, 12)
    if position + 4 > len(packet):
        raise ValueError("DNS question is incomplete")
    return name, position + 4


def make_dns_error(packet, rcode):
    """Build a short DNS error response (for example, NXDOMAIN)."""
    transaction_id = packet[:2] if len(packet) >= 2 else b"\x00\x00"
    query_flags = struct.unpack("!H", packet[2:4])[0] if len(packet) >= 4 else 0
    flags = 0x8000 | (query_flags & 0x7900) | 0x0080 | rcode

    try:
        _, question_end = get_question(packet)
        question = packet[12:question_end]
        question_count = 1
    except ValueError:
        question = b""
        question_count = 0

    header = struct.pack(
        "!HHHHHH", int.from_bytes(transaction_id, "big"), flags,
        question_count, 0, 0, 0
    )
    return header + question


def is_blocked(domain, block_domains):
    """Match a domain itself or any of its subdomains."""
    while domain:
        if domain in block_domains:
            return True
        domain = domain.partition(".")[2]
    return False


class DNSResolver:
    """Decide whether to block a DNS question or forward it upstream."""

    def __init__(self, block_domains, upstream, timeout):
        self.block_domains = block_domains
        self.upstream = upstream
        self.timeout = timeout

    def resolve(self, packet, use_tcp=False):
        try:
            domain, _ = get_question(packet)
        except ValueError:
            return make_dns_error(packet, 1)

        if is_blocked(domain, self.block_domains):
            print(f"Blocked: {domain}", flush=True)
            return make_dns_error(packet, 3)

        try:
            if use_tcp:
                return self.forward_tcp(packet)
            return self.forward_udp(packet)
        except (OSError, ValueError, TimeoutError) as error:
            print(f"DNS lookup failed for {domain}: {error}", flush=True)
            return make_dns_error(packet, 2)

    def forward_udp(self, packet):
        """Ask the upstream DNS server over UDP."""
        addresses = socket.getaddrinfo(
            self.upstream, DNS_PORT, type=socket.SOCK_DGRAM
        )
        last_error = None

        for family, socktype, protocol, _, address in addresses:
            try:
                with socket.socket(family, socktype, protocol) as dns_socket:
                    dns_socket.settimeout(self.timeout)
                    dns_socket.connect(address)
                    dns_socket.send(packet)
                    response = dns_socket.recv(65535)
                self.check_response(packet, response)
                return response
            except OSError as error:
                last_error = error

        raise OSError(f"Could not contact upstream DNS server: {last_error}")

    def forward_tcp(self, packet):
        """Ask the upstream DNS server over TCP."""
        with socket.create_connection(
            (self.upstream, DNS_PORT), timeout=self.timeout
        ) as dns_socket:
            dns_socket.sendall(struct.pack("!H", len(packet)) + packet)
            response_length = int.from_bytes(self.receive_exactly(dns_socket, 2), "big")
            response = self.receive_exactly(dns_socket, response_length)
        self.check_response(packet, response)
        return response

    @staticmethod
    def receive_exactly(connection, length):
        chunks = bytearray()
        while len(chunks) < length:
            chunk = connection.recv(length - len(chunks))
            if not chunk:
                raise OSError("Upstream DNS server closed the connection")
            chunks.extend(chunk)
        return bytes(chunks)

    @staticmethod
    def check_response(query, response):
        if len(response) < 12 or response[:2] != query[:2]:
            raise ValueError("Upstream DNS server returned an invalid response")
        if not struct.unpack("!H", response[2:4])[0] & 0x8000:
            raise ValueError("Upstream packet was not a DNS response")


class DNSHandler:
    """Shared request handling for both UDP and TCP DNS clients."""

    def handle_packet(self, packet, use_tcp):
        return self.server.resolver.resolve(packet, use_tcp)


class UDPHandler(DNSHandler, socketserver.BaseRequestHandler):
    def handle(self):
        packet, client_socket = self.request
        client_socket.sendto(self.handle_packet(packet, use_tcp=False), self.client_address)


class TCPHandler(DNSHandler, socketserver.StreamRequestHandler):
    def handle(self):
        length_data = self.rfile.read(2)
        if len(length_data) != 2:
            return
        packet_length = int.from_bytes(length_data, "big")
        packet = self.rfile.read(packet_length)
        if len(packet) != packet_length:
            return

        response = self.handle_packet(packet, use_tcp=True)
        self.wfile.write(struct.pack("!H", len(response)) + response)


class ThreadedUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class ThreadedTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser(
        description="Block ad and tracking domains for devices using this DNS server."
    )
    parser.add_argument(
        "--listen",
        default="127.0.0.1",
        help="IP address to listen on (default: 127.0.0.1; use 0.0.0.0 for your LAN)",
    )
    parser.add_argument(
        "--upstream",
        default="1.1.1.1",
        help="DNS server for allowed domains (default: 1.1.1.1)",
    )
    parser.add_argument(
        "--blocklist-url",
        action="append",
        help="HTTPS URL of a hosts-format blocklist (can be repeated)",
    )
    parser.add_argument(
        "--blocklist",
        action="append",
        default=[],
        help="Local hosts-format or plain-domain blocklist file (can be repeated)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Do not download the default online blocklist",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=4.0,
        help="Seconds to wait for an upstream DNS reply (default: 4)",
    )
    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    urls = args.blocklist_url or (
        [] if args.offline else [DEFAULT_BLOCKLIST_URL]
    )
    try:
        block_domains = load_blocklist(urls, args.blocklist, args.timeout)
    except RuntimeError as error:
        parser.error(str(error))

    resolver = DNSResolver(block_domains, args.upstream, args.timeout)
    servers = []
    try:
        for server_type, handler in (
            (ThreadedUDPServer, UDPHandler),
            (ThreadedTCPServer, TCPHandler),
        ):
            server = server_type((args.listen, DNS_PORT), handler)
            server.resolver = resolver
            servers.append(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()

        print(
            f"DNS blocker listening on {args.listen}:{DNS_PORT} "
            f"with {len(block_domains):,} blocked domains. Press Ctrl+C to stop.",
            flush=True,
        )
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nStopping DNS blocker...", flush=True)
    except OSError as error:
        raise SystemExit(
            f"Could not start DNS server on {args.listen}:{DNS_PORT}: {error}. "
            "Port 53 may already be in use or may require administrator privileges."
        ) from error
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()
