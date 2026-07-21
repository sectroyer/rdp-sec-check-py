#!/usr/bin/env python3
# rdp-sec-check
#
# Originally written in Perl by Mark Lowe (mrl@portcullis-security.com)
# Copyright (C) 2014 Mark Lowe
# https://github.com/portcullislabs/rdp-sec-check
#
# Python port by Michał Majchrowicz
# Copyright (C) 2026 Michał Majchrowicz
# https://github.com/sectroyer/rdp-sec-check-py
#
# This tool may be used for legal purposes only.  Users take full responsibility
# for any actions performed using this tool.  The author accepts no liability
# for damage caused by this tool.  If these terms are not acceptable to you, then
# do not use this tool.
#
# In all other respects the GPL version 2 applies:
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 2 as
# published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# This Python port is a full reimplementation with no external dependencies
# (pure stdlib), adding SOCKS4 / SOCKS4a / SOCKS5 proxy support and
# per-issue remediation advice.
#
# References:
# [MS-RDPBCGR]: Remote Desktop Protocol: Basic Connectivity and Graphics Remoting Specification
# http://msdn.microsoft.com/en-us/library/cc240445(v=prot.10).aspx

import sys
import socket
import struct
import argparse
import re
from typing import Optional
from datetime import datetime

VERSION = "0.9-beta"

# ---------------------------------------------------------------------------
# ANSI color helpers (enabled via -c / --color)
# ---------------------------------------------------------------------------

_R = "\033[0m"          # reset
USE_COLOR = False

def _c(code: str, text: str) -> str:
    return f"{code}{text}{_R}" if USE_COLOR else text

def c_header(t):  return _c("\033[1;36m", t)   # bold cyan  — section headers
def c_good(t):    return _c("\033[1;32m", t)   # bold green — supported / TRUE
def c_bad(t):     return _c("\033[1;31m", t)   # bold red   — not supported / issue
def c_warn(t):    return _c("\033[1;33m", t)   # bold yellow — warnings / old server
def c_info(t):    return _c("\033[36m",   t)   # cyan        — informational
def c_dim(t):     return _c("\033[2m",    t)   # dim         — FALSE / debug
def c_desc(t):    return _c("\033[33m",   t)   # yellow      — issue descriptions

RDP_NEG_TYPE = {
    0x01: "TYPE_RDP_NEG_REQ",
    0x02: "TYPE_RDP_NEG_RSP",
    0x03: "TYPE_RDP_NEG_FAILURE",
}

RDP_NEG_RSP_FLAGS = {
    0x00: "NO_FLAGS_SET",
    0x01: "EXTENDED_CLIENT_DATA_SUPPORTED",
    0x02: "DYNVC_GFX_PROTOCOL_SUPPORTED",
}

RDP_NEG_PROTOCOL = {
    0x00: "PROTOCOL_RDP",
    0x01: "PROTOCOL_SSL",
    0x02: "PROTOCOL_HYBRID",
}

RDP_NEG_FAILURE_CODE = {
    0x01: "SSL_REQUIRED_BY_SERVER",
    0x02: "SSL_NOT_ALLOWED_BY_SERVER",
    0x03: "SSL_CERT_NOT_ON_SERVER",
    0x04: "INCONSISTENT_FLAGS",
    0x05: "HYBRID_REQUIRED_BY_SERVER",
    0x06: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
}

ENCRYPTION_LEVEL = {
    0x00000000: "ENCRYPTION_LEVEL_NONE",
    0x00000001: "ENCRYPTION_LEVEL_LOW",
    0x00000002: "ENCRYPTION_LEVEL_CLIENT_COMPATIBLE",
    0x00000003: "ENCRYPTION_LEVEL_HIGH",
    0x00000004: "ENCRYPTION_LEVEL_FIPS",
}

ENCRYPTION_METHOD = {
    0x00000000: "ENCRYPTION_METHOD_NONE",
    0x00000001: "ENCRYPTION_METHOD_40BIT",
    0x00000002: "ENCRYPTION_METHOD_128BIT",
    0x00000008: "ENCRYPTION_METHOD_56BIT",
    0x00000010: "ENCRYPTION_METHOD_FIPS",
}

# Ordered list of encryption method values for summary display (same order as Perl %encryption_method keys sorted)
ENCRYPTION_METHOD_ORDERED = sorted(ENCRYPTION_METHOD.keys())

ISSUE_DESCRIPTIONS = {
    "NLA_SUPPORTED_BUT_NOT_MANDATED_DOS": (
        "NLA (Network Level Authentication) is available but not enforced. "
        "The server also accepts RDP/TLS connections without NLA, so the login screen "
        "is rendered before authentication — enabling unauthenticated DoS attacks "
        "(e.g. exhausting RDP session slots without valid credentials).\n"
        "    Fix: Enforce NLA via Group Policy: 'Allow connections only from computers "
        "running Remote Desktop with Network Level Authentication'."
    ),
    "NLA_NOT_SUPPORTED_DOS": (
        "NLA (Network Level Authentication) is not supported at all. "
        "The server renders the login screen before any authentication occurs, "
        "allowing unauthenticated resource exhaustion / DoS attacks.\n"
        "    Fix: Enable NLA support and enforce it via Group Policy."
    ),
    "SSL_SUPPORTED_BUT_NOT_MANDATED_MITM": (
        "TLS encryption is available but not mandated — the server still accepts "
        "classic RDP Security (no TLS). A man-in-the-middle attacker can downgrade "
        "the connection to unencrypted RDP and intercept credentials or session data.\n"
        "    Fix: Set Security Layer to 'SSL (TLS 1.0)' or higher and disable "
        "'RDP Security Layer' via Group Policy."
    ),
    "ONLY_RDP_SUPPORTED_MITM": (
        "Only classic RDP Security is supported — no TLS or NLA. "
        "All traffic is protected only by RDP's native RC4-based encryption, "
        "which provides no server authentication. A MITM attacker can intercept "
        "or modify the entire session.\n"
        "    Fix: Enable TLS (PROTOCOL_SSL) or NLA (PROTOCOL_HYBRID) and disable "
        "classic RDP Security via Group Policy."
    ),
    "WEAK_RDP_ENCRYPTION_SUPPORTED": (
        "The server accepts 40-bit or 56-bit RDP encryption, which are trivially "
        "broken by modern hardware. An attacker who records the session can decrypt "
        "it offline.\n"
        "    Fix: Enforce 128-bit or FIPS encryption and disable 40/56-bit ciphers "
        "via Group Policy ('Set client connection encryption level' → High or FIPS)."
    ),
    "NULL_RDP_ENCRYPTION_SUPPORTED": (
        "The server accepts connections with NO encryption "
        "(ENCRYPTION_METHOD_NONE). Session data including credentials is transmitted "
        "in plaintext.\n"
        "    Fix: Enforce at minimum 128-bit encryption via Group Policy."
    ),
    "FIPS_SUPPORTED_BUT_NOT_MANDATED": (
        "The server advertises FIPS-compliant encryption but does not mandate it — "
        "weaker cipher suites are also accepted and clients can negotiate down.\n"
        "    Fix: Enable 'System cryptography: Use FIPS-compliant algorithms' via "
        "Group Policy, or mandate FIPS in the RDP Security settings."
    ),
}


# ---------------------------------------------------------------------------
# Minimal BER decoder (replaces Encoding::BER CPAN module)
# ---------------------------------------------------------------------------

def _ber_decode_tag(data: bytes, offset: int):
    """Decode BER tag field. Returns (tag_class, constructed, tag_number, new_offset)."""
    first = data[offset]
    offset += 1
    tag_class = (first >> 6) & 0x03
    constructed = bool((first >> 5) & 0x01)
    tag_number = first & 0x1f
    if tag_number == 0x1f:  # long-form tag
        tag_number = 0
        while True:
            b = data[offset]
            offset += 1
            tag_number = (tag_number << 7) | (b & 0x7f)
            if not (b & 0x80):
                break
    return tag_class, constructed, tag_number, offset


def _ber_decode_length(data: bytes, offset: int):
    """Decode BER length field. Returns (length, new_offset)."""
    first = data[offset]
    offset += 1
    if not (first & 0x80):
        return first, offset
    num_bytes = first & 0x7f
    length = 0
    for _ in range(num_bytes):
        length = (length << 8) | data[offset]
        offset += 1
    return length, offset


def ber_decode(data: bytes, offset: int = 0):
    """Recursively decode one BER TLV. Returns (node_dict, end_offset).

    node_dict has keys:
      tag_class  - int (0=universal, 1=application, 2=context, 3=private)
      constructed - bool
      tag        - int
      value      - list of child node_dicts (if constructed) or bytes (if primitive)
    """
    tag_class, constructed, tag_number, offset = _ber_decode_tag(data, offset)
    length, offset = _ber_decode_length(data, offset)
    end = offset + length

    if constructed:
        children = []
        pos = offset
        while pos < end:
            child, pos = ber_decode(data, pos)
            children.append(child)
        return {"tag_class": tag_class, "constructed": True, "tag": tag_number, "value": children}, end
    else:
        return {"tag_class": tag_class, "constructed": False, "tag": tag_number, "value": data[offset:end]}, end


# ---------------------------------------------------------------------------
# Packet builders
# ---------------------------------------------------------------------------

def get_x224_connection_request(sec_byte: int) -> bytes:
    """X.224 CR with RDP negotiation request for the given protocol bitmask byte."""
    return bytes([
        0x03,             # tpktHeader - version
        0x00,             # tpktHeader - reserved
        0x00, 0x13,       # tpktHeader - length (19)
        0x0e,             # x224Crq - length
        0xe0,             # x224Crq - connection request
        0x00, 0x00,       # x224Crq - dst-ref
        0x00, 0x00,       # x224Crq - src-ref
        0x00,             # x224Crq - class
        0x01,             # rdpNegData - type (TYPE_RDP_NEG_REQ)
        0x00,             # rdpNegData - flags
        0x08, 0x00,       # rdpNegData - length (8)
        sec_byte,         # rdpNegData - requestedProtocols low byte
        0x00, 0x00, 0x00, # rdpNegData - requestedProtocols high bytes
    ])


def get_old_connection_request() -> bytes:
    """Old-style X.224 CR without RDP negotiation (Cookie: mstshash=root)."""
    hex_data = (
        "03 00 00 22 1d e0 00 00 00 00"
        "00 43 6f 6f 6b 69 65 3a 20 6d 73 74 73 68 61 73"
        "68 3d 72 6f 6f 74 0d 0a"
    )
    return bytes.fromhex(hex_data.replace(" ", ""))


def get_mcs_initial_connect(enc_byte: int) -> bytes:
    """MCS/T.125 Connect-Initial PDU with the given encryption method byte."""
    hex_data = (
        "03 00  01 a2 02 f0 80 7f 65 82"
        "01 96 04 01 01 04 01 01  01 01 ff 30 20 02 02 00"
        "22 02 02 00 02 02 02 00  00 02 02 00 01 02 02 00"
        "00 02 02 00 01 02 02 ff  ff 02 02 00 02 30 20 02"
        "02 00 01 02 02 00 01 02  02 00 01 02 02 00 01 02"
        "02 00 00 02 02 00 01 02  02 04 20 02 02 00 02 30"
        "20 02 02 ff ff 02 02 fc  17 02 02 ff ff 02 02 00"
        "01 02 02 00 00 02 02 00  01 02 02 ff ff 02 02 00"
        "02 04 82 01 23 00 05 00  14 7c 00 01 81 1a 00 08"
        "00 10 00 01 c0 00 44 75  63 61 81 0c 01 c0 d4 00"
        "04 00 08 00 20 03 58 02  01 ca 03 aa 09 04 00 00"
        "28 0a 00 00 68 00 6f 00  73 00 74 00 00 00 00 00"
        "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00"
        "00 00 00 00 04 00 00 00  00 00 00 00 0c 00 00 00"
        "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00"
        "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00"
        "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00"
        "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00"
        "01 ca 01 00 00 00 00 00  18 00 07 00 01 00 00 00"
        "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00"
        "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00"
        "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00"
        "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00"
        "04 c0 0c 00 09 00 00 00  00 00 00 00 02 c0 0c 00"
    )
    tail_hex = (
        "00 00 00 00 00 00 00  03 c0 20 00 02 00 00 00"
        "63 6c 69 70 72 64 72 00  c0 a0 00 00 72 64 70 64"
        "72 00 00 00 80 80 00 00"
    )
    data = bytes.fromhex(hex_data.replace(" ", ""))
    data += bytes([enc_byte])
    data += bytes.fromhex(tail_hex.replace(" ", ""))
    return data


# ---------------------------------------------------------------------------
# Debug hex dump
# ---------------------------------------------------------------------------

def hdump(data: bytes, debug: int = 2) -> None:
    if debug <= 1:
        return
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        printable = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"  0x{i:08x} ({i:05d})   {hex_part:<47}  {printable}")


# ---------------------------------------------------------------------------
# SOCKS proxy support (SOCKS4 / SOCKS4a / SOCKS5)
# ---------------------------------------------------------------------------

class SocksProxy:
    """Parsed SOCKS proxy configuration."""
    def __init__(self, type: str, host: str, port: int,
                 username: Optional[str] = None, password: Optional[str] = None):
        self.type = type            # "socks4" | "socks4a" | "socks5"
        self.host = host
        self.port = port
        self.username = username
        self.password = password

    def __str__(self):
        auth = f"{self.username}:***@" if self.username else ""
        return f"{self.type}://{auth}{self.host}:{self.port}"


def parse_socks_proxy(spec: str) -> SocksProxy:
    """Parse a SOCKS proxy specification.

    Accepted formats (scheme defaults to socks5):
        host:port
        socks4://host:port
        socks4a://host:port
        socks5://user:pass@host:port
    """
    scheme = "socks5"
    m = re.match(r"^(socks4a?|socks5)://(.+)$", spec, re.IGNORECASE)
    if m:
        scheme = m.group(1).lower()
        rest = m.group(2)
    else:
        rest = spec

    username = password = None
    if "@" in rest:
        creds, rest = rest.rsplit("@", 1)
        if ":" in creds:
            username, password = creds.split(":", 1)
        else:
            username = creds

    # host:port – handle IPv6 like [::1]:1080
    m_ipv6 = re.match(r"^\[([^\]]+)\]:(\d+)$", rest)
    if m_ipv6:
        host, port = m_ipv6.group(1), int(m_ipv6.group(2))
    else:
        m_hp = re.match(r"^(.+):(\d+)$", rest)
        if not m_hp:
            raise ValueError(f"Cannot parse proxy host:port from '{rest}'")
        host, port = m_hp.group(1), int(m_hp.group(2))

    return SocksProxy(type=scheme, host=host, port=port, username=username, password=password)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from sock, raising OSError on short read."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError(f"Connection closed after {len(buf)}/{n} bytes")
        buf += chunk
    return buf


def _socks5_handshake(sock: socket.socket, target_host: str, target_port: int,
                      username: Optional[str], password: Optional[str]) -> None:
    """Perform SOCKS5 negotiation. Raises OSError on failure."""
    # --- Method selection ---
    if username:
        sock.sendall(b"\x05\x02\x00\x02")   # no-auth + username/password
    else:
        sock.sendall(b"\x05\x01\x00")        # no-auth only

    resp = _recv_exact(sock, 2)
    if resp[0] != 0x05:
        raise OSError(f"SOCKS5: unexpected version byte 0x{resp[0]:02x}")
    method = resp[1]

    if method == 0xFF:
        raise OSError("SOCKS5: proxy rejected all authentication methods")

    # --- Username/password sub-negotiation (RFC 1929) ---
    if method == 0x02:
        if not username:
            raise OSError("SOCKS5: proxy requires username/password but none provided")
        uname = username.encode()
        passwd = (password or "").encode()
        auth_req = bytes([0x01, len(uname)]) + uname + bytes([len(passwd)]) + passwd
        sock.sendall(auth_req)
        auth_resp = _recv_exact(sock, 2)
        if auth_resp[1] != 0x00:
            raise OSError(f"SOCKS5: authentication failed (status 0x{auth_resp[1]:02x})")
    elif method != 0x00:
        raise OSError(f"SOCKS5: unsupported auth method 0x{method:02x}")

    # --- CONNECT request ---
    port_bytes = struct.pack("!H", target_port)
    try:
        # Try IPv4 first
        ipv4 = socket.inet_aton(target_host)
        connect_req = b"\x05\x01\x00\x01" + ipv4 + port_bytes
    except OSError:
        try:
            # Try IPv6
            ipv6 = socket.inet_pton(socket.AF_INET6, target_host)
            connect_req = b"\x05\x01\x00\x04" + ipv6 + port_bytes
        except OSError:
            # Domain name
            host_bytes = target_host.encode()
            connect_req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + port_bytes

    sock.sendall(connect_req)

    # --- Response ---
    header = _recv_exact(sock, 4)
    if header[0] != 0x05:
        raise OSError(f"SOCKS5: unexpected version in response 0x{header[0]:02x}")

    SOCKS5_ERRORS = {
        0x01: "general SOCKS server failure",
        0x02: "connection not allowed by ruleset",
        0x03: "network unreachable",
        0x04: "host unreachable",
        0x05: "connection refused",
        0x06: "TTL expired",
        0x07: "command not supported",
        0x08: "address type not supported",
    }
    if header[1] != 0x00:
        err = SOCKS5_ERRORS.get(header[1], f"unknown error 0x{header[1]:02x}")
        raise OSError(f"SOCKS5: CONNECT failed - {err}")

    # Consume the bound address from the response
    atyp = header[3]
    if atyp == 0x01:
        _recv_exact(sock, 4 + 2)     # IPv4 + port
    elif atyp == 0x04:
        _recv_exact(sock, 16 + 2)    # IPv6 + port
    elif atyp == 0x03:
        alen = _recv_exact(sock, 1)[0]
        _recv_exact(sock, alen + 2)  # domain + port
    else:
        raise OSError(f"SOCKS5: unknown address type 0x{atyp:02x} in response")


def _socks4_handshake(sock: socket.socket, target_ip: str, target_port: int) -> None:
    """Perform SOCKS4 CONNECT. target_ip must be a dotted-decimal IPv4 string."""
    ip_bytes = socket.inet_aton(target_ip)
    port_bytes = struct.pack("!H", target_port)
    # version=4, cmd=CONNECT, port, ip, null-terminated user id (empty)
    sock.sendall(b"\x04\x01" + port_bytes + ip_bytes + b"\x00")

    resp = _recv_exact(sock, 8)
    if resp[0] != 0x00:
        raise OSError(f"SOCKS4: unexpected response byte 0x{resp[0]:02x}")
    SOCKS4_ERRORS = {
        0x5B: "request rejected or failed",
        0x5C: "cannot connect to identd",
        0x5D: "identd report mismatch",
    }
    if resp[1] != 0x5A:
        err = SOCKS4_ERRORS.get(resp[1], f"unknown status 0x{resp[1]:02x}")
        raise OSError(f"SOCKS4: CONNECT failed - {err}")


def _socks4a_handshake(sock: socket.socket, target_host: str, target_port: int) -> None:
    """Perform SOCKS4a CONNECT (hostname-based, remote DNS by proxy)."""
    port_bytes = struct.pack("!H", target_port)
    host_bytes = target_host.encode() + b"\x00"
    # IP 0.0.0.1 signals SOCKS4a (non-routable, non-zero last octet)
    fake_ip = b"\x00\x00\x00\x01"
    sock.sendall(b"\x04\x01" + port_bytes + fake_ip + b"\x00" + host_bytes)

    resp = _recv_exact(sock, 8)
    if resp[0] != 0x00:
        raise OSError(f"SOCKS4a: unexpected response byte 0x{resp[0]:02x}")
    SOCKS4_ERRORS = {
        0x5B: "request rejected or failed",
        0x5C: "cannot connect to identd",
        0x5D: "identd report mismatch",
    }
    if resp[1] != 0x5A:
        err = SOCKS4_ERRORS.get(resp[1], f"unknown status 0x{resp[1]:02x}")
        raise OSError(f"SOCKS4a: CONNECT failed - {err}")


def _socks_connect(proxy: SocksProxy, target_host: str, target_port: int, timeout: int) -> socket.socket:
    """Open a TCP connection to the proxy and tunnel to target_host:target_port.

    Returns the connected (tunnelled) socket.
    For SOCKS4, target_host must be a dotted-decimal IPv4 address.
    For SOCKS4a/SOCKS5, target_host may be a hostname (remote DNS).
    """
    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        if proxy.type == "socks5":
            _socks5_handshake(sock, target_host, target_port, proxy.username, proxy.password)
        elif proxy.type == "socks4a":
            _socks4a_handshake(sock, target_host, target_port)
        elif proxy.type == "socks4":
            _socks4_handshake(sock, target_host, target_port)
        else:
            raise OSError(f"Unknown SOCKS proxy type: {proxy.type}")
    except Exception:
        sock.close()
        raise
    return sock




def get_socket_conn(ip: str, port: int, timeout: int, max_fails: int, debug: int,
                    proxy: Optional[SocksProxy] = None, domain: Optional[str] = None):
    """Create a TCP connection, optionally tunnelled through a SOCKS proxy.

    When *proxy* is set:
      - SOCKS4  : connects using *ip* (dotted-decimal IPv4)
      - SOCKS4a : connects using *domain* (hostname) if provided, else *ip*
      - SOCKS5  : connects using *domain* (hostname) if provided, else *ip*
    """
    if proxy is not None:
        proxy_target = ip if proxy.type == "socks4" else (domain or ip)

    failcount = 0
    while True:
        try:
            if proxy is None:
                sock = socket.create_connection((ip, port), timeout=timeout)
            else:
                if debug > 0:
                    print(f"[D] Connecting via {proxy} to {proxy_target}:{port}")
                sock = _socks_connect(proxy, proxy_target, port, timeout)
            return sock
        except socket.timeout:
            print(f"{c_warn('[W]')} Timeout on connect. Retrying...")
        except OSError as e:
            print(f"{c_warn('[W]')} Connection failed: {e}")
        failcount += 1
        if failcount > max_fails:
            print(f"\n{c_bad('ERROR')}: failed to connect {failcount} time(s)")
            return None


def do_handshake(sock: socket.socket, data: bytes, timeout: int, debug: int):
    """Send data, read TPKT-framed response. Returns bytes or None on failure."""
    if debug > 1:
        print("[+] Sending:")
        hdump(data, debug)

    try:
        sock.sendall(data)
    except OSError as e:
        print(f"{c_warn('[W]')} Send failed: {e}")
        return None

    # Read the 4-byte TPKT header first
    try:
        sock.settimeout(timeout)
        header = b""
        while len(header) < 4:
            chunk = sock.recv(4 - len(header))
            if not chunk:
                break
            header += chunk
    except socket.timeout:
        print(f"{c_warn('[W]')} Timeout on recv. Results may be unreliable.")
        return None
    except OSError as e:
        print(f"{c_warn('[W]')} Receive failed: {e}")
        return None

    if len(header) != 4:
        return None

    if debug > 1:
        print("[+] Received from Server:")
        hdump(header, debug)

    length = (header[2] << 8) | header[3]
    if debug > 1:
        print(f"[+] Initial length: {length}")

    response = bytearray(header)
    while len(response) < length:
        try:
            sock.settimeout(timeout)
            chunk = sock.recv(length - len(response))
        except socket.timeout:
            print(f"{c_warn('[W]')} Timeout on recv. Results may be unreliable.")
            break
        except OSError as e:
            print(f"{c_warn('[W]')} Receive failed: {e}")
            return None
        if not chunk:
            break
        if debug > 1:
            print(f"[+] Received {len(chunk)} bytes from Server:")
            hdump(bytes(chunk), debug)
        response.extend(chunk)

    return bytes(response)


# ---------------------------------------------------------------------------
# Protocol test functions
# ---------------------------------------------------------------------------

def test_std_rdp_security(sock, timeout, debug):
    return do_handshake(sock, get_x224_connection_request(0x00), timeout, debug)


def test_tls_security(sock, timeout, debug):
    return do_handshake(sock, get_x224_connection_request(0x01), timeout, debug)


def test_credssp_security(sock, timeout, debug):
    return do_handshake(sock, get_x224_connection_request(0x03), timeout, debug)


def test_classic_rdp_security(sock, timeout, debug):
    return do_handshake(sock, get_old_connection_request(), timeout, debug)


def test_mcs_initial_connect(sock, enc_byte, timeout, debug):
    return do_handshake(sock, get_mcs_initial_connect(enc_byte), timeout, debug)


# ---------------------------------------------------------------------------
# Host scanning logic
# ---------------------------------------------------------------------------

def _parse_neg_response(response, proto_key):
    """Parse a 19-byte or 11-byte X.224 negotiation response.

    Returns (supported: bool|None, message: str).
    None means "negotiation ignored" (old server).
    """
    if response is None or len(response) == 0:
        return False, "Not supported - no response"

    if len(response) == 19:
        neg_type = RDP_NEG_TYPE.get(response[11])
        if neg_type == "TYPE_RDP_NEG_FAILURE":
            code = RDP_NEG_FAILURE_CODE.get(response[15], "UNKNOWN")
            return False, f"Not supported - {code}"
        negotiated = RDP_NEG_PROTOCOL.get(response[15], "UNKNOWN")
        if negotiated == proto_key:
            return True, "Supported"
        return False, f"Not supported. Negotiated {negotiated}"

    if len(response) == 11:
        return None, "Negotiation ignored - old Windows 2000/XP/2003 system?"

    return False, "Not supported - unexpected response"


def scan_host(host: str, ip: str, port: int, timeout: int, max_fails: int, debug: int, verbose: int,
              proxy: Optional[SocksProxy] = None) -> None:
    config = {
        "protocols": {},
        "encryption_level": {},
        "encryption_method": {},
        "issues": {},
    }

    print()
    print(f"Target:    {host}")
    print(f"IP:        {ip}")
    print(f"Port:      {port}")
    print()

    # ---- Check supported protocols ----------------------------------------
    print(f"{c_header('[+]')} Checking supported protocols\n")

    for proto_key, test_fn, label in [
        ("PROTOCOL_RDP",    test_std_rdp_security,    "RDP Security (PROTOCOL_RDP)"),
        ("PROTOCOL_SSL",    test_tls_security,         "TLS Security (PROTOCOL_SSL)"),
        ("PROTOCOL_HYBRID", test_credssp_security,     "CredSSP Security (PROTOCOL_HYBRID) [uses NLA]"),
    ]:
        print(f"[-] Checking if {label} is supported...", end="", flush=True)
        sock = get_socket_conn(ip, port, timeout, max_fails, debug, proxy=proxy, domain=host)
        if sock is None:
            print(f"{c_bad('[E]')} Unable to create socket\n")
            return
        response = test_fn(sock, timeout, debug)
        sock.close()

        supported, msg = _parse_neg_response(response, proto_key)
        if supported is True:
            msg = c_good(msg)
        elif supported is None:
            msg = c_warn(msg)
        else:
            msg = c_bad(msg)
        print(msg)

        if supported is True:
            config["protocols"][proto_key] = True
        elif supported is None:
            # Old server - negotiation ignored
            config["protocols"][proto_key] = (proto_key == "PROTOCOL_RDP")
        else:
            config["protocols"][proto_key] = False

    # ---- Check RDP Security Layer encryption methods -----------------------
    print()
    print(f"{c_header('[+]')} Checking RDP Security Layer\n")

    for enc_byte in [0x00, 0x01, 0x02, 0x08, 0x10]:
        enc_name = ENCRYPTION_METHOD.get(enc_byte, f"0x{enc_byte:08x}")
        print(f"[-] Checking RDP Security Layer with encryption {enc_name}...", end="", flush=True)

        sock = get_socket_conn(ip, port, timeout, max_fails, debug, proxy=proxy, domain=host)
        if sock is None:
            print(c_bad("Not supported"))
            continue

        # Step 1: old X.224 connection request (should yield 11-byte response)
        response = test_classic_rdp_security(sock, timeout, debug)
        if response is None or len(response) != 11:
            sock.close()
            print(c_bad("Not supported"))
            continue

        # Step 2: MCS Connect-Initial on the same connection
        response_mcs = test_mcs_initial_connect(sock, enc_byte, timeout, debug)
        sock.close()

        if response_mcs is None or len(response_mcs) <= 8:
            print(c_bad("Not supported"))
            continue

        # BER-decode the T.125 Connect-Response (starts at byte 7)
        ber_data = response_mcs[7:]
        try:
            ber_node, _ = ber_decode(ber_data)
            # ber_node is APPLICATION 102 (implicit SEQUENCE) with 4 children:
            #   [0] ENUMERATED result
            #   [1] INTEGER calledConnectId
            #   [2] SEQUENCE domainParameters
            #   [3] OCTET STRING userData
            user_data: bytes = ber_node["value"][3]["value"]
        except Exception as e:
            if debug:
                print(f"\n{c_dim('[D]')} BER decode error: {e}")
            print(c_bad("Not supported"))
            continue

        # Extract SC_CORE (0x0c01) and SC_SECURITY (0x0c02) blocks from userData.
        # The server data blocks use little-endian type codes:
        #   SC_CORE     = 0x0c01  → bytes \x01\x0c
        #   SC_SECURITY = 0x0c02  → bytes \x02\x0c
        # Each block: 2-byte type, 2-byte length, then body data.
        m = re.search(rb"\x01\x0c..(.*)\x02\x0c..(.*)", user_data, re.DOTALL)
        if not m:
            print(c_bad("Not supported - could not parse server data"))
            continue

        sc_sec = m.group(2)

        if len(sc_sec) < 16:
            print(c_bad("Not supported - SC_SECURITY too short"))
            continue

        enc_method_val = struct.unpack_from("<I", sc_sec, 0)[0]
        enc_level_val  = struct.unpack_from("<I", sc_sec, 4)[0]

        enc_level_name  = ENCRYPTION_LEVEL.get(enc_level_val,  f"0x{enc_level_val:08x}")
        enc_method_name = ENCRYPTION_METHOD.get(enc_method_val, f"0x{enc_method_val:08x}")

        if enc_method_val == enc_byte:
            print(c_good(f"Supported. Server encryption level: {enc_level_name}"))
            config["encryption_level"][enc_level_name]  = True
            config["encryption_method"][enc_method_name] = True
            config["protocols"]["PROTOCOL_RDP"] = True  # only way to detect on Win2000/XP
        else:
            print(c_warn(f"Not supported. Negotiated {enc_method_name}. Server encryption level: {enc_level_name}"))
            config["encryption_level"][enc_level_name]  = False
            config["encryption_method"][enc_method_name] = False

    # ---- Determine security issues -----------------------------------------
    if config["protocols"].get("PROTOCOL_HYBRID"):
        if config["protocols"].get("PROTOCOL_SSL") or config["protocols"].get("PROTOCOL_RDP"):
            config["issues"]["NLA_SUPPORTED_BUT_NOT_MANDATED_DOS"] = True
    else:
        config["issues"]["NLA_NOT_SUPPORTED_DOS"] = True

    if config["protocols"].get("PROTOCOL_RDP"):
        if config["protocols"].get("PROTOCOL_SSL") or config["protocols"].get("PROTOCOL_HYBRID"):
            config["issues"]["SSL_SUPPORTED_BUT_NOT_MANDATED_MITM"] = True
        else:
            config["issues"]["ONLY_RDP_SUPPORTED_MITM"] = True

        if config["encryption_method"].get("ENCRYPTION_METHOD_40BIT") or \
                config["encryption_method"].get("ENCRYPTION_METHOD_56BIT"):
            config["issues"]["WEAK_RDP_ENCRYPTION_SUPPORTED"] = True

        if config["encryption_method"].get("ENCRYPTION_METHOD_NONE"):
            config["issues"]["NULL_RDP_ENCRYPTION_SUPPORTED"] = True

        if config["encryption_method"].get("ENCRYPTION_METHOD_FIPS") and (
            config["encryption_method"].get("ENCRYPTION_METHOD_NONE") or
            config["encryption_method"].get("ENCRYPTION_METHOD_40BIT") or
            config["encryption_method"].get("ENCRYPTION_METHOD_56BIT") or
            config["encryption_method"].get("ENCRYPTION_METHOD_128BIT")
        ):
            config["issues"]["FIPS_SUPPORTED_BUT_NOT_MANDATED"] = True

    # ---- Summaries ---------------------------------------------------------
    print()
    print(f"{c_header('[+]')} Summary of protocol support\n")
    for proto, supported in config["protocols"].items():
        val = c_good("TRUE") if supported else c_dim("FALSE")
        print(f"[-] {ip}:{port} supports {proto:<15}: {val}")

    print()
    print(f"{c_header('[+]')} Summary of RDP encryption support\n")
    for level in sorted(config["encryption_level"].keys()):
        print(f"[-] {ip}:{port} has encryption level: {level}")
    for enc_val in ENCRYPTION_METHOD_ORDERED:
        enc_name = ENCRYPTION_METHOD[enc_val]
        supported = config["encryption_method"].get(enc_name)
        val = c_good("TRUE") if supported else c_dim("FALSE")
        print(f"[-] {ip}:{port} supports {enc_name:<25}: {val}")

    print()
    print(f"{c_header('[+]')} Summary of security issues\n")
    for issue in config["issues"]:
        print(f"[-] {ip}:{port} {c_bad(f'has issue {issue}')}")
        desc = ISSUE_DESCRIPTIONS.get(issue)
        if desc:
            print(f"    {c_desc(desc)}\n")

    if debug:
        import pprint
        pprint.pprint(config)


# ---------------------------------------------------------------------------
# Hostname resolution
# ---------------------------------------------------------------------------

def resolve(hostname: str, debug: int = 0):
    if debug > 0:
        print(f"[D] Resolving {hostname}")
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


# ---------------------------------------------------------------------------
# Tee: write stdout to both console and file
# ---------------------------------------------------------------------------

class _Tee:
    def __init__(self, *streams):
        self._streams = streams

    def write(self, obj):
        for s in self._streams:
            s.write(obj)
            s.flush()

    def flush(self):
        for s in self._streams:
            s.flush()

    def fileno(self):
        return self._streams[0].fileno()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    usage_epilog = (
        f"\nExample:\n"
        f"  %(prog)s 192.168.1.1\n"
        f"  %(prog)s --file hosts.txt --timeout 15 --retries 3\n"
        f"  %(prog)s --outfile rdp.log 192.168.69.69:3389\n"
        f"  %(prog)s --file hosts.txt --outfile rdp.log --verbose\n"
        f"  %(prog)s --socks 127.0.0.1:1080 192.168.1.1\n"
        f"  %(prog)s --socks socks5://user:pass@10.0.0.1:1080 192.168.1.1\n"
        f"  %(prog)s --socks socks4a://proxy.example.com:1080 --file hosts.txt\n"
    )
    parser = argparse.ArgumentParser(
        description=f"rdp-sec-check v{VERSION} - Check RDP security configuration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=usage_epilog,
    )
    parser.add_argument("host", nargs="?", help="Target host (host or host:port)")
    parser.add_argument("--file",    metavar="hosts.txt", help="Targets, one ip:port per line")
    parser.add_argument("--outfile", metavar="out.log",   help="Output logfile")
    parser.add_argument("--timeout", type=int, default=10,  metavar="sec",   help="Receive timeout in seconds (default: 10)")
    parser.add_argument("--retries", type=int, default=2,   metavar="times", help="Number of retries after timeout (default: 2)")
    parser.add_argument("--socks",   metavar="[socks4://|socks4a://|socks5://][user:pass@]host:port",
                        help="SOCKS proxy (default scheme: socks5). "
                             "SOCKS4a and SOCKS5 resolve hostnames remotely.")
    parser.add_argument("-c", "--color",   action="store_true", help="Colorize output with ANSI codes")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--debug",   action="count", default=0)

    args = parser.parse_args()

    # --- Enable color --------------------------------------------------------
    global USE_COLOR
    USE_COLOR = args.color

    # --- Parse SOCKS proxy ---------------------------------------------------
    proxy: Optional[SocksProxy] = None
    if args.socks:
        try:
            proxy = parse_socks_proxy(args.socks)
        except ValueError as e:
            print(f"{c_bad('[E]')} Invalid --socks argument: {e}")
            sys.exit(1)

    # With SOCKS4a or SOCKS5 the proxy can resolve hostnames remotely, so local
    # resolution is best-effort (used only for display).  With SOCKS4 or no
    # proxy, local resolution is required.
    remote_dns = proxy is not None and proxy.type in ("socks4a", "socks5")

    if args.outfile:
        try:
            outf = open(args.outfile, "w")
        except IOError as e:
            print(f"{c_bad('[E]')} Can't write to {args.outfile}: {e}")
            sys.exit(1)
        sys.stdout = _Tee(sys.__stdout__, outf)
        sys.stderr = sys.stdout

    targets = []

    if args.file:
        try:
            with open(args.file) as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    port = 3389
                    host = line
                    m = re.match(r"\s*(\S+):(\d+)\s*", line)
                    if m:
                        host, port = m.group(1), int(m.group(2))
                    ip = resolve(host, args.debug)
                    if ip:
                        targets.append({"ip": ip, "hostname": host, "port": port})
                    elif remote_dns:
                        # Can't resolve locally but proxy will handle it
                        print(f"{c_warn('[W]')} Unable to resolve {host} locally; relying on proxy DNS.")
                        targets.append({"ip": host, "hostname": host, "port": port})
                    else:
                        print(f"{c_warn('[W]')} Unable to resolve host {host}. Ignoring line: {line}")
        except IOError as e:
            print(f"{c_bad('[E]')} Can't open {args.file}: {e}")
            sys.exit(1)

    elif args.host:
        host = args.host
        port = 3389
        m = re.match(r"\s*(\S+):(\d+)\s*", host)
        if m:
            host, port = m.group(1), int(m.group(2))
        ip = resolve(host, args.debug)
        if not ip:
            if remote_dns:
                print(f"{c_warn('[W]')} Unable to resolve {host} locally; relying on proxy DNS.")
                ip = host  # proxy_target will use domain=host anyway
            else:
                print(f"{c_bad('[E]')} Can't resolve hostname {host}")
                sys.exit(1)
        targets.append({"ip": ip, "hostname": host, "port": port})

    else:
        parser.print_usage()
        sys.exit(1)

    now = datetime.now().strftime("%c")
    print(f"Starting rdp-sec-check v{VERSION} ( http://labs.portcullis.co.uk/application/rdp-sec-check/ ) at {now}")
    if proxy:
        print(f"\n{c_info('[*]')} Using SOCKS proxy: {proxy}")
    print(f"\n{c_header('[+]')} Scanning {len(targets)} hosts")

    for target in targets:
        scan_host(
            target["hostname"],
            target["ip"],
            target["port"],
            args.timeout,
            args.retries,
            args.debug,
            args.verbose,
            proxy=proxy,
        )

    now = datetime.now().strftime("%c")
    print(f"\nrdp-sec-check v{VERSION} completed at {now}\n")


if __name__ == "__main__":
    main()
