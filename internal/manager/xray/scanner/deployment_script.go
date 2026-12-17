package scanner

// deploymentProbeSource is the bounded, read-only helper executed inside the
// deployment environment through SSH exec: DNS resolution, TCP connect and a
// TLS handshake only; it writes no files, starts no service and downloads
// nothing. Below Python 3.13 the host's openssl client performs the single
// deciding profile-shaped exchange and measures its own presented chain; the
// helper source is delivered on standard input, so no temporary script file
// is created on the host.
const deploymentProbeSource = `import base64
import errno
import ipaddress
import json
import os
import pty
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone

MAX_ANSWERS = 64
DEFAULT_PORT = 443
DEFAULT_TIMEOUT_MS = 5000
MAX_TIMEOUT_MS = 30000
HELPER_LIFESPAN_GRACE_MS = 200
X25519_GROUP_ID = 0x001D
HYBRID_GROUP_ID = 0x11EC
PROFILES = ("legacy", "modern_pq")
# Effective ClientHello offer per profile, compared with the ClientHello the
# host client actually sent: classical X25519 only, or hybrid plus fallback.
OPENSSL_PROFILE_OFFERS = {
    "legacy": {"groups": [X25519_GROUP_ID], "argv": "X25519"},
    "modern_pq": {"groups": [HYBRID_GROUP_ID, X25519_GROUP_ID], "argv": "X25519MLKEM768:X25519"},
}
# Per-profile criteria a completed deciding handshake must carry before this
# helper reports status "ok". Both profiles mirror the presented chain inside a
# bounded handshake buffer, so both require its measured size. The accepted
# key-exchange group must be observed except that modern_pq's default group
# list leaves it explicitly unobserved (a recorded descriptor, not a missing
# group claim). This mirrors the scanner's profile evidence table.
PROFILE_REQUIRED_CRITERIA = {
    "legacy": {"require_chain_bytes": True, "allow_unobserved_group": False},
    "modern_pq": {"require_chain_bytes": True, "allow_unobserved_group": True},
}
# Report bound for a presented certificate chain's DER sum. It is far above
# both profile budgets so an over-budget chain stays positive evidence.
MAX_CERT_CHAIN_BYTES = 16 * 1024 * 1024
FAMILY_UNSUPPORTED_ERRNOS = {
    errno.EAFNOSUPPORT,
    errno.EPROTONOSUPPORT,
    errno.ENETUNREACH,
    errno.EADDRNOTAVAIL,
    errno.ENETDOWN,
}


def emit(payload):
    sys.stdout.write(json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n")
    sys.stdout.flush()


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def family_label(family):
    return "ipv4" if family == socket.AF_INET else "ipv6"


def family_available(family):
    try:
        probe = socket.socket(family, socket.SOCK_STREAM)
    except OSError as exc:
        if exc.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT):
            return False
        # Any other socket error is not a statement about the family: let it
        # fail the helper reply instead of reporting the family unavailable.
        raise
    probe.close()
    return True


def resolve(host):
    if not host or len(host) > 253:
        emit({"status": "invalid_request"})
        return 2
    # Resolve the absolute name so resolver search suffixes cannot change the
    # admitted hostname.
    query = host if host.endswith(".") else host + "."
    answers = []
    seen = set()
    families = {}
    for family in (socket.AF_INET, socket.AF_INET6):
        label = family_label(family)
        try:
            available = family_available(family)
        except OSError:
            # A socket error that is not an explicit family incapability is a
            # failed query, never proof that the family has no addresses.
            families[label] = "error"
            continue
        if not available:
            families[label] = "unsupported"
            continue
        try:
            infos = socket.getaddrinfo(query, DEFAULT_PORT, family, socket.SOCK_STREAM)
        except socket.gaierror as exc:
            code = exc.args[0] if exc.args else None
            # EAI_NODATA/EAI_NONAME/EAI_ADDRFAMILY are resolver outcomes, not
            # socket capability tests or terminal negative proofs: the panel
            # confirms a terminal negative with the same deployment resolver
            # view before accepting an empty family.
            if code in (
                getattr(socket, "EAI_NODATA", -5),
                getattr(socket, "EAI_NONAME", -2),
                getattr(socket, "EAI_ADDRFAMILY", -9),
            ):
                families[label] = "unknown"
            else:
                families[label] = "error"
            continue
        except OSError:
            families[label] = "error"
            continue
        parsed = 0
        for info in infos:
            raw = info[4][0]
            host_part, separator, zone = raw.partition("%")
            try:
                ip = ipaddress.ip_address(host_part)
            except ValueError:
                continue
            if ip.version == 6:
                ip = ipaddress.IPv6Address(int(ip))
                if ip.ipv4_mapped is not None:
                    ip = ip.ipv4_mapped
            address = str(ip) + (separator + zone if separator else "")
            if ("ipv4" if ip.version == 4 else "ipv6") != label:
                continue
            if address in seen:
                continue
            seen.add(address)
            answers.append({"address": address, "family": "ipv4" if ip.version == 4 else "ipv6"})
            parsed += 1
            if len(answers) > MAX_ANSWERS:
                emit({"status": "dns_failed"})
                return 0
        families[label] = "answers" if parsed > 0 else "unknown"
    emit({"status": "ok", "answers": answers, "families": families})
    return 0


def elapsed_ms(start):
    return max(0, int(round((time.monotonic() - start) * 1000)))


def cert_failure_kind(exc):
    # A closed vocabulary for the verifier's own message; an unrecognized
    # message records no kind instead of guessing one.
    message = (getattr(exc, "verify_message", "") or "").lower()
    if "expired" in message:
        return "expired"
    if "hostname mismatch" in message or "ip address mismatch" in message:
        return "hostname"
    for marker in (
        "self-signed",
        "self signed",
        "unable to get local issuer",
        "unable to get issuer certificate",
        "unable to verify the first certificate",
        "unknown ca",
        "certificate signature failure",
    ):
        if marker in message:
            return "untrusted"
    return ""


def certificate_chain_bytes(tls_sock):
    # The presented chain's DER length (what the peer sent), absent when this
    # host stack cannot report it. get_verified_chain() is the verifier's
    # rebuilt trust chain, not the presented chain; an absent measurement
    # stays missing required evidence, never ok.
    try:
        chain = tls_sock.get_unverified_chain()
    except (AttributeError, ssl.SSLError, ValueError):
        return None
    if not chain:
        return None
    total = 0
    for certificate in chain:
        try:
            total += len(certificate)
        except TypeError:
            return None
    if total > MAX_CERT_CHAIN_BYTES:
        # Preserve a positively over-limit chain instead of collapsing it into
        # "missing"; no TLS peer can present more than this handshake bound.
        return MAX_CERT_CHAIN_BYTES
    return total or None


def has_native_chain_api():
    # Python 3.13+ exposes the presented chain on its own TLS socket. Older
    # stacks cannot, so only the host client exchange can measure the chain.
    return hasattr(ssl.SSLSocket, "get_unverified_chain")


def run_openssl_stream(argv, budget):
    # Run the host openssl client with stdout on a pseudo-terminal so its line
    # output streams with an observed timestamp for each line. The child is
    # killed and reaped at the budget; no output is read past it.
    try:
        master, slave = pty.openpty()
    except OSError:
        return False, None, False, []
    start = time.monotonic()
    deadline = start + budget
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=slave, stderr=slave, close_fds=True)
    except OSError:
        os.close(master)
        os.close(slave)
        return False, None, False, []
    os.close(slave)
    lines = []
    pending = b""
    timed_out = False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                ready, _, _ = select.select([master], [], [], min(remaining, 0.05))
            except OSError:
                break
            if not ready:
                if process.poll() is not None: break
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk: break
            pending += chunk
            while b"\n" in pending:
                raw, pending = pending.split(b"\n", 1)
                lines.append((time.monotonic() - start, raw.rstrip(b"\r").decode("utf-8", "replace")))
        if pending:
            lines.append((time.monotonic() - start, pending.rstrip(b"\r").decode("utf-8", "replace")))
    finally:
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            timed_out = True
        os.close(master)
    connected = any(text.startswith("CONNECTED(") for _, text in lines)
    return (connected, None, True, lines) if timed_out else (connected, process.returncode, False, lines)


def parse_openssl_exchange(lines, host, profile):
    # One host openssl client exchange supplies every field of the deciding
    # observation: the effective ClientHello offer from -msg output, the
    # verifier's TLS 1.3 / hostname / ALPN result and the chain DER total of
    # that exchange. Any observed ALPN outcome settles it; unproven is no measurement.
    spec = OPENSSL_PROFILE_OFFERS[profile]
    connected_at = handshake_at = None
    tls13 = verified = peername = False
    alpn = group = client_hello = pem = collecting = None
    expected = chain_total = 0
    hexdigits = "0123456789abcdefABCDEF"
    for stamp, raw in lines:
        text = raw.strip()
        if pem is not None:
            if text == "-----END CERTIFICATE-----":
                try:
                    der = base64.b64decode("".join(pem), validate=True)
                except ValueError:
                    return None
                pem = None
                if not der:
                    return None
                chain_total += len(der)
            else:
                pem.append(text)
            continue
        if collecting is not None:
            tokens = text.split()
            if tokens and all(len(token) == 2 and all(c in hexdigits for c in token) for token in tokens):
                collecting.extend(int(token, 16) for token in tokens)
                if len(collecting) >= expected:
                    client_hello = bytes(collecting[:expected])
                    collecting = None
                continue
            collecting = None
        if text == "-----BEGIN CERTIFICATE-----":
            pem = []
        elif text.startswith("CONNECTED(") and connected_at is None:
            connected_at = stamp
        elif text.startswith(">>>") and text.endswith("ClientHello") and client_hello is None:
            at = text.find("Handshake [length ")
            try:
                expected = int(text[at + len("Handshake [length "):].split("]", 1)[0], 16) if at >= 0 else 0
            except ValueError:
                expected = 0
            if expected > 0:
                collecting = bytearray()
        elif text.startswith("SSL handshake has read ") and handshake_at is None:
            handshake_at = stamp
        elif text.startswith("New, TLSv1.3,"):
            tls13 = True
        elif text == "No ALPN negotiated" or text.startswith("ALPN protocol:"):
            alpn = "" if text == "No ALPN negotiated" else (text.split(":", 1)[1].strip() or None)
        elif text.startswith("Verify return code:"):
            verified = text == "Verify return code: 0 (ok)"
        elif text.startswith("Verified peername:"):
            # Matched certificate name the verifier reported, not the requested name.
            peername = bool(text.split(":", 1)[1].strip())
        elif text.startswith(("Server Temp Key:", "Peer Temp Key:")):
            group = text.split(":", 1)[1].split(",", 1)[0].strip()
        elif text.startswith("Negotiated TLS1.3 group:"):
            group = text.split(":", 1)[1].strip()
    # Every field above is proven by the same exchange; otherwise no measurement.
    if pem is not None or collecting is not None or client_hello is None:
        return None
    offer = parse_client_hello(client_hello)
    if offer is None or offer["groups"] != spec["groups"] or offer["versions"] != [0x0304]:
        return None
    if offer["alpn"] != ["h2", "http/1.1"] or offer["server_name"] != host:
        return None
    if not (verified and peername and tls13) or alpn is None:
        return None
    if (profile == "legacy" and group != "X25519") or chain_total <= 0 or connected_at is None or handshake_at is None:
        return None
    return {"connected": True,
            "connect_ms": max(0, int(round(connected_at * 1000))),
            "tls_ms": max(0, int(round((handshake_at - connected_at) * 1000))),
            "version": "TLSv1.3", "alpn": alpn, "cert_valid": True,
            "cert_chain_bytes": min(chain_total, MAX_CERT_CHAIN_BYTES)}


def openssl_profile_exchange(host, address, port, deadline, profile):
    # One deciding exchange through the host openssl client when the Python
    # stack cannot report its presented chain (below 3.13): fixed argv, no
    # shell, read-only; the client verifies chain and hostname itself and the
    # exchange is bounded by the remaining helper deadline. Returns
    # (attempted, timed_out, connect_ms, result); attempted is true only after
    # the client reached a TCP connection, so a client that cannot even
    # configure the profile offer is not counted as a failed exchange.
    spec = OPENSSL_PROFILE_OFFERS.get(profile)
    executable = shutil.which("openssl")
    budget = deadline - time.monotonic() - 0.05
    if not executable or spec is None or not host or host.startswith("-") or budget <= 0.05:
        return False, False, None, None
    target = "[%s]:%d" % (address, port) if ":" in address else "%s:%d" % (address, port)
    argv = [executable, "s_client", "-msg", "-connect", target, "-servername", host,
            "-verify_hostname", host, "-verify_return_error", "-showcerts",
            "-alpn", "h2,http/1.1", "-tls1_3", "-groups", spec["argv"]]
    connected, returncode, timed_out, lines = run_openssl_stream(argv, budget)
    if not connected:
        return False, timed_out, None, None
    connect_ms = next((max(0, int(round(stamp * 1000))) for stamp, text in lines if text.startswith("CONNECTED(")), None)
    if timed_out or returncode != 0:
        return True, timed_out, connect_ms, None
    return True, False, connect_ms, parse_openssl_exchange(lines, host, profile)


def build_tls_context(min_version, curve):
    context = ssl.create_default_context()
    context.minimum_version = min_version
    context.set_alpn_protocols(["h2", "http/1.1"])
    if curve:
        context.set_ecdh_curve(curve)
    return context


def parse_client_hello(handshake):
    # Parse one TLS ClientHello handshake message into the offer fields the
    # profile comparison needs: offered groups, supported versions, ALPN list
    # and SNI name. Missing or malformed fields stay None.
    if len(handshake) < 4 or handshake[0] != 1: return None
    body = handshake[4:4 + int.from_bytes(handshake[1:4], "big")]
    if len(body) < 35: return None
    offer = {"groups": None, "alpn": None, "versions": None, "server_name": None}
    cipher_end = 35 + body[34]
    if cipher_end + 2 > len(body): return None
    compressed = cipher_end + 2 + int.from_bytes(body[cipher_end:cipher_end + 2], "big")
    if compressed >= len(body):
        return None
    position = compressed + 1 + body[compressed]
    if position + 2 > len(body):
        return None
    end = min(len(body), position + 2 + int.from_bytes(body[position:position + 2], "big"))
    position += 2
    while position + 4 <= end:
        kind = int.from_bytes(body[position:position + 2], "big")
        size = int.from_bytes(body[position + 2:position + 4], "big")
        extension = body[position + 4:position + 4 + size]
        position += 4 + size
        if len(extension) != size:
            return None
        if kind == 10 and len(extension) >= 2:
            total = int.from_bytes(extension[:2], "big")
            if total % 2 or 2 + total > len(extension):
                return None
            offer["groups"] = [int.from_bytes(extension[i:i + 2], "big") for i in range(2, 2 + total, 2)]
        elif kind == 43 and len(extension) >= 2:
            total = extension[0]
            if total % 2 or 1 + total > len(extension):
                return None
            offer["versions"] = [int.from_bytes(extension[i:i + 2], "big") for i in range(1, 1 + total, 2)]
        elif kind == 16 and len(extension) >= 2:
            total = int.from_bytes(extension[:2], "big")
            if 2 + total > len(extension):
                return None
            protocols = []
            index = 2
            while index < 2 + total:
                length = extension[index]
                index += 1
                if length == 0 or index + length > 2 + total:
                    return None
                try:
                    protocols.append(extension[index:index + length].decode("ascii"))
                except UnicodeDecodeError:
                    return None
                index += length
            offer["alpn"] = protocols
        elif kind == 0 and len(extension) >= 2:
            total = int.from_bytes(extension[:2], "big")
            if 2 + total > len(extension):
                return None
            index = 2
            while index + 3 <= 2 + total:
                name_kind = extension[index]
                length = int.from_bytes(extension[index + 1:index + 3], "big")
                index += 3
                if index + length > 2 + total:
                    return None
                if name_kind == 0:
                    try:
                        offer["server_name"] = extension[index:index + length].decode("ascii")
                    except UnicodeDecodeError:
                        return None
                    break
                index += length
    return offer


def client_hello_groups(context, host):
    # Ask this exact context which groups it puts in its ClientHello, through
    # in-memory BIOs: no socket, no file and no network traffic. No peer
    # answers, so the expected outcome is the handshake waiting for input.
    outgoing = ssl.MemoryBIO()
    try:
        stream = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=host)
        try:
            stream.do_handshake()
        except (ssl.SSLError, ValueError):
            pass
        data = outgoing.read()
    except (ssl.SSLError, ValueError, AttributeError):
        return None
    handshake = bytearray()
    offset = 0
    while offset + 5 <= len(data):
        length = int.from_bytes(data[offset + 3:offset + 5], "big")
        if offset + 5 + length > len(data):
            break
        if data[offset] == 22:
            handshake += data[offset + 5:offset + 5 + length]
            if len(handshake) >= 4 and len(handshake) >= 4 + int.from_bytes(handshake[1:4], "big"):
                break
        offset += 5 + length
    offer = parse_client_hello(bytes(handshake))
    return None if offer is None else offer["groups"]


def host_offers_hybrid_group(host):
    # Python's ssl module cannot name or enumerate TLS groups, and the
    # effective OpenSSL configuration (for example a system_default Groups
    # policy) can drop the hybrid group from the default client list even on
    # OpenSSL 3.5+. The version is only a necessary precondition: observe the
    # ClientHello the effective context builds and require the hybrid group
    # on the wire. Without that proof modern_pq stays unknown capability.
    info = getattr(ssl, "OPENSSL_VERSION_INFO", None)
    if not (isinstance(info, tuple) and info[:2] >= (3, 5)):
        return False
    try:
        context = build_tls_context(ssl.TLSVersion.TLSv1_3, None)
    except (ssl.SSLError, ValueError, AttributeError):
        return False
    groups = client_hello_groups(context, host)
    return groups is not None and HYBRID_GROUP_ID in groups


def connect_and_handshake(host, address, family, port, deadline, curve, min_version):
    outcome = {"connected": False}
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            outcome["failure"] = "connect_timeout"
            return outcome
        sock.settimeout(remaining)
        connect_start = time.monotonic()
        try:
            sock.connect((address, port))
        except socket.timeout:
            outcome["failure"] = "connect_timeout"
            return outcome
        except OSError as exc:
            family_errno = exc.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT)
            ipv6_unreachable = family == socket.AF_INET6 and exc.errno in FAMILY_UNSUPPORTED_ERRNOS
            if family_errno or ipv6_unreachable:
                outcome["failure"] = "family_unsupported"
            else:
                outcome["failure"] = "connect_failed"
            return outcome
        outcome["connected"] = True
        outcome["connect_ms"] = elapsed_ms(connect_start)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            outcome["failure"] = "tls_timeout"
            return outcome
        sock.settimeout(remaining)
        try:
            context = build_tls_context(min_version, curve)
        except (ssl.SSLError, ValueError, AttributeError):
            outcome["failure"] = "tls_unavailable"
            return outcome

        handshake_start = time.monotonic()
        try:
            tls_sock = context.wrap_socket(sock, server_hostname=host)
            sock = None
        except ssl.SSLCertVerificationError as exc:
            outcome["failure"] = "cert_verification_failed"
            kind = cert_failure_kind(exc)
            if kind:
                outcome["cert_failure_kind"] = kind
            return outcome
        except ssl.SSLError:
            outcome["failure"] = "tls_alert"
            return outcome
        except socket.timeout:
            outcome["failure"] = "tls_timeout"
            return outcome
        except OSError:
            outcome["failure"] = "tls_handshake_failed"
            return outcome
        chain_bytes = None
        try:
            outcome["tls_ms"] = elapsed_ms(handshake_start)
            outcome["version"] = tls_sock.version() or ""
            outcome["alpn"] = tls_sock.selected_alpn_protocol() or ""
            try:
                outcome["cert_valid"] = bool(tls_sock.getpeercert())
            except (ssl.SSLError, ValueError):
                outcome["cert_valid"] = False
            chain_bytes = certificate_chain_bytes(tls_sock)
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass
        if chain_bytes:
            outcome["cert_chain_bytes"] = chain_bytes
        return outcome
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def failure_token(failure):
    mapping = {
        "connect_timeout": "connect_timeout",
        "connect_failed": "connect_failed",
        "family_unsupported": "family_unsupported",
        "tls_timeout": "tls_timeout",
        "tls_handshake_failed": "tls_handshake_failed",
        "cert_verification_failed": "cert_verification_failed",
        "tls_alert": "tls_handshake_failed",
        "tls_unavailable": "tls_unavailable",
    }
    return mapping.get(failure, "tls_handshake_failed")


def base_reply(family, attempts):
    return {
        "status": "",
        "family": family,
        "measured_at": now_iso(),
        "attempts": attempts,
    }


def record_observations(reply, result, curve, attempts):
    version = result.get("version", "")
    alpn = (result.get("alpn") or "")[:32]
    reply.update(
        {
            "attempts": attempts,
            "negotiation_measured": True,
            "tls13": version == "TLSv1.3",
            "cert_valid": bool(result.get("cert_valid")),
            "alpn": alpn,
            "alpn_h2": alpn == "h2",
            "x25519": curve == "X25519",
        }
    )
    if curve:
        reply["curve"] = curve
        reply.pop("group_unobserved", None)
    else:
        # The stack's default group list cannot name the accepted group: record
        # that absence explicitly instead of claiming a classical negative.
        reply["group_unobserved"] = True
    if "tls_ms" in result:
        reply["tls_ms"] = result["tls_ms"]
    if "cert_chain_bytes" in result:
        reply["cert_chain_bytes"] = result["cert_chain_bytes"]


def missing_required_evidence(reply, profile):
    # Return whether a completed handshake left a criterion the profile
    # requires unmeasured (for example the presented chain size on a Python
    # stack below 3.13). An explicit unobserved-group descriptor is allowed
    # only where the profile criteria allow it.
    criteria = PROFILE_REQUIRED_CRITERIA.get(profile)
    if criteria is None:
        return True
    if criteria["require_chain_bytes"] and "cert_chain_bytes" not in reply:
        return True
    return not criteria["allow_unobserved_group"] and bool(reply.get("group_unobserved"))


def settle_handshake(reply, result, curve, attempts, profile):
    record_observations(reply, result, curve, attempts)
    if not reply["tls13"]:
        reply.update({"status": "tls_failed", "failure": "tls_version"})
    elif not reply["alpn_h2"]:
        reply.update({"status": "tls_failed", "failure": "alpn_mismatch"})
    elif missing_required_evidence(reply, profile):
        # The host stack could not measure a criterion this profile requires:
        # the profile budget cannot be verified, so never report ok.
        reply.update({"status": "tls_failed", "failure": "tls_unavailable"})
    else:
        reply["status"] = "ok"
    return reply


def retry_failure_token(failure):
    mapping = {
        "connect_timeout": "retry_connect_timeout",
        "connect_failed": "retry_connect_failed",
        "family_unsupported": "retry_connect_failed",
        "tls_timeout": "retry_tls_timeout",
        "tls_unavailable": "tls_unavailable",
    }
    return mapping.get(failure, "tls_handshake_failed")


def record_failure(reply, result, attempts, retry=False):
    failure = result.get("failure", "tls_handshake_failed")
    reply["attempts"] = attempts
    # Durations belong to this deciding attempt only: an attempt that never
    # connected has neither duration, and a failed retry dial keeps no prior
    # attempt's timing.
    reply.pop("connect_ms", None)
    reply.pop("tls_ms", None)
    reply.pop("curve", None)
    reply.pop("group_unobserved", None)
    reply.pop("x25519", None)
    if result.get("connected"):
        reply["connect_ms"] = result.get("connect_ms", 0)
    if failure == "cert_verification_failed":
        reply.update({"status": "tls_failed", "failure": "cert_verification_failed"})
        if result.get("cert_failure_kind"):
            reply["cert_failure_kind"] = result["cert_failure_kind"]
    elif failure == "family_unsupported":
        if retry:
            reply.update({"status": "tls_failed", "failure": "retry_connect_failed"})
        else:
            reply.update({"status": "family_unsupported", "failure": "family_unsupported"})
    elif failure in ("connect_timeout", "connect_failed"):
        reply.update({"status": "connect_failed", "failure": retry_failure_token(failure) if retry else failure})
    elif retry:
        reply.update({"status": "tls_failed", "failure": retry_failure_token(failure)})
    else:
        reply.update({"status": "tls_failed", "failure": failure_token(failure)})
    return reply


def record_curve_attribution(reply, result, attempts, baseline):
    # The X25519-only offer did not negotiate. A prime256v1-only attribution
    # handshake decides between a conclusive P-256 rejection and an
    # inconclusive retry; baseline carries the last completed negotiation,
    # if any, so an inconclusive retry still reports the evidence it observed.
    reply["attempts"] = attempts
    if result.get("connected"):
        reply["connect_ms"] = result.get("connect_ms", reply.get("connect_ms", 0))
    if result.get("connected") and result.get("version") == "TLSv1.3" and "tls_ms" in result:
        record_observations(reply, result, "P-256", attempts)
        if reply["alpn_h2"]:
            reply.update({"status": "tls_failed", "failure": "curve_incompatible"})
        else:
            reply.update({"status": "tls_failed", "failure": "alpn_mismatch"})
        return reply
    if baseline is not None and "tls_ms" in baseline:
        record_observations(reply, baseline, None, attempts)
        reply.update({"status": "tls_failed", "failure": "x25519_retry_inconclusive", "curve_inconclusive": True})
        return reply
    reply.update({"status": "tls_failed", "failure": "tls_handshake_failed"})
    return reply


def measure(host, address_text, port_text, profile, timeout_text):
    if not host or len(host) > 253 or profile not in PROFILES:
        emit({"status": "invalid_request"})
        return 2
    try:
        ip = ipaddress.ip_address(address_text)
    except ValueError:
        emit({"status": "invalid_request"})
        return 2
    try:
        port = int(port_text)
        timeout_ms = int(timeout_text)
    except ValueError:
        emit({"status": "invalid_request"})
        return 2
    if port < 1 or port > 65535 or timeout_ms < 1 or timeout_ms > MAX_TIMEOUT_MS:
        emit({"status": "invalid_request"})
        return 2
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    label = "ipv6" if ip.version == 6 else "ipv4"
    timeout = timeout_ms / 1000.0
    deadline = time.monotonic() + timeout
    reply = base_reply(label, 0)

    if not family_available(family):
        reply.update({"status": "family_unsupported", "failure": "family_unsupported"})
        emit(reply)
        return 0

    # Below Python 3.13 the host client runs the one deciding profile-shaped
    # exchange; when it cannot evidence it, the chain stays unmeasured below.
    attempts = 0
    if not has_native_chain_api():
        attempted, timed_out, connect_ms, measured = openssl_profile_exchange(host, str(ip), port, deadline, profile)
        attempts += 1 if attempted else 0
        if measured is not None:
            reply["connect_ms"] = measured["connect_ms"]
            curve = "X25519" if profile == "legacy" else None
            emit(settle_handshake(reply, measured, curve, attempts, profile))
            return 0
        if timed_out and connect_ms is not None:
            reply["connect_ms"] = connect_ms
            emit(record_failure(reply, {"failure": "tls_timeout", "connected": True, "connect_ms": connect_ms}, attempts))
            return 0

    # The gate offer is the classical X25519 group both profiles accept; it is
    # the one group this host stack can name explicitly.
    attempts += 1
    gate = connect_and_handshake(host, str(ip), family, port, deadline, "X25519", ssl.TLSVersion.TLSv1_3)
    if not gate.get("connected"):
        emit(record_failure(reply, gate, attempts))
        return 0
    reply["connect_ms"] = gate.get("connect_ms", 0)

    if "tls_ms" not in gate:
        if gate.get("failure") in ("cert_verification_failed", "tls_unavailable", "tls_timeout"):
            emit(record_failure(reply, gate, attempts))
            return 0
        # Attribution 1: TLS 1.2-allowed with the stack's default group list
        # (this stack cannot combine a TLS 1.2 offer with a single named
        # group). A target that negotiates TLS 1.2 is a conclusive protocol
        # incompatibility, not an unattributed alert.
        attempts += 1
        relaxed = connect_and_handshake(host, str(ip), family, port, deadline, None, ssl.TLSVersion.TLSv1_2)
        if not relaxed.get("connected"):
            emit(record_failure(reply, relaxed, attempts, retry=True))
            return 0
        reply["connect_ms"] = relaxed.get("connect_ms", reply.get("connect_ms", 0))
        if "tls_ms" in relaxed and relaxed.get("version") != "TLSv1.3":
            emit(settle_handshake(reply, relaxed, None, attempts, profile))
            return 0
        if "tls_ms" not in relaxed and relaxed.get("failure") in (
            "cert_verification_failed",
            "tls_unavailable",
            "tls_timeout",
        ):
            emit(record_failure(reply, relaxed, attempts, retry=True))
            return 0
        # A completed handshake with the default group list does not prove
        # which group was negotiated, so the gate outcome is still open.
        baseline = relaxed if "tls_ms" in relaxed else None
        attempts += 1
        p256 = connect_and_handshake(host, str(ip), family, port, deadline, "prime256v1", ssl.TLSVersion.TLSv1_3)
        emit(record_curve_attribution(reply, p256, attempts, baseline))
        return 0

    if profile == "legacy":
        emit(settle_handshake(reply, gate, "X25519", attempts, profile))
        return 0

    # modern_pq: the deciding handshake is the profile-shaped hello carrying
    # the hybrid group (and the classical X25519 fallback). Python cannot name
    # X25519MLKEM768, so the stack's default group list stands in for it; the
    # accepted group is then unobserved rather than a classical claim. The
    # deciding attempt's own ALPN, TLS version, certificate and presented chain
    # are the recorded evidence, and an alert/timeout/reset on it stays
    # transport evidence rather than a protocol rejection.
    if not host_offers_hybrid_group(host):
        emit(
            record_failure(
                reply,
                {"failure": "tls_unavailable", "connected": True, "connect_ms": gate.get("connect_ms", 0)},
                attempts,
            )
        )
        return 0
    attempts += 1
    hybrid = connect_and_handshake(host, str(ip), family, port, deadline, None, ssl.TLSVersion.TLSv1_3)
    if not hybrid.get("connected"):
        emit(record_failure(reply, hybrid, attempts, retry=True))
        return 0
    if "tls_ms" in hybrid:
        reply["connect_ms"] = hybrid.get("connect_ms", 0)
        emit(settle_handshake(reply, hybrid, None, attempts, profile))
        return 0
    emit(record_failure(reply, hybrid, attempts, retry=True))
    return 0


def parse_timeout(text):
    try:
        timeout_ms = int(text)
    except (TypeError, ValueError):
        return None
    if timeout_ms < 1 or timeout_ms > MAX_TIMEOUT_MS:
        return None
    return timeout_ms


def work(argv):
    if len(argv) < 2:
        emit({"status": "invalid_request"})
        return 2
    mode = argv[1]
    if mode == "resolve" and len(argv) == 4:
        if parse_timeout(argv[3]) is None:
            emit({"status": "invalid_request"})
            return 2
        return resolve(argv[2])
    if mode == "measure" and len(argv) == 7:
        return measure(argv[2], argv[3], argv[4], argv[5], argv[6])
    emit({"status": "invalid_request"})
    return 2


def timeout_reply(mode, argv):
    if mode == "resolve":
        return {"status": "dns_failed"}
    try:
        ip = ipaddress.ip_address(argv[3])
        family = "ipv6" if ip.version == 6 else "ipv4"
    except (ValueError, IndexError):
        return {"status": "invalid_request"}
    return {
        "status": "unavailable",
        "family": family,
        "measured_at": now_iso(),
        "attempts": 1,
    }


def child_guard(parent_pid):
    # Tie the worker's life to this process: if SSH termination kills the
    # supervisor, the worker must not outlive it with a blocked resolver.
    try:
        import ctypes

        ctypes.CDLL("libc.so.6", use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0)
    except Exception:
        pass
    if os.getppid() != parent_pid:
        os._exit(1)


def hard_budget_seconds(mode, timeout_ms):
    # The measure phase emits precise phase failures at its own socket
    # deadlines, so the supervisor allows a short grace before killing it.
    # Resolve mode has no per-call deadline: the supervisor's own budget is
    # what ends a blocked resolver lookup.
    grace_ms = HELPER_LIFESPAN_GRACE_MS if mode == "measure" else 0
    return (timeout_ms + grace_ms) / 1000.0


def run_bounded(argv, mode, timeout_ms):
    parent_pid = os.getpid()
    deadline = time.monotonic() + hard_budget_seconds(mode, timeout_ms)
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        os.dup2(write_fd, 1)
        os.close(write_fd)
        child_guard(parent_pid)
        try:
            code = work(argv)
        except Exception:
            emit({"status": "error"})
            code = 2
        sys.stdout.flush()
        os._exit(code)
    os.close(write_fd)
    status = None
    while True:
        done, raw_status = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            status = raw_status
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(0.005)
    timed_out = status is None
    if timed_out:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
    chunks = []
    while True:
        chunk = os.read(read_fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_fd)
    output = b"".join(chunks)
    if output:
        sys.stdout.write(output.decode("utf-8", "replace"))
        sys.stdout.flush()
        if timed_out:
            return 0 if output.endswith(b"\n") else 1
    if timed_out:
        emit(timeout_reply(mode, argv))
        return 0
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    return 1


def main(argv):
    if len(argv) < 2:
        emit({"status": "invalid_request"})
        return 2
    mode = argv[1]
    if mode == "resolve" and len(argv) == 4:
        timeout_ms = parse_timeout(argv[3])
    elif mode == "measure" and len(argv) == 7:
        timeout_ms = parse_timeout(argv[6])
    else:
        emit({"status": "invalid_request"})
        return 2
    if timeout_ms is None:
        emit({"status": "invalid_request"})
        return 2
    return run_bounded(argv, mode, timeout_ms)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception:
        emit({"status": "error"})
        sys.exit(2)
`
