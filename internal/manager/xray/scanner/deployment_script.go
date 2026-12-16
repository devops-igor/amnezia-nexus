package scanner

// deploymentProbeSource is the bounded, read-only helper executed inside the
// deployment environment through SSH exec. It performs only DNS resolution,
// TCP connect and a TLS handshake; it writes no files, starts no service and
// downloads nothing. The helper source is delivered on standard input, so no
// temporary script file is created on the host.
const deploymentProbeSource = `import errno
import ipaddress
import json
import socket
import ssl
import sys
import time
from datetime import datetime, timezone

MAX_ANSWERS = 64
DEFAULT_PORT = 443
DEFAULT_TIMEOUT_MS = 5000
MAX_TIMEOUT_MS = 30000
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
    except OSError:
        return False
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
    unsupported = []
    for family in (socket.AF_INET, socket.AF_INET6):
        label = family_label(family)
        if not family_available(family):
            unsupported.append(label)
            continue
        try:
            infos = socket.getaddrinfo(query, DEFAULT_PORT, family, socket.SOCK_STREAM)
        except socket.gaierror as exc:
            code = exc.args[0] if exc.args else None
            if code == getattr(socket, "EAI_ADDRFAMILY", -9):
                unsupported.append(label)
                continue
            if code in (
                getattr(socket, "EAI_NONAME", -2),
                getattr(socket, "EAI_NODATA", -5),
            ):
                continue
            emit({"status": "dns_failed"})
            return 0
        except OSError:
            emit({"status": "dns_failed"})
            return 0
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
            if address in seen:
                continue
            seen.add(address)
            answers.append({"address": address, "family": "ipv4" if ip.version == 4 else "ipv6"})
            if len(answers) > MAX_ANSWERS:
                emit({"status": "dns_failed"})
                return 0
    if not answers:
        if unsupported:
            emit({"status": "family_unsupported", "unsupported_families": sorted(set(unsupported))})
            return 0
        emit({"status": "dns_failed"})
        return 0
    payload = {"status": "ok", "answers": answers}
    if unsupported:
        payload["unsupported_families"] = sorted(set(unsupported))
    emit(payload)
    return 0


def elapsed_ms(start):
    return max(0, int(round((time.monotonic() - start) * 1000)))


def connect_and_handshake(host, address, family, port, deadline, curve):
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
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.set_alpn_protocols(["h2", "http/1.1"])
            if curve:
                context.set_ecdh_curve(curve)
        except (ssl.SSLError, ValueError, AttributeError):
            outcome["failure"] = "tls_unavailable"
            return outcome

        handshake_start = time.monotonic()
        try:
            tls_sock = context.wrap_socket(sock, server_hostname=host)
            sock = None
        except ssl.SSLCertVerificationError:
            outcome["failure"] = "cert_verification_failed"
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
        try:
            outcome["tls_ms"] = elapsed_ms(handshake_start)
            outcome["version"] = tls_sock.version() or ""
            outcome["alpn"] = tls_sock.selected_alpn_protocol() or ""
            try:
                outcome["cert_valid"] = bool(tls_sock.getpeercert())
            except (ssl.SSLError, ValueError):
                outcome["cert_valid"] = False
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass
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


def measure(host, address_text, port_text, timeout_text):
    if not host or len(host) > 253:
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

    first = connect_and_handshake(host, str(ip), family, port, deadline, "X25519")
    if not first.get("connected"):
        reply["attempts"] = 1
        if first.get("failure") == "family_unsupported":
            reply.update({"status": "family_unsupported", "failure": "family_unsupported"})
        else:
            reply.update({"status": "connect_failed", "failure": failure_token(first.get("failure"))})
        emit(reply)
        return 0
    reply["connect_ms"] = first.get("connect_ms", 0)
    reply["attempts"] = 1

    if "tls_ms" in first:
        reply["tls_ms"] = first["tls_ms"]
        version = first.get("version", "")
        alpn = (first.get("alpn") or "")[:32]
        reply.update(
            {
                "negotiation_measured": True,
                "tls13": version == "TLSv1.3",
                "cert_valid": bool(first.get("cert_valid")),
                "alpn": alpn,
                "alpn_h2": alpn == "h2",
                "x25519": True,
                "curve": "X25519",
            }
        )
        if version != "TLSv1.3":
            reply.update({"status": "tls_failed", "failure": "tls_version"})
        elif alpn != "h2":
            reply.update({"status": "tls_failed", "failure": "alpn_mismatch"})
        else:
            reply["status"] = "ok"
        emit(reply)
        return 0

    first_failure = first.get("failure", "tls_handshake_failed")
    if first_failure != "tls_alert":
        reply.update({"status": "tls_failed", "failure": failure_token(first_failure)})
        emit(reply)
        return 0

    second = connect_and_handshake(host, str(ip), family, port, deadline, None)
    reply["attempts"] = 2
    if not second.get("connected") or "tls_ms" not in second:
        failure = second.get("failure")
        if failure == "connect_timeout":
            reply.update({"status": "tls_failed", "failure": "retry_connect_timeout"})
        elif failure == "tls_timeout":
            reply.update({"status": "tls_failed", "failure": "retry_tls_timeout"})
        elif failure == "family_unsupported":
            reply.update({"status": "tls_failed", "failure": "tls_handshake_failed"})
        elif failure == "cert_verification_failed":
            reply.update({"status": "tls_failed", "failure": "cert_verification_failed"})
        else:
            reply.update({"status": "tls_failed", "failure": "tls_handshake_failed"})
        emit(reply)
        return 0

    reply["tls_ms"] = second["tls_ms"]
    version = second.get("version", "")
    alpn = (second.get("alpn") or "")[:32]
    reply.update(
        {
            "negotiation_measured": True,
            "tls13": version == "TLSv1.3",
            "cert_valid": bool(second.get("cert_valid")),
            "alpn": alpn,
            "alpn_h2": alpn == "h2",
            "x25519": False,
        }
    )
    if version != "TLSv1.3":
        reply.update({"status": "tls_failed", "failure": "tls_version"})
    elif alpn != "h2":
        reply.update({"status": "tls_failed", "failure": "alpn_mismatch"})
    else:
        reply.update(
            {
                "status": "tls_failed",
                "failure": "x25519_retry_inconclusive",
                "curve_inconclusive": True,
            }
        )
    emit(reply)
    return 0


def main(argv):
    if len(argv) < 2:
        emit({"status": "invalid_request"})
        return 2
    mode = argv[1]
    if mode == "resolve" and len(argv) == 3:
        return resolve(argv[2])
    if mode == "measure" and len(argv) == 6:
        return measure(argv[2], argv[3], argv[4], argv[5])
    emit({"status": "invalid_request"})
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception:
        emit({"status": "error"})
        sys.exit(2)
`
