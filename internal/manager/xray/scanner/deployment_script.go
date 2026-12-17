package scanner

// deploymentProbeSource is the bounded, read-only helper executed inside the
// deployment environment through SSH exec. It performs only DNS resolution,
// TCP connect and a TLS handshake; it writes no files, starts no service and
// downloads nothing. The helper source is delivered on standard input, so no
// temporary script file is created on the host.
const deploymentProbeSource = `import errno
import ipaddress
import json
import os
import signal
import socket
import ssl
import sys
import time
from datetime import datetime, timezone

MAX_ANSWERS = 64
DEFAULT_PORT = 443
DEFAULT_TIMEOUT_MS = 5000
MAX_TIMEOUT_MS = 30000
HELPER_LIFESPAN_GRACE_MS = 200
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
    if "connect_ms" in second:
        reply["connect_ms"] = second["connect_ms"]
    else:
        reply.pop("connect_ms", None)
    if not second.get("connected") or "tls_ms" not in second:
        failure = second.get("failure")
        if failure == "connect_timeout":
            reply.update({"status": "tls_failed", "failure": "retry_connect_timeout"})
        elif failure == "tls_timeout":
            reply.update({"status": "tls_failed", "failure": "retry_tls_timeout"})
        elif failure in ("connect_failed", "family_unsupported"):
            reply.update({"status": "tls_failed", "failure": "retry_connect_failed"})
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
    if mode == "measure" and len(argv) == 6:
        return measure(argv[2], argv[3], argv[4], argv[5])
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
    elif mode == "measure" and len(argv) == 6:
        timeout_ms = parse_timeout(argv[5])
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
