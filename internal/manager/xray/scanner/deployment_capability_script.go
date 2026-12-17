package scanner

import (
	"strconv"
	"strings"
)

// capabilityRequiredSClientFlags is the single definition of the fixed
// openssl s_client arguments the deciding host-client exchange depends on.
// Both the Python and the shell capability paths derive their flag-support
// check from this list, and a test holds the measurement helper's own deciding
// argv literal to the same set, so the producer and the readout cannot drift
// apart.
var capabilityRequiredSClientFlags = []string{
	"-msg",
	"-verify_hostname",
	"-verify_return_error",
	"-showcerts",
	"-nameopt",
	"-alpn",
	"-tls1_3",
	"-connect",
	"-servername",
	"-groups",
}

type capabilityProfileGroupOffer struct {
	profile string
	tokens  []string
}

// capabilityProfileGroupOffers is the single definition of the -groups
// argument each profile-shaped deciding exchange sends. The capability
// producer reports whether the host client implements every token here; a
// test pins these tokens against the measurement helper's own offers.
var capabilityProfileGroupOffers = []capabilityProfileGroupOffer{
	{profile: EngineProfileLegacy, tokens: []string{"X25519"}},
	{profile: EngineProfileModernPQ, tokens: []string{"X25519MLKEM768", "X25519"}},
}

// pythonTLSOfferCheckSource is the single definition of the effective TLS
// ClientHello offer check and its parser. It is concatenated into both the
// measurement helper source and the capability observation source, so the
// capability readout is the same in-memory ClientHello check a measurement
// performs.
const pythonTLSOfferCheckSource = `HYBRID_GROUP_ID = 0x11EC
# ALPN offer built into both the Python TLS context and the host openssl client.
OFFERED_ALPN_PROTOCOLS = ("h2", "http/1.1")


def build_tls_context(min_version, curve):
    context = ssl.create_default_context()
    context.minimum_version = min_version
    context.set_alpn_protocols(list(OFFERED_ALPN_PROTOCOLS))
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
    if position + 2 > len(body): return None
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
`

const capabilityPythonPrelude = `import json
import re
import shutil
import ssl
import subprocess
import sys

CAPABILITY_SNI = "capability.invalid"
`

const capabilityPythonBody = `
def capability_version_text(values):
    try:
        numbers = [int(value) for value in values[:3]]
    except (TypeError, ValueError):
        return ""
    if len(numbers) < 2:
        return ""
    return ".".join(str(number) for number in numbers)


def capability_cli_version(executable):
    try:
        completed = subprocess.run(
            [executable, "version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=1.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""
    if completed.returncode != 0:
        return ""
    text = completed.stdout.decode("ascii", "replace")
    match = re.search(r"[0-9]+\.[0-9]+(?:\.[0-9]+){0,2}", text)
    return match.group(0) if match else ""


def capability_cli_flags(executable):
    # Flag support of the fixed client invocation is a diagnostic: without
    # every fixed argument the client cannot be the deciding exchange, whose
    # fenced first-frame summary is admitted only when the same exchange's
    # -msg trace (including the -msg offer proof) corroborates it.
    try:
        completed = subprocess.run(
            [executable, "s_client", "-help"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=1.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return "unknown"
    text = completed.stdout.decode("ascii", "replace") + completed.stderr.decode("ascii", "replace")
    if all(re.search(r"(?:^|\s)" + re.escape(flag) + r"(?=\s|$)", text) for flag in REQUIRED_S_CLIENT_FLAGS):
        return "supported"
    if completed.returncode == 0 or text.strip():
        return "unsupported"
    return "unknown"


def capability_version_tuple(text):
    parts = text.split(".")
    if len(parts) < 2 or len(parts) > 3:
        return None
    try:
        numbers = tuple(int(part) for part in parts)
    except ValueError:
        return None
    while len(numbers) < 3:
        numbers = numbers + (0,)
    return numbers


def capability_cli_group_names(executable):
    # Ask the client which TLS groups it implements. OpenSSL below 3.5 does
    # not support this listing; None means the listing could not be read.
    try:
        completed = subprocess.run(
            [executable, "list", "-tls-groups"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=1.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if completed.returncode != 0:
        return None
    text = completed.stdout.decode("ascii", "replace")
    if "unknown option" in text.lower() or "usage:" in text.lower():
        return None
    names = {token.strip().lower() for token in re.split(r"[:\s]+", text) if token.strip()}
    return names or None


def capability_group_offered(names, tokens):
    return "offered" if all(token.lower() in names for token in tokens) else "not_offered"


def capability_cli_group_states(executable, version_text):
    # The deciding openssl-client exchange sends the profile's required
    # -groups argument. Whether the client implements every token decides
    # whether it can offer that profile shape at all; when the host CLI
    # cannot tell us, the state stays unknown instead of guessed.
    names = capability_cli_group_names(executable)
    if names is not None:
        return (capability_group_offered(names, PROFILE_GROUP_ARGS["legacy"]),
                capability_group_offered(names, PROFILE_GROUP_ARGS["modern_pq"]))
    version = capability_version_tuple(version_text)
    if version is None:
        return "unknown", "unknown"
    legacy = "offered" if version >= (1, 1, 1) else "not_offered"
    if version < (3, 5, 0):
        modern = "not_offered"
    else:
        modern = "unknown"
    return legacy, modern


def capability_main():
    payload = {
        "status": "observed",
        "python_probe": "ok",
        "python3_version": capability_version_text(sys.version_info),
        "python_openssl_version": capability_version_text(getattr(ssl, "OPENSSL_VERSION_INFO", ())),
        "native_chain_api": bool(hasattr(ssl.SSLSocket, "get_unverified_chain")),
        "offers_hybrid_group": bool(host_offers_hybrid_group(CAPABILITY_SNI)),
        "openssl_cli_available": False,
        "openssl_cli_version": "",
        "openssl_cli_flags": "unknown",
        "openssl_cli_legacy_group": "unknown",
        "openssl_cli_modern_pq_group": "unknown",
        "host_available": shutil.which("host") is not None,
        "dig_available": shutil.which("dig") is not None,
    }
    executable = shutil.which("openssl")
    if executable:
        version = capability_cli_version(executable)
        legacy_group, modern_group = capability_cli_group_states(executable, version)
        payload["openssl_cli_available"] = True
        payload["openssl_cli_version"] = version
        payload["openssl_cli_flags"] = capability_cli_flags(executable)
        payload["openssl_cli_legacy_group"] = legacy_group
        payload["openssl_cli_modern_pq_group"] = modern_group
    sys.stdout.write(json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n")
    sys.stdout.flush()
`

const capabilityPythonEntrypoint = `
if __name__ == "__main__":
    capability_main()
`

// capabilityPythonSource assembles the capability interpreter source from the
// shared offer check, the fixed CLI flag and profile-group lists and, for
// fixtures, an optional setup prefix and an override block placed after the
// shared definitions.
func capabilityPythonSource(prefix, override string) string {
	var builder strings.Builder
	builder.WriteString(prefix)
	builder.WriteString(capabilityPythonPrelude)
	builder.WriteString("REQUIRED_S_CLIENT_FLAGS = (")
	for index, flag := range capabilityRequiredSClientFlags {
		if index > 0 {
			builder.WriteString(", ")
		}
		builder.WriteString(strconv.Quote(flag))
	}
	builder.WriteString(")\nPROFILE_GROUP_ARGS = {")
	for index, offer := range capabilityProfileGroupOffers {
		if index > 0 {
			builder.WriteString(", ")
		}
		builder.WriteString(strconv.Quote(offer.profile))
		builder.WriteString(": [")
		for tokenIndex, token := range offer.tokens {
			if tokenIndex > 0 {
				builder.WriteString(", ")
			}
			builder.WriteString(strconv.Quote(token))
		}
		builder.WriteString("]")
	}
	builder.WriteString("}\n")
	builder.WriteString(pythonTLSOfferCheckSource)
	builder.WriteString(capabilityPythonBody)
	builder.WriteString(override)
	builder.WriteString(capabilityPythonEntrypoint)
	return builder.String()
}

// capabilityShellFallback emits the python-less reply from shell builtins and
// the host's own openssl command only, so a missing Python interpreter or an
// unusable CLI is diagnosed instead of producing no observation. The
// python-less path never measures a profile, so the profile group states stay
// unknown rather than guessed.
func capabilityShellFallback() string {
	var builder strings.Builder
	builder.WriteString(`  PY_STATE=failed
else
  PY_STATE=missing
fi
CLI_AVAILABLE=false
CLI_VERSION=""
CLI_FLAGS=unknown
HOST_AVAILABLE=false
DIG_AVAILABLE=false
if command -v host >/dev/null 2>&1; then
  HOST_AVAILABLE=true
fi
if command -v dig >/dev/null 2>&1; then
  DIG_AVAILABLE=true
fi
if command -v openssl >/dev/null 2>&1; then
  CLI_AVAILABLE=true
  set -f
  set -- $(LC_ALL=C openssl version 2>/dev/null)
  if [ "$#" -ge 2 ]; then
    case "$2" in
      ""|*[!0-9.]*|.*|*.) CLI_VERSION="" ;;
      *) CLI_VERSION=$2 ;;
    esac
  fi
  set +f
  CLI_HELP=$(LC_ALL=C openssl s_client -help 2>&1)
  CLI_HELP_RC=$?
  if [ -n "$CLI_HELP" ] || [ "$CLI_HELP_RC" -eq 0 ]; then
    CLI_FLAGS=supported
    for CLI_FLAG in`)
	for _, flag := range capabilityRequiredSClientFlags {
		builder.WriteString(" ")
		builder.WriteString(flag)
	}
	builder.WriteString(`; do
      case "$CLI_HELP" in
        *"$CLI_FLAG"*) ;;
        *) CLI_FLAGS=unsupported; break ;;
      esac
    done
  fi
fi
printf '{"status":"observed","python_probe":"%s","python3_version":"","python_openssl_version":"","native_chain_api":false,"offers_hybrid_group":false,"openssl_cli_available":%s,"openssl_cli_version":"%s","openssl_cli_flags":"%s","openssl_cli_legacy_group":"unknown","openssl_cli_modern_pq_group":"unknown","host_available":%s,"dig_available":%s}\n' \
  "$PY_STATE" "$CLI_AVAILABLE" "$CLI_VERSION" "$CLI_FLAGS" "$HOST_AVAILABLE" "$DIG_AVAILABLE"
`)
	return builder.String()
}

// capabilityShellScript wraps one capability interpreter source into the
// single fixed shell script delivered on standard input. The script only reads
// tool availability, versions and local help text; it opens no socket.
func capabilityShellScript(pythonSource string) string {
	return "if command -v python3 >/dev/null 2>&1; then\n" +
		"  python3 - <<'CAPABILITY_PYTHON'\n" +
		pythonSource +
		"CAPABILITY_PYTHON\n" +
		"  if [ \"$?\" -eq 0 ]; then\n" +
		"    exit 0\n" +
		"  fi\n" +
		capabilityShellFallback()
}

var (
	deploymentCapabilityPythonSource = capabilityPythonSource("", "")
	deploymentCapabilityScript       = capabilityShellScript(deploymentCapabilityPythonSource)
)
