package scanner

// deploymentProbeCLIAdapterSource is the below-Python-3.13 host openssl-client
// fragment of the deployment helper. One bounded, fenced diagnostic frame is
// admitted only when the same exchange's -msg trace corroborates its rendered
// summary; anything else contributes no negotiation, chain or timing
// observation. It is concatenated with the core and tail fragments so the
// delivered helper is one source.
const deploymentProbeCLIAdapterSource = `

# Retained stdout prefix bound for one deciding host-client exchange. A frame
# that does not complete within this bound stays unproven, never an ALPN
# verdict; later output is drained and discarded under the same deadline.
RETAINED_PREFIX_BYTES = 2 * 1024 * 1024
# OpenSSL s_client drains the peer stream for up to 500 ms after it
# half-closes the connection (shutdown(SHUT_WR) followed by a 500 ms select in
# apps/s_client.c). Closing stdin this long before the exchange deadline leaves
# that documented drain plus process-exit margin, so an accepting idle peer
# still reaches a genuine zero exit; a ticket or server record closes stdin
# earlier as before.
STDIN_SETTLEMENT_RESERVE_SECONDS = 1.0
ALPN_SELECTION_BYTES = tuple(protocol.encode("ascii") for protocol in OFFERED_ALPN_PROTOCOLS)
ALPN_RENDERED_LINES = {protocol: "ALPN protocol: " + protocol for protocol in OFFERED_ALPN_PROTOCOLS}
ALPN_RENDERED_LINES[""] = "No ALPN negotiated"
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
# TLS 1.3 empty client Certificate body: zero-length request context followed by
# a zero-length certificate list. This is the only client Certificate the fixed
# s_client exchange (which holds no credential) may send.
EMPTY_CLIENT_CERTIFICATE_BODY = b"\x00\x00\x00\x00"
REQUESTED_SIGALGS_PREFIX = "Requested Signature Algorithms: "
SHARED_REQUESTED_SIGALGS_PREFIX = "Shared Requested Signature Algorithms: "
SERVER_FATAL_ALERT = re.compile(r"^<<< TLS [0-9]+\.[0-9]+, Alert \[length 0002\], fatal .+$")
CONNECTED_LINE = re.compile(r"^CONNECTED\([0-9a-fA-F]{8}\)$")
MSG_HEADER = re.compile(r"^(>>>|<<<) TLS [0-9]+\.[0-9]+, ([A-Za-z]+) \[length ([0-9a-f]+)\](?:, (.+))?$")
HEX_LINE = re.compile(r"^    (?:[0-9a-fA-F]{2})(?: [0-9a-fA-F]{2})*$")
BASE64_LINE = re.compile(r"^[A-Za-z0-9+/=]+$")
HANDSHAKE_READ_LINE = re.compile(r"^SSL handshake has read [0-9]+ bytes and written [0-9]+ bytes$")
SERVER_PUBLIC_KEY_LINE = re.compile(r"^Server public key is [0-9]+ bit$")
HANDSHAKE_TYPE_NAMES = {
    "ClientHello": 1,
    "ServerHello": 2,
    "NewSessionTicket": 4,
    "EncryptedExtensions": 8,
    "Certificate": 11,
    "CertificateRequest": 13,
    "CertificateVerify": 15,
    "Finished": 20,
    "KeyUpdate": 24,
}


def initial_connected_stamp(lines):
    # Only the initial complete CONNECTED(<8 hex>) line counts as a CLI
    # attempt; a later or partial line is not evidence.
    for stamp, text in lines:
        if CONNECTED_LINE.match(text):
            return stamp
    return None


def hex_line_bytes(text):
    if not HEX_LINE.match(text):
        return None
    return bytes(int(token, 16) for token in text[4:].split(" "))


def parse_msg_block(lines, index):
    # Parse one length-exact -msg block at lines[index]: direction, kind and
    # optional detail from the header plus exactly its declared hex bytes.
    header = MSG_HEADER.match(lines[index][1])
    if header is None:
        return None
    direction, kind, length_text, detail = header.groups()
    expected = int(length_text, 16)
    index += 1
    payload = bytearray()
    while len(payload) < expected:
        if index >= len(lines):
            return None
        chunk = hex_line_bytes(lines[index][1])
        if chunk is None:
            return None
        payload += chunk
        index += 1
        if len(payload) > expected:
            return None
    if len(payload) != expected:
        return None
    return direction, kind, detail, bytes(payload), index


def handshake_body(payload):
    # Validate the enclosing handshake length: the 4-byte header length must
    # cover the rest of the block exactly.
    if len(payload) < 4:
        return None
    if len(payload) != 4 + int.from_bytes(payload[1:4], "big"):
        return None
    return payload[4:]


def parse_server_hello(body):
    # Validate a TLS 1.3 ServerHello (or HelloRetryRequest) and return its
    # random so the distinguished HRR value can be recognized.
    if len(body) < 40 or body[0:2] != b"\x03\x03":
        return None
    random_bytes = body[2:34]
    position = 34
    session_len = body[position]
    position += 1
    if position + session_len + 3 > len(body):
        return None
    position += session_len
    position += 2
    if body[position] != 0:
        return None
    position += 1
    if position + 2 > len(body):
        return None
    extensions_len = int.from_bytes(body[position:position + 2], "big")
    position += 2
    if position + extensions_len != len(body):
        return None
    versions = []
    while position < len(body):
        if position + 4 > len(body):
            return None
        kind = int.from_bytes(body[position:position + 2], "big")
        size = int.from_bytes(body[position + 2:position + 4], "big")
        position += 4
        if position + size > len(body):
            return None
        data = body[position:position + size]
        position += size
        if kind == 43:
            versions.append(data)
    if versions != [b"\x03\x04"]:
        return None
    return random_bytes


def parse_alpn_selection(data):
    # Extension 16 carries one length-prefixed protocol list; exactly one
    # protocol must fill the list, and only an offered protocol is accepted.
    if len(data) < 3:
        return None
    total = int.from_bytes(data[0:2], "big")
    if total + 2 != len(data):
        return None
    name_len = data[2]
    if name_len == 0 or name_len + 3 != len(data):
        return None
    name = data[3:3 + name_len]
    if name not in ALPN_SELECTION_BYTES:
        return None
    return name


def parse_encrypted_extensions(body):
    # Return (ok, selected ALPN bytes or None for no ALPN extension). A
    # duplicate ALPN extension, malformed length or unoffered selection is not
    # a complete valid EncryptedExtensions.
    if len(body) < 2:
        return False, None
    extensions_len = int.from_bytes(body[0:2], "big")
    if 2 + extensions_len != len(body):
        return False, None
    position = 2
    selected = None
    alpn_count = 0
    while position < len(body):
        if position + 4 > len(body):
            return False, None
        kind = int.from_bytes(body[position:position + 2], "big")
        size = int.from_bytes(body[position + 2:position + 4], "big")
        position += 4
        if position + size > len(body):
            return False, None
        data = body[position:position + size]
        position += size
        if kind == 16:
            alpn_count += 1
            if alpn_count > 1:
                return False, None
            selected = parse_alpn_selection(data)
            if selected is None:
                return False, None
    return True, selected


def client_hello_matches(message, host, spec):
    # Compare the actual outgoing ClientHello with the profile-shaped offer.
    offer = parse_client_hello(message)
    if offer is None:
        return False
    if offer["groups"] != spec["groups"] or offer["versions"] != [0x0304]:
        return False
    if offer["alpn"] != list(OFFERED_ALPN_PROTOCOLS) or offer["server_name"] != host:
        return False
    return True


def skip_ticket_record(lines, index):
    # OpenSSL's delimited Post-Handshake New Session Ticket record is opaque
    # non-evidence: skip it only as a complete record, never past a trace
    # block or a summary-looking line.
    if index >= len(lines) or lines[index][1] != "SSL-Session:":
        return None
    index += 1
    while index < len(lines):
        text = lines[index][1]
        if text == "---":
            return index + 1
        if text.startswith(">>> ") or text.startswith("<<< "):
            return None
        if text in ("Certificate chain", "Post-Handshake New Session Ticket arrived:"):
            return None
        index += 1
    return None


def parse_openssl_trace(lines, host, profile):
    # Validate the first exchange's -msg trace and return (frame_index, alpn,
    # client_certificate_requested) where frame_index is the opening "---" of
    # the first summary frame, alpn is the EncryptedExtensions selection bytes
    # or None for no ALPN, and client_certificate_requested records whether
    # the server asked for a client certificate. Only the empty client
    # Certificate response to that request is accepted as non-evidence.
    spec = OPENSSL_PROFILE_OFFERS[profile]
    if not lines or CONNECTED_LINE.match(lines[0][1]) is None:
        return None
    index = 1
    stage = 0  # 0 first CH, 1 awaiting ServerHello, 2 awaiting second CH, 3 awaiting ServerHello after HRR, 4 awaiting EE, 5 awaiting server Finished, 6 awaiting client Finished, 7 done
    hrr_used = False
    ee_alpn = None
    ticket_traced = False
    client_cert_requested = False
    client_cert_sent = False
    while index < len(lines):
        text = lines[index][1]
        if text == "---":
            if index + 1 >= len(lines):
                return None
            following = lines[index + 1][1]
            if following == "Certificate chain":
                if stage != 7:
                    return None
                return index, ee_alpn, client_cert_requested
            if following == "Post-Handshake New Session Ticket arrived:":
                if stage != 7 or not ticket_traced:
                    return None
                index = skip_ticket_record(lines, index + 2)
                if index is None:
                    return None
                ticket_traced = False
                continue
            return None
        if not (text.startswith(">>> ") or text.startswith("<<< ")):
            return None
        block = parse_msg_block(lines, index)
        if block is None:
            return None
        direction, kind, detail, payload, index = block
        if kind == "Handshake":
            if detail not in HANDSHAKE_TYPE_NAMES:
                return None
            if len(payload) < 4 or payload[0] != HANDSHAKE_TYPE_NAMES[detail]:
                return None
            body = handshake_body(payload)
            if body is None:
                return None
            if detail == "ClientHello":
                if direction != ">>>" or stage not in (0, 2):
                    return None
                if not client_hello_matches(payload, host, spec):
                    return None
                stage = 1 if stage == 0 else 3
            elif detail == "ServerHello":
                if direction != "<<<" or stage not in (1, 3):
                    return None
                hello_random = parse_server_hello(body)
                if hello_random is None:
                    return None
                if hello_random == HRR_RANDOM:
                    if stage != 1 or hrr_used:
                        return None
                    hrr_used = True
                    stage = 2
                else:
                    stage = 4
            elif detail == "EncryptedExtensions":
                if direction != "<<<" or stage != 4:
                    return None
                ok, ee_alpn = parse_encrypted_extensions(body)
                if not ok:
                    return None
                stage = 5
            elif detail == "Finished":
                if direction == "<<<" and stage == 5:
                    stage = 6
                elif direction == ">>>" and stage == 6:
                    # A received CertificateRequest requires the client
                    # Certificate response (empty here) before client Finished.
                    if client_cert_requested and not client_cert_sent:
                        return None
                    stage = 7
                else:
                    return None
            elif detail == "NewSessionTicket":
                if direction != "<<<" or stage != 7:
                    return None
                ticket_traced = True
            elif detail == "CertificateRequest":
                if direction != "<<<" or stage != 5 or client_cert_requested:
                    return None
                client_cert_requested = True
            elif detail == "Certificate":
                if direction == "<<<" and stage == 5:
                    pass
                elif (direction == ">>>" and stage == 6 and client_cert_requested
                      and not client_cert_sent and body == EMPTY_CLIENT_CERTIFICATE_BODY):
                    client_cert_sent = True
                else:
                    return None
            elif detail == "CertificateVerify":
                if direction != "<<<" or stage != 5:
                    return None
            elif stage != 7:
                return None
        elif kind not in ("RecordHeader", "ChangeCipherSpec", "InnerContent", "Alert", "ApplicationData"):
            return None
    return None


def parse_openssl_summary(lines, frame_index, ee_alpn, profile, client_cert_requested):
    # Parse the first complete summary frame in order: chain entries with one
    # complete PEM each, server certificate and key details, handshake read
    # and verification lines, then the exact rendered ALPN line matching the
    # trace selection. Returns (handshake_stamp, chain_total, alpn) or None.
    # The requested-signature-algorithm detail lines are accepted as
    # non-evidence only in their own section and order, and only when the same
    # exchange's trace recorded the incoming CertificateRequest.
    count = len(lines)
    index = frame_index + 1
    if index >= count or lines[index][1] != "Certificate chain":
        return None
    index += 1
    chain_total = 0
    entry_index = 0
    while True:
        if index >= count:
            return None
        line = lines[index][1]
        if line == "---":
            break
        prefix = " %d s:" % entry_index
        if not line.startswith(prefix) or len(line) == len(prefix):
            return None
        index += 1
        for tag in ("   i:", "   a:", "   v:"):
            if index >= count or not lines[index][1].startswith(tag) or len(lines[index][1]) == len(tag):
                return None
            index += 1
        if index >= count or lines[index][1] != "-----BEGIN CERTIFICATE-----":
            return None
        index += 1
        body = []
        while True:
            if index >= count:
                return None
            line = lines[index][1]
            if line == "-----END CERTIFICATE-----":
                break
            if BASE64_LINE.match(line) is None:
                return None
            body.append(line)
            index += 1
        if not body:
            return None
        index += 1
        try:
            der = base64.b64decode("".join(body), validate=True)
        except ValueError:
            return None
        if not der:
            return None
        chain_total += len(der)
        entry_index += 1
    index += 1
    if index >= count or lines[index][1] != "Server certificate":
        return None
    index += 1
    subject_seen = False
    issuer_seen = False
    while index < count and lines[index][1] != "---":
        line = lines[index][1]
        if line.startswith("subject=") and not subject_seen:
            subject_seen = True
        elif line.startswith("issuer=") and not issuer_seen:
            issuer_seen = True
        else:
            return None
        index += 1
    if index >= count or not (subject_seen and issuer_seen):
        return None
    index += 1
    group = None
    group_seen = False
    seen_details = set()
    while index < count and lines[index][1] != "---":
        line = lines[index][1]
        key = None
        if line == "No client certificate CA names sent":
            key = "client_ca"
        elif line.startswith(REQUESTED_SIGALGS_PREFIX):
            # OpenSSL prints these two detail lines in this order after the CA
            # names line and before the peer signature and group lines, only
            # when the handshake carried an incoming CertificateRequest.
            if not client_cert_requested or "client_ca" not in seen_details:
                return None
            if seen_details & {"shared_requested_sigalgs", "signing_digest", "signature_type", "temp_key", "negotiated_group"}:
                return None
            tail = line[len(REQUESTED_SIGALGS_PREFIX):]
            if not tail or any(ord(char) < 0x21 or ord(char) > 0x7e for char in tail):
                return None
            key = "requested_sigalgs"
        elif line.startswith(SHARED_REQUESTED_SIGALGS_PREFIX):
            if not client_cert_requested or "requested_sigalgs" not in seen_details:
                return None
            if seen_details & {"signing_digest", "signature_type", "temp_key", "negotiated_group"}:
                return None
            tail = line[len(SHARED_REQUESTED_SIGALGS_PREFIX):]
            if not tail or any(ord(char) < 0x21 or ord(char) > 0x7e for char in tail):
                return None
            key = "shared_requested_sigalgs"
        elif line.startswith("Peer signing digest: ") and len(line) > len("Peer signing digest: "):
            key = "signing_digest"
        elif line.startswith("Peer signature type: ") and len(line) > len("Peer signature type: "):
            key = "signature_type"
        elif line.startswith("Server Temp Key: ") or line.startswith("Peer Temp Key: "):
            if group_seen:
                return None
            group_seen = True
            group = line.split(":", 1)[1].split(",", 1)[0].strip()
            if not group:
                return None
            key = "temp_key"
        elif line.startswith("Negotiated TLS1.3 group:"):
            if group_seen:
                return None
            group_seen = True
            group = line.split(":", 1)[1].strip()
            if not group:
                return None
            key = "negotiated_group"
        else:
            return None
        if key in seen_details:
            return None
        seen_details.add(key)
        index += 1
    if index >= count:
        return None
    if client_cert_requested and "requested_sigalgs" not in seen_details:
        # A traced CertificateRequest always renders the requested signature
        # algorithm detail in this section; its absence is not a complete frame.
        return None
    index += 1
    if index >= count or HANDSHAKE_READ_LINE.match(lines[index][1]) is None:
        return None
    handshake_stamp = lines[index][0]
    index += 1
    if index >= count or lines[index][1] != "Verification: OK":
        return None
    index += 1
    peername_prefix = "Verified peername: "
    if index >= count or not lines[index][1].startswith(peername_prefix):
        return None
    peername = lines[index][1][len(peername_prefix):]
    if not peername or any(ord(char) < 0x21 or ord(char) > 0x7e for char in peername):
        return None
    index += 1
    if index >= count or lines[index][1] != "---":
        return None
    index += 1
    if index >= count or not lines[index][1].startswith("New, TLSv1.3, Cipher is ") or len(lines[index][1]) == len("New, TLSv1.3, Cipher is "):
        return None
    index += 1
    detail_keys = set()
    rendered_alpn = None
    while index < count:
        line = lines[index][1]
        if line in ALPN_RENDERED_LINES.values():
            rendered_alpn = line
            index += 1
            break
        if line.startswith("ALPN"):
            return None
        if line == "Protocol: TLSv1.3":
            key = "protocol"
        elif line.startswith("Protocol: "):
            return None
        elif SERVER_PUBLIC_KEY_LINE.match(line):
            key = "public_key"
        elif line in ("This TLS version forbids renegotiation.", "Secure Renegotiation IS supported", "Secure Renegotiation IS NOT supported"):
            key = "renegotiation"
        elif line in ("Compression: NONE", "Expansion: NONE"):
            key = line
        else:
            return None
        if key in detail_keys:
            return None
        detail_keys.add(key)
        index += 1
    if rendered_alpn is None:
        return None
    if index >= count or lines[index][1] != "Early data was not sent":
        return None
    index += 1
    if index >= count or lines[index][1] != "Verify return code: 0 (ok)":
        return None
    index += 1
    if index >= count or lines[index][1] != "---":
        return None
    expected_alpn = "" if ee_alpn is None else ee_alpn.decode("ascii")
    if rendered_alpn != ALPN_RENDERED_LINES[expected_alpn]:
        return None
    if profile == "legacy" and group != "X25519":
        return None
    return handshake_stamp, chain_total, expected_alpn


def parse_openssl_exchange(lines, host, profile):
    # One host openssl client exchange supplies every field of the deciding
    # observation only after the first complete summary frame is corroborated
    # by the same exchange's trace; any gap is no measurement, and later output
    # is never interpreted as evidence. A fatal alert received from the peer
    # anywhere in the drained exchange disqualifies the measurement: a TLS 1.3
    # server which required a client certificate sends certificate_required
    # only after the client's Finished, so the first frame can already be
    # complete when that rejection arrives.
    if any(SERVER_FATAL_ALERT.match(text) is not None for _, text in lines):
        return None
    trace = parse_openssl_trace(lines, host, profile)
    if trace is None:
        return None
    frame_index, ee_alpn, client_cert_requested = trace
    summary = parse_openssl_summary(lines, frame_index, ee_alpn, profile, client_cert_requested)
    if summary is None:
        return None
    handshake_stamp, chain_total, alpn = summary
    connected_stamp = lines[0][0]
    return {"connected": True,
            "connect_ms": max(0, int(round(connected_stamp * 1000))),
            "tls_ms": max(0, int(round((handshake_stamp - connected_stamp) * 1000))),
            "version": "TLSv1.3", "alpn": alpn, "cert_valid": True,
            "cert_chain_bytes": min(chain_total, MAX_CERT_CHAIN_BYTES)}


def run_openssl_stream(argv, budget):
    # Run the host openssl client with stdout on a pseudo-terminal so its line
    # output streams with an observed timestamp for each line; stderr stays
    # separate. The child is killed and reaped at the budget, the retained
    # prefix is bounded, and only complete lines are kept as evidence.
    # stdin stays open until the summary frame completes: closing it on EOF
    # would let the client exit before reading a TLS 1.3 server's
    # post-handshake reaction. When the trace recorded an incoming
    # CertificateRequest, the client keeps waiting for the server's next
    # record (a fatal alert when the peer required a client certificate, or a
    # ticket when it accepted the empty response) before the pipe is closed.
    # Without such a record, stdin is closed with at least
    # STDIN_SETTLEMENT_RESERVE_SECONDS left so the client can finish its
    # bounded TCP drain and exit zero rather than being killed at the deadline.
    try:
        master, slave = pty.openpty()
    except OSError:
        return None, None, False, []
    start = time.monotonic()
    deadline = start + budget
    try:
        process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=slave, stderr=subprocess.DEVNULL, close_fds=True)
    except OSError:
        os.close(master)
        os.close(slave)
        return None, None, False, []
    os.close(slave)
    lines = []
    pending = b""
    retained = 0
    capped = False
    timed_out = False
    stdin_closed = False
    cert_request_seen = False
    ticket_seen = False
    frame_end_seen = False
    last_text = None

    def close_stdin():
        nonlocal stdin_closed
        if stdin_closed:
            return
        stdin_closed = True
        try:
            process.stdin.close()
        except OSError:
            pass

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
                if process.poll() is not None:
                    break
                if frame_end_seen and cert_request_seen and not stdin_closed and time.monotonic() >= deadline - STDIN_SETTLEMENT_RESERVE_SECONDS:
                    close_stdin()
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            stamp = time.monotonic() - start
            if capped:
                continue
            pending += chunk
            while b"\n" in pending:
                raw, pending = pending.split(b"\n", 1)
                if raw.endswith(b"\r"):
                    raw = raw[:-1]
                if retained + len(raw) + 1 > RETAINED_PREFIX_BYTES:
                    capped = True
                    pending = b""
                    break
                retained += len(raw) + 1
                text = raw.decode("utf-8", "replace")
                lines.append((stamp, text))
                if text.startswith("<<< ") and text.endswith(", CertificateRequest"):
                    cert_request_seen = True
                if text.startswith("<<< ") and text.endswith(", NewSessionTicket"):
                    ticket_seen = True
                if last_text is not None and last_text.startswith("Verify return code: ") and text == "---":
                    frame_end_seen = True
                    if not cert_request_seen or ticket_seen:
                        close_stdin()
                elif frame_end_seen and cert_request_seen and not stdin_closed and text.startswith("<<< "):
                    close_stdin()
                last_text = text
            if not capped and retained + len(pending) > RETAINED_PREFIX_BYTES:
                capped = True
                pending = b""
    finally:
        close_stdin()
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
    connect_at = initial_connected_stamp(lines)
    if timed_out:
        return connect_at, None, True, lines
    return connect_at, process.returncode, False, lines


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
            "-verify_hostname", host, "-verify_return_error", "-showcerts", "-nameopt", "RFC2253",
            "-alpn", ",".join(OFFERED_ALPN_PROTOCOLS), "-tls1_3", "-groups", spec["argv"]]
    connect_at, returncode, timed_out, lines = run_openssl_stream(argv, budget)
    if connect_at is None:
        return False, timed_out, None, None
    connect_ms = max(0, int(round(connect_at * 1000)))
    if timed_out or returncode != 0:
        return True, timed_out, connect_ms, None
    return True, False, connect_ms, parse_openssl_exchange(lines, host, profile)
`
