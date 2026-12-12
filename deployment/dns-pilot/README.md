# Nexus DNS pilot — restricted host command

The host-side seam for the native DNS pilot on one isolated Ubuntu host with
native Unbound. The panel sends one v1 frame over SSH stdin; this helper either
acknowledges durable admission of a candidate revision or reads one operation's
receipt by id. It never applies a revision itself and never reports an applied
state from a submit.

Source: `internal/dnshost` (framing, admission, receipt, driver mapping) and
`cmd/nexus-dns-v1` (entrypoint). Installed binary: `/usr/local/sbin/nexus-dns-v1`.

## Interface

Exactly one frame per invocation, on stdin, no arguments:

```
NEXUS-DNS/1 <kind> <request_id> <incarnation> <operation_id> <base_token> <candidate_sha256> <expected_ipv4>
NEXUS-DNS/1 submit <…same 7 fields…> <byte_length>
<candidate bytes>
```

`kind` is `submit` or `receipt`. Tokens are 32 lowercase hex characters,
`candidate_sha256` is 64 lowercase hex over the exact candidate bytes,
`expected_ipv4` is canonical dotted decimal. The header is at most 256 bytes
including LF; a submit carries exactly `byte_length` bytes (1–65536) and then
EOF. One strict JSON reply goes to stdout; exit 0 means a complete reply,
including a typed refusal.

| Reply `result` | Meaning |
|---|---|
| `accepted` + `admission:new\|replay` | durable admission only; no applied state |
| `refused` + `stale\|busy\|id_conflict\|repair_required\|retired\|capacity` | no publication by this invocation |
| `operation` + `state` | by-id receipt: `pending`, `verified`, `refused_validation`, `restored`, `unresolved` |
| `receipt_not_observed` | the enrolled store has no record of that operation |

Anything else (malformed frame, digest/length mismatch, unenrolled store,
identity mismatch, unreadable state) exits nonzero with a diagnostic on stderr
and prints no reply, so the panel reports the outcome as unknown rather than
inventing one.

## What the helper does with an admitted candidate

1. Verifies framing, declared length, EOF, digest, UTF-8, and the absence of NUL
   and U+FFFD before looking at any state.
2. Under one `flock` on `/var/lib/nexus-dns-v1`, checks the retained operation
   id and full intent, the single pending slot, unresolved host state, the base
   token, and the record cap.
3. Publishes the admission (`intent`, staged candidate, unit input) as one
   directory rename after fsync, so a crash leaves either no operation or one
   the driver's boot oneshot can resolve.
4. Starts exactly one bounded transient unit:
   `systemd-run … --unit=nexus-dns-v1-apply-<op> /usr/local/sbin/nexus-dns-v3 apply <op> <ip>`
   with stdin from the staged candidate. The apply run therefore does not die
   with the SSH session, and the helper's reply stays an admission.

Receipt reads map the driver's own result file one for one: `verified` →
`verified`, `restored` → `restored` (`verification_failed`), `refused_validation`
→ `refused_validation` (`validation`), `unresolved` → `unresolved`
(`recovery_unproven`), `internal` → `unresolved`. Nothing is upgraded, and a
state the mapping does not know is refused, not guessed. The claim is exactly
the driver's predicate.

## Enforcement on a stock Ubuntu host

| Boundary | Enforcement |
|---|---|
| Account | fixed system account `nexus-dns-pilot`, uid from enrollment, no password, one authorized key |
| No shell | sshd `ForceCommand` replaces every exec/session request with the one helper command, `PermitTTY no`, `PermitUserRC no`; `restrict` on the key disables pty, forwarding, agent and X11 |
| No other command | `sudoers` grants `nexus-dns-pilot` exactly `/usr/local/sbin/nexus-dns-v1` with no arguments |
| Invoking principal | the helper resolves the grant from `SUDO_USER`/`SUDO_UID` (sudo's own record) against `/etc/nexus-dns-v1/config`; the frame cannot name an account |
| No caller paths/commands | the helper accepts only a fixed-length header; the driver path, state paths and unit name are compile-time constants |
| No file access | state lives in `/var/lib/nexus-dns-v1` (root, 0700); the account owns only its own home with the authorized key |
| No network | the helper installs a seccomp filter refusing `AF_INET`/`AF_INET6` sockets before reading stdin; the only socket it opens is the local systemd control socket |
| No service control | the account has no sudo beyond the helper; the helper can only start `nexus-dns-v1-apply-<validated hex id>` running the driver |
| Store authority | the base token and incarnation are root-owned (`/etc/nexus-dns-v1/config`, 0600); rotating them (`install.sh --rotate-token`) retires every old handle |

A hostile or buggy frame can therefore produce, at most, a typed refusal or a
fresh admission for a well-formed candidate. It cannot choose a path, run a
command, restart an arbitrary unit, or open a network connection.

The account keeps `/bin/sh` as its login shell only because OpenSSH runs a
forced command through the login shell. No session or exec request reaches it:
both `ssh host` and `ssh host sh` run the forced helper command.

## Install

Build the helper where the Go toolchain exists, then copy it to the host with
the driver artifacts (delivered separately by the host-driver work) and the
panel's public key:

```sh
CGO_ENABLED=0 go build -trimpath -o /tmp/nexus-dns-v1 ./cmd/nexus-dns-v1
scp /tmp/nexus-dns-v1 /tmp/nexus-dns-v3 /tmp/nexus-dns-boot.service \
    deployment/dns-pilot/install.sh deployment/dns-pilot/nexus-dns-pilot.* \
    /tmp/panel.pub root@host:/root/
ssh root@host '/root/install.sh --helper /root/nexus-dns-v1 --driver /root/nexus-dns-v3 \
  --boot-unit /root/nexus-dns-boot.service --public-key /root/panel.pub'
```

`install.sh` refuses an Unbound layout other than the supported one, validates
the sudoers file and the sshd configuration before reloading ssh, and prints the
helper digest, driver digest, incarnation and base token.

Enroll the host-key pin of the key the panel actually negotiates, not any key
the host happens to publish: the panel's client offers ECDSA before Ed25519, so
`ssh-keyscan -t ecdsa host` → `ssh-keygen -lf -` is the pin that matches. A pin
for an algorithm the client does not select refuses at the host-key callback
with `SSH DNS pilot authority not established`.

The first install needs an existing good fragment: the driver deliberately
refuses an apply with no predecessor to roll back to. Provision the pilot
fragment before the first submit.

### Replacing the enrollment

A pending admission whose driver result has disappeared (an external writer
removed it, the host was restored from a stale backup) cannot be closed in
place: the seam keeps new writes fenced rather than inventing an outcome.
Rotate the enrollment instead:

```sh
install.sh ... --rotate-token
```

That issues a new incarnation and base token. Admissions of the previous
incarnation remain on disk for the host operator's incident lookup, and they no
longer fence new work or count against the new store's cap. Update the panel
enrollment with the new values; old handles are retired.

## Remove

```sh
install.sh's companion: deployment/dns-pilot/uninstall.sh              # seam only
deployment/dns-pilot/uninstall.sh --with-driver                        # also driver + boot oneshot
```

Uninstall removes the account, key, sudoers file, sshd drop-in, helper, config
and helper state, and reloads ssh. It deliberately leaves
`/etc/unbound/unbound.conf.d/nexus-poc.conf`, Unbound itself and
`/var/lib/nexus-dns-v3` alone: that is the driver's state and an operator decides
what the resolver keeps serving.

## Limits of this delivery

* The v1 design's `snapshot` kind is not reachable from the merged panel API
  slice, so the base token is the enrollment capability printed by
  `install.sh`; rotating it retires old handles. Per-admission token rotation
  needs the snapshot route to be built first.
* Driver `verified`/`restored` are reported exactly as the driver certifies
  them. This helper adds no verification and cannot repair the driver's own
  predicate.
* A driver `busy` refusal (only possible while the boot oneshot holds the driver
  lock) leaves the operation `pending`; it is not converted into a result.
