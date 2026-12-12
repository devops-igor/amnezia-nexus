package dnshost

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// BlockInetSockets installs a filter that refuses AF_INET and AF_INET6 socket
// creation. The helper needs no network at all: the driver probes the loopback
// resolver from its own unit, and the only socket the helper itself opens is
// the local systemd control socket. A hostile frame therefore cannot make the
// root helper dial out. Failure to install the filter is fatal, never ignored.
func BlockInetSockets() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("cannot set no_new_privs: %w", err)
	}
	filter := [7]unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},                              // seccomp_data.nr
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 4, K: unix.SYS_SOCKET}, // not socket: allow
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16},                             // seccomp_data.args[0]
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: unix.AF_INET},           // AF_INET: deny
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: unix.AF_INET6},   // AF_INET6: deny
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},  // deny
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},                       // allow
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} // #nosec G115 -- fixed seven-entry filter cannot overflow uint16
	// #nosec G103 -- a seccomp filter is installed by passing its address to the
	// kernel; the program above is a fixed local value.
	_, _, errno := unix.Syscall(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)))
	if errno != 0 {
		return fmt.Errorf("cannot install seccomp filter: %w", errno)
	}
	return nil
}
