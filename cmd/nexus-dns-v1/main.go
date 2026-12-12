// Command nexus-dns-v1 is the restricted host-side entry point the panel calls
// over SSH. It accepts exactly one v1 frame on stdin, reads its authority from
// the root-owned enrollment and the sudo-recorded invoking account, and writes
// one typed reply. It accepts no arguments, paths, or commands.
package main

import (
	"fmt"
	"os"

	"github.com/devops-igor/amnezia-nexus/internal/dnshost"
)

func main() {
	os.Exit(run())
}

func run() int {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "nexus-dns-v1: no arguments accepted")
		return 2
	}
	cfg, err := dnshost.LoadConfig(dnshost.ConfigPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus-dns-v1: enrollment unavailable: %v\n", err)
		return 2
	}
	if err := dnshost.CheckGrant(cfg, os.Geteuid(), os.Getenv); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-dns-v1: %v\n", err)
		return 2
	}
	if err := dnshost.BlockInetSockets(); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-dns-v1: %v\n", err)
		return 3
	}
	host, err := dnshost.NewHost(cfg, dnshost.SystemdLauncher{
		SystemdRun: dnshost.SystemdRun,
		Driver:     dnshost.DriverPath,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus-dns-v1: %v\n", err)
		return 3
	}
	return host.Serve(os.Stdin, os.Stdout, os.Stderr)
}
