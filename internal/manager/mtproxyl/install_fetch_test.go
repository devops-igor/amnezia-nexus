package mtproxyl

import (
	"context"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	testInstallScriptURL = "https://raw.githubusercontent.com/Liafanx/MTProxyL/main/install.sh"
	testInstallWgetCmd   = "wget -qO /tmp/mtproxyl-install.sh " + testInstallScriptURL
	testInstallCurlCmd   = "curl -fsSL -o /tmp/mtproxyl-install.sh " + testInstallScriptURL
	testInstallRunCmd    = "bash /tmp/mtproxyl-install.sh"
)

type installFetchSSHClient struct {
	mockMTProxyLSSHClient
	wgetPresent bool
	curlPresent bool
	fetchCode   int
	fetchStderr string
	sudoCmds    []string
}

func (c *installFetchSSHClient) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	c.commandsRun = append(c.commandsRun, cmd)
	if strings.HasPrefix(cmd, "command -v ") {
		name := strings.Trim(strings.Fields(cmd)[2], "'")
		if (name == "wget" && c.wgetPresent) || (name == "curl" && c.curlPresent) {
			return "/usr/bin/" + name, "", 0, nil
		}
		return "", "", 1, nil
	}
	if strings.Contains(cmd, "test -f") {
		return "not_found", "", 0, nil
	}
	return "OK", "", 0, nil
}

func (c *installFetchSSHClient) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	c.sudoCmds = append(c.sudoCmds, cmd)
	if strings.Contains(cmd, "mtproxyl-install.sh") && !strings.HasPrefix(cmd, "bash ") && c.fetchCode != 0 {
		return "", c.fetchStderr, c.fetchCode, nil
	}
	return "OK", "", 0, nil
}

type installFetchSSHProvider struct {
	client ssh.SSHClient
}

func (p *installFetchSSHProvider) Get(ctx context.Context, server *models.Server) (ssh.SSHClient, error) {
	return p.client, nil
}

func TestMTProxyL_Install_FetchesWithWget(t *testing.T) {
	ctx := context.Background()
	server := &models.Server{ID: 1, Host: "1.2.3.4"}

	t.Run("uses wget and then runs the script", func(t *testing.T) {
		client := &installFetchSSHClient{wgetPresent: true}
		mgr := NewMTProxyLManager(&installFetchSSHProvider{client: client})

		if err := mgr.Install(ctx, server, map[string]any{"port": "443"}); err != nil {
			t.Fatalf("Install failed: %v", err)
		}

		want := []string{testInstallWgetCmd, testInstallRunCmd}
		if len(client.sudoCmds) != len(want) {
			t.Fatalf("expected sudo commands %v, got %v", want, client.sudoCmds)
		}
		for i := range want {
			if client.sudoCmds[i] != want[i] {
				t.Errorf("sudo command %d: expected %q, got %q", i, want[i], client.sudoCmds[i])
			}
		}
		for _, cmd := range client.sudoCmds {
			if strings.Contains(cmd, "curl") {
				t.Errorf("wget branch must not use curl, got %q", cmd)
			}
		}
	})

	t.Run("failed download does not run the script", func(t *testing.T) {
		client := &installFetchSSHClient{
			wgetPresent: true,
			fetchCode:   1,
			fetchStderr: "wget: unable to resolve host address",
		}
		mgr := NewMTProxyLManager(&installFetchSSHProvider{client: client})

		err := mgr.Install(ctx, server, map[string]any{"port": "443"})
		if err == nil {
			t.Fatal("expected error when the download fails")
		}
		if !strings.Contains(err.Error(), "failed to download MTProxyL install script") {
			t.Errorf("expected download failure message, got %v", err)
		}
		if !strings.Contains(err.Error(), "unable to resolve host address") {
			t.Errorf("expected download stderr in error, got %v", err)
		}
		if len(client.sudoCmds) != 1 || client.sudoCmds[0] != testInstallWgetCmd {
			t.Errorf("expected only the download command %q, got %v", testInstallWgetCmd, client.sudoCmds)
		}
		for _, cmd := range client.sudoCmds {
			if strings.HasPrefix(cmd, "bash ") {
				t.Errorf("install script must not run after a failed download, got %q", cmd)
			}
		}
	})
}

func TestMTProxyL_Install_FetchesWithCurl(t *testing.T) {
	ctx := context.Background()
	server := &models.Server{ID: 1, Host: "1.2.3.4"}

	client := &installFetchSSHClient{curlPresent: true}
	mgr := NewMTProxyLManager(&installFetchSSHProvider{client: client})

	if err := mgr.Install(ctx, server, map[string]any{"port": "443"}); err != nil {
		t.Fatalf("Install failed: %v", err)
	}

	want := []string{testInstallCurlCmd, testInstallRunCmd}
	if len(client.sudoCmds) != len(want) {
		t.Fatalf("expected sudo commands %v, got %v", want, client.sudoCmds)
	}
	for i := range want {
		if client.sudoCmds[i] != want[i] {
			t.Errorf("sudo command %d: expected %q, got %q", i, want[i], client.sudoCmds[i])
		}
	}
	for _, cmd := range client.commandsRun {
		if strings.HasPrefix(cmd, "wget ") {
			t.Errorf("curl branch must not download with wget, got %q", cmd)
		}
	}
}

func TestMTProxyL_Install_NoDownloader(t *testing.T) {
	ctx := context.Background()
	server := &models.Server{ID: 1, Host: "1.2.3.4"}

	client := &installFetchSSHClient{}
	mgr := NewMTProxyLManager(&installFetchSSHProvider{client: client})

	err := mgr.Install(ctx, server, map[string]any{"port": "443"})
	if err == nil {
		t.Fatal("expected error when neither wget nor curl is available")
	}
	if !strings.Contains(err.Error(), "neither wget nor curl") {
		t.Errorf("expected error naming both missing tools, got %v", err)
	}
	if len(client.sudoCmds) != 0 {
		t.Errorf("expected no sudo commands when no downloader is available, got %v", client.sudoCmds)
	}
	for _, cmd := range client.commandsRun {
		if strings.Contains(cmd, "mtproxyl-install.sh") {
			t.Errorf("no fetch or script command may run without a downloader, got %q", cmd)
		}
	}
}
