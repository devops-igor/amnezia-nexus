package manager

import (
	"context"
	"fmt"
	"sync"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// SSHClient aliases the SSHClient interface from the ssh package.
type SSHClient = ssh.SSHClient

// ProtocolManager defines the unified lifecycle contract for all VPN protocol backends.
type ProtocolManager interface {
	Protocol() string
	Install(ctx context.Context, server *models.Server, params map[string]any) error
	Uninstall(ctx context.Context, server *models.Server) error
	GetClients(ctx context.Context, server *models.Server) ([]map[string]any, error)
	AddClient(ctx context.Context, server *models.Server, clientParams map[string]any) (map[string]any, error)
	RemoveClient(ctx context.Context, server *models.Server, clientID string) error
	GetClientConfig(ctx context.Context, server *models.Server, clientID string) (string, error)
}

// StatusObservationInvalidator is implemented by a protocol manager that
// memoizes a container observation between requests.
//
// Such a manager may answer GetServerStatus from that observation, so a
// successful start/stop/restart must invalidate it: the observation describes
// the container before the action, and the recheck the page schedules after it
// would otherwise replay the pre-action state and keep offering the control the
// operator just applied. Managers that probe the host on every read need no
// entry here, and one that later starts caching gets the invalidation by
// implementing this method rather than by a new call site.
type StatusObservationInvalidator interface {
	InvalidateServerStatus(server *models.Server)
}

// RollbackableManager defines an optional extension for protocol managers
// capable of rolling back client creations, including restoring previous configuration on upsert.
type RollbackableManager interface {
	RollbackAddClient(ctx context.Context, server *models.Server, addResult map[string]any) error
}

// Registry manages protocol manager implementations.
type Registry struct {
	mu       sync.RWMutex
	managers map[string]ProtocolManager
}

// NewRegistry creates an empty protocol manager registry.
func NewRegistry() *Registry {
	return &Registry{
		managers: make(map[string]ProtocolManager),
	}
}

// Register registers a protocol manager for a normalized protocol name.
func (r *Registry) Register(mgr ProtocolManager) {
	r.mu.Lock()
	defer r.mu.Unlock()
	proto := models.NormalizeProtocol(mgr.Protocol())
	r.managers[proto] = mgr
}

// Get retrieves a protocol manager by protocol name.
func (r *Registry) Get(proto string) (ProtocolManager, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	mgr, ok := r.managers[models.NormalizeProtocol(proto)]
	return mgr, ok
}

// List returns a list of registered protocol names.
func (r *Registry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]string, 0, len(r.managers))
	for k := range r.managers {
		list = append(list, k)
	}
	return list
}

// MockProtocolManager provides a mock implementation for testing and baseline scaffolding.
type MockProtocolManager struct {
	ProtoName string
}

// NewMockProtocolManager creates a mock protocol manager for scaffolding.
func NewMockProtocolManager(protoName string) *MockProtocolManager {
	return &MockProtocolManager{ProtoName: protoName}
}

func (m *MockProtocolManager) Protocol() string {
	return m.ProtoName
}

func (m *MockProtocolManager) Install(ctx context.Context, server *models.Server, params map[string]any) error {
	if server == nil {
		return fmt.Errorf("server cannot be nil")
	}
	return nil
}

func (m *MockProtocolManager) Uninstall(ctx context.Context, server *models.Server) error {
	if server == nil {
		return fmt.Errorf("server cannot be nil")
	}
	return nil
}

func (m *MockProtocolManager) GetClients(ctx context.Context, server *models.Server) ([]map[string]any, error) {
	if server == nil {
		return nil, fmt.Errorf("server cannot be nil")
	}
	return []map[string]any{}, nil
}

func (m *MockProtocolManager) AddClient(ctx context.Context, server *models.Server, clientParams map[string]any) (map[string]any, error) {
	if server == nil {
		return nil, fmt.Errorf("server cannot be nil")
	}
	return map[string]any{"client_id": "mock-client-1"}, nil
}

func (m *MockProtocolManager) RemoveClient(ctx context.Context, server *models.Server, clientID string) error {
	if server == nil {
		return fmt.Errorf("server cannot be nil")
	}
	return nil
}

func (m *MockProtocolManager) RollbackAddClient(ctx context.Context, server *models.Server, addResult map[string]any) error {
	if server == nil {
		return fmt.Errorf("server cannot be nil")
	}
	clientID, _ := addResult["client_id"].(string)
	if clientID == "" {
		clientID, _ = addResult["clientId"].(string)
	}
	return m.RemoveClient(ctx, server, clientID)
}

func (m *MockProtocolManager) GetClientConfig(ctx context.Context, server *models.Server, clientID string) (string, error) {
	if server == nil {
		return "", fmt.Errorf("server cannot be nil")
	}
	return "[Interface]\nPrivateKey = mock\n", nil
}
