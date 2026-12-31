package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/devops-igor/amnezia-nexus/web"
)

// AppVersion represents the current version of the web panel.
const AppVersion = "4.3.0"

// AppCodename represents the release codename of the current version.
const AppCodename = "Cygnus"

// Paths represents the standard filesystem paths used by the application.
type Paths struct {
	DataDir   string
	DBPath    string
	SecretKey string
}

// Config / AppConfig contains runtime configuration parameters for the application.
type Config struct {
	AppVersion     string
	AppCodename    string
	Paths          *Paths
	Host           string
	Port           int
	DataDir        string
	DBPath         string
	SecretKey      string
	TrustedProxies []string
	TrustedCIDRs   []*net.IPNet
	TrustedIPs     []net.IP
	LogLevel       string
	CookieInsecure bool
	VPNEnabled     bool
	VPNListenPort  int
	VPNSubnet      string
	// Comma-separated operator-authorized DNS names. Empty disables SNI scanning.
	RealityScanDomains string
	// Comma-separated IP addresses or CIDRs for managed infrastructure not
	// visible in the panel's interfaces or inventory (e.g. a public NAT address).
	RealityScanExcluded string
	// SNICatalogRefreshEnabled allows the CrUX SNI catalog refresh
	// (SNI_CATALOG_REFRESH_ENABLED). It is enabled by default so the automatic
	// finder can download the country catalog; an explicit false value still
	// disables the source. While disabled, an admin or automatic refresh
	// neither fetches nor stores catalog rows.
	SNICatalogRefreshEnabled bool
	// SNICatalogUpstreamBaseURL replaces both pinned public upstream bases (the
	// raw snapshot file base and the snapshot directory listing base) with one
	// absolute http(s) base (SNI_CATALOG_UPSTREAM_BASE_URL). Empty keeps the
	// public CrUX cache; the hosted Lifecycle E2E points it at its local
	// fixture server so the download path runs without third-party network
	// access. An unusable value is refused at startup rather than silently
	// falling back to the public upstream.
	SNICatalogUpstreamBaseURL string
}

// AppConfig is an alias for Config to match specification naming.
type AppConfig = Config

var (
	translationsMu sync.RWMutex
	translations   = make(map[string]map[string]string)
)

// ResolvePaths resolves the standard directory and file paths from DATA_DIR.
func ResolvePaths() *Paths {
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "."
	}
	cleanDataDir := filepath.Clean(dataDir)

	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = filepath.Join(cleanDataDir, "panel.db")
	} else {
		dbPath = filepath.Clean(dbPath)
	}

	return &Paths{
		DataDir:   cleanDataDir,
		DBPath:    dbPath,
		SecretKey: filepath.Join(cleanDataDir, ".secret_key"),
	}
}

var (
	secretKeyMu sync.Mutex

	linkFile = func(oldname, newname string) error {
		if os.Getenv("AMNEZIA_TEST_SIMULATE_NO_HARDLINKS") == "1" {
			return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: syscall.EXDEV}
		}
		return os.Link(oldname, newname)
	}
	renameNoReplaceFunc = renameNoReplace
	syncDirFunc         = syncDir
)

// syncDir opens the directory and calls Sync (fsync) to ensure directory entries
// and metadata are durably written to physical media.
func syncDir(dirPath string) (err error) {
	// #nosec G304 G703 -- Directory path is derived from clean data directory
	dir, openErr := os.Open(dirPath)
	if openErr != nil {
		return fmt.Errorf("failed to open directory %s for sync: %w", dirPath, openErr)
	}
	defer func() {
		if closeErr := dir.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("failed to close directory %s after sync: %w", dirPath, closeErr)
		}
	}()
	if syncErr := dir.Sync(); syncErr != nil {
		return fmt.Errorf("failed to sync directory %s: %w", dirPath, syncErr)
	}
	return nil
}

// readWinningKey reads the secret key after another process won the creation race.
// It retries briefly in case of filesystem metadata propagation delay.
func readWinningKey(cleanKeyPath string) (string, error) {
	var persistedKey string
	var readErr error
	for attempt := 0; attempt < 5; attempt++ {
		// #nosec G304 G703 -- Reading secret key from configured data directory is intended
		persistedData, err := os.ReadFile(cleanKeyPath)
		if err == nil {
			persistedKey = strings.TrimSpace(string(persistedData))
			if persistedKey != "" {
				// Durability barrier: ensure directory entry is durably flushed before returning key
				cleanDataDir := filepath.Dir(cleanKeyPath)
				if err := syncDirFunc(cleanDataDir); err != nil {
					return "", fmt.Errorf("failed to sync data directory %s: %w", cleanDataDir, err)
				}
				slog.Info("Loaded SECRET_KEY from persistent storage")
				return persistedKey, nil
			}
			readErr = fmt.Errorf("concurrently created secret key file %s is empty", cleanKeyPath)
		} else {
			readErr = err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return "", fmt.Errorf("failed to read concurrently created secret key file %s: %w", cleanKeyPath, readErr)
}

// ResolveSecretKey resolves or generates the application SECRET_KEY per specification:
// 1. SECRET_KEY env variable
// 2. <DATA_DIR>/.secret_key file
// 3. Generate 32 crypto random bytes -> 64-char hex string, save atomically with 0600 permissions.
func ResolveSecretKey(dataDir string) (string, error) {
	if envKey := strings.TrimSpace(os.Getenv("SECRET_KEY")); envKey != "" {
		slog.Info("Using SECRET_KEY from environment variable")
		return envKey, nil
	}

	secretKeyMu.Lock()
	defer secretKeyMu.Unlock()

	// Re-check environment variable under lock
	if envKey := strings.TrimSpace(os.Getenv("SECRET_KEY")); envKey != "" {
		slog.Info("Using SECRET_KEY from environment variable")
		return envKey, nil
	}

	cleanDataDir := filepath.Clean(dataDir)
	cleanKeyPath := filepath.Clean(filepath.Join(cleanDataDir, ".secret_key"))

	// Ensure directory exists
	// #nosec G703
	if err := os.MkdirAll(cleanDataDir, 0700); err != nil {
		return "", fmt.Errorf("failed to create data dir %s: %w", cleanDataDir, err)
	}

	// #nosec G304 G703 -- Reading secret key from configured data directory is intended
	data, err := os.ReadFile(cleanKeyPath)
	if err == nil {
		key := strings.TrimSpace(string(data))
		if key == "" {
			return "", fmt.Errorf("secret key file %s is empty", cleanKeyPath)
		}
		// Durability barrier: ensure directory entry is durably flushed before returning key
		if err := syncDirFunc(cleanDataDir); err != nil {
			return "", fmt.Errorf("failed to sync data directory %s: %w", cleanDataDir, err)
		}
		slog.Info("Loaded SECRET_KEY from persistent storage")
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("failed to read secret key file %s: %w", cleanKeyPath, err)
	}

	// First-boot key generation path: .secret_key did not pre-exist.
	// Any process on this path must guarantee durability of parentDir before publishing or returning the key.
	parentDir := filepath.Dir(cleanDataDir)
	if parentDir != cleanDataDir {
		if err := syncDirFunc(parentDir); err != nil {
			return "", fmt.Errorf("failed to sync parent directory %s: %w", parentDir, err)
		}
	}

	// Generate 32 bytes (64 hex characters)
	randomBytes := make([]byte, 32)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}
	newKey := hex.EncodeToString(randomBytes)

	// Persist key atomically to temporary file with strict 0600 permissions, then move into place.
	// #nosec G304 G703
	tmpFile, err := os.CreateTemp(cleanDataDir, ".secret_key.tmp.*")
	if err != nil {
		return "", fmt.Errorf("failed to create temporary secret key file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		// #nosec G703
		_ = os.Remove(tmpPath)
	}()

	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("failed to set permissions on secret key file: %w", err)
	}

	if _, err := tmpFile.WriteString(newKey + "\n"); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("failed to write secret key to temporary file: %w", err)
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("failed to sync secret key file: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("failed to close temporary secret key file: %w", err)
	}

	// Atomically place file into target destination with strict no-clobber semantics.
	// We try hard link first. Hard links are atomic and fail with ErrExist if cleanKeyPath exists.
	placed := false
	linkErr := linkFile(tmpPath, cleanKeyPath)
	if linkErr == nil {
		placed = true
		// Remove temporary link source
		// #nosec G703
		_ = os.Remove(tmpPath)
	} else if isErrExist(linkErr) {
		// Another process won the race and created the key concurrently.
		// #nosec G703
		_ = os.Remove(tmpPath)
		return readWinningKey(cleanKeyPath)
	} else {
		// Hard links failed (e.g. cross-device link, unsupported on filesystem).
		// Attempt atomic rename with strict no-replace semantics.
		renameErr := renameNoReplaceFunc(tmpPath, cleanKeyPath)
		if renameErr == nil {
			placed = true
		} else if isErrExist(renameErr) {
			// Another process won the race and created the key concurrently.
			// #nosec G703
			_ = os.Remove(tmpPath)
			return readWinningKey(cleanKeyPath)
		} else {
			// Neither hard link nor atomic no-replace is available or succeeded.
			// Fail closed rather than risking clobbering an existing key.
			// #nosec G703
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("failed to place secret key file %s without clobbering (link err: %v, rename err: %w)", cleanKeyPath, linkErr, renameErr)
		}
	}

	if placed {
		// Durability barrier: durably flush the data directory entry to media.
		if err := syncDirFunc(cleanDataDir); err != nil {
			return "", fmt.Errorf("failed to sync data directory %s: %w", cleanDataDir, err)
		}
		slog.Warn("Generated new SECRET_KEY on first boot. Set SECRET_KEY in production to avoid persistence issues.")
		return newKey, nil
	}

	return "", fmt.Errorf("unexpected state: failed to place secret key file %s", cleanKeyPath)
}

// Load initializes configuration from environment variables and local secrets.
func Load() (*Config, error) {
	return LoadConfig()
}

// LoadConfig initializes AppConfig per specification.
func LoadConfig() (*AppConfig, error) {
	paths := ResolvePaths()

	host := os.Getenv("HOST")
	if host == "" {
		host = "0.0.0.0"
	}

	port := 5000
	portStr := os.Getenv("PORT")
	if portStr == "" {
		portStr = os.Getenv("PANEL_PORT")
	}
	if portStr != "" {
		if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
			port = p
		}
	}

	trustedProxies, trustedCIDRs, trustedIPs := parseTrustedProxies(strings.TrimSpace(os.Getenv("TRUSTED_PROXIES")))

	logLevel := os.Getenv("LOG_LEVEL")
	if logLevel == "" {
		logLevel = "INFO"
	}

	// Dev-only opt-in to disable the Secure flag on session cookies. Any of
	// "1", "true", "TRUE", ... counts; only TLS-bearing production deployments
	// should ever leave this unset.
	cookieInsecure := false
	if raw := strings.TrimSpace(os.Getenv("COOKIE_INSECURE")); raw != "" {
		if parsed, err := strconv.ParseBool(raw); err == nil && parsed {
			cookieInsecure = true
		}
	}

	vpnEnabled := strings.EqualFold(os.Getenv("VPN_ENABLED"), "true") || os.Getenv("VPN_ENABLED") == "1"

	vpnListenPort := 51820
	if vpnPortStr := os.Getenv("VPN_LISTEN_PORT"); vpnPortStr != "" {
		if p, err := strconv.Atoi(vpnPortStr); err == nil && p > 0 && p <= 65535 {
			vpnListenPort = p
		}
	}

	vpnSubnet := os.Getenv("VPN_SUBNET")
	if vpnSubnet == "" {
		vpnSubnet = "10.100.0.0/16"
	}

	secretKey, err := ResolveSecretKey(paths.DataDir)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve secret key: %w", err)
	}

	sniCatalogUpstreamBase, err := sniCatalogUpstreamBaseFromEnv()
	if err != nil {
		return nil, err
	}

	return &Config{
		AppVersion:                AppVersion,
		AppCodename:               AppCodename,
		Paths:                     paths,
		Host:                      host,
		Port:                      port,
		DataDir:                   paths.DataDir,
		DBPath:                    paths.DBPath,
		SecretKey:                 secretKey,
		TrustedProxies:            trustedProxies,
		TrustedCIDRs:              trustedCIDRs,
		TrustedIPs:                trustedIPs,
		LogLevel:                  logLevel,
		CookieInsecure:            cookieInsecure,
		VPNEnabled:                vpnEnabled,
		VPNListenPort:             vpnListenPort,
		VPNSubnet:                 vpnSubnet,
		RealityScanDomains:        os.Getenv("REALITY_SCAN_DOMAINS"),
		RealityScanExcluded:       os.Getenv("REALITY_SCAN_EXCLUDED"),
		SNICatalogRefreshEnabled:  sniCatalogRefreshEnabledFromEnv(),
		SNICatalogUpstreamBaseURL: sniCatalogUpstreamBase,
	}, nil
}

// sniCatalogUpstreamBaseFromEnv reads SNI_CATALOG_UPSTREAM_BASE_URL, one
// absolute http(s) base that replaces the pinned public CrUX upstream bases.
// Empty keeps the public upstream. A value that cannot be used as a base URL is
// refused here: silently falling back to the public upstream would download
// from the network the operator (or the hosted E2E fixture) meant to avoid.
func sniCatalogUpstreamBaseFromEnv() (string, error) {
	raw := strings.TrimSpace(os.Getenv("SNI_CATALOG_UPSTREAM_BASE_URL"))
	if raw == "" {
		return "", nil
	}
	parsed, err := url.Parse(raw)
	if err != nil ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Host == "" ||
		parsed.User != nil ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" {
		return "", fmt.Errorf("SNI_CATALOG_UPSTREAM_BASE_URL must be an absolute http(s) base URL without credentials, query or fragment")
	}
	return strings.TrimRight(raw, "/"), nil
}

// sniCatalogRefreshEnabledFromEnv reads SNI_CATALOG_REFRESH_ENABLED. The CrUX
// catalog refresh source is enabled by default so automatic CrUX download works
// out of the box; an explicit false (or an unparseable value) keeps it off.
func sniCatalogRefreshEnabledFromEnv() bool {
	raw := strings.TrimSpace(os.Getenv("SNI_CATALOG_REFRESH_ENABLED"))
	if raw == "" {
		return true
	}
	parsed, err := strconv.ParseBool(raw)
	return err == nil && parsed
}

func parseTrustedProxies(rawProxies string) ([]string, []*net.IPNet, []net.IP) {
	if rawProxies == "" {
		return nil, nil, nil
	}
	var trustedProxies []string
	var trustedCIDRs []*net.IPNet
	var trustedIPs []net.IP
	for _, proxy := range strings.Split(rawProxies, ",") {
		trimmed := strings.TrimSpace(proxy)
		if trimmed == "" {
			continue
		}
		trustedProxies = append(trustedProxies, trimmed)
		if strings.Contains(trimmed, "/") {
			if _, ipNet, err := net.ParseCIDR(trimmed); err == nil {
				trustedCIDRs = append(trustedCIDRs, ipNet)
			}
		} else {
			if ip := net.ParseIP(trimmed); ip != nil {
				trustedIPs = append(trustedIPs, ip)
			}
		}
	}
	return trustedProxies, trustedCIDRs, trustedIPs
}

// LoadTranslations loads and caches all translation dictionaries from the embedded web FS.
func LoadTranslations() error {
	translationsMu.Lock()
	defer translationsMu.Unlock()

	subFS, err := web.GetTranslationsSubFS()
	if err != nil {
		return fmt.Errorf("failed to open embedded translations FS: %w", err)
	}

	entries, err := fs.ReadDir(subFS, ".")
	if err != nil {
		return fmt.Errorf("failed to read translations dir: %w", err)
	}

	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			lang := strings.TrimSuffix(entry.Name(), ".json")
			data, err := fs.ReadFile(subFS, entry.Name())
			if err != nil {
				return fmt.Errorf("failed to read translation file %s: %w", entry.Name(), err)
			}

			var dict map[string]string
			if err := json.Unmarshal(data, &dict); err != nil {
				return fmt.Errorf("failed to parse translation json %s: %w", entry.Name(), err)
			}

			translations[lang] = dict
		}
	}

	return nil
}

// T translates a key for the given language with fallback to English, then raw key.
func T(lang, key string) string {
	translationsMu.RLock()
	defer translationsMu.RUnlock()

	if dict, ok := translations[lang]; ok {
		if val, exists := dict[key]; exists && val != "" {
			return val
		}
	}

	// Fallback to English
	if dict, ok := translations["en"]; ok {
		if val, exists := dict[key]; exists && val != "" {
			return val
		}
	}

	return key
}

// Translate is an alias for T.
func Translate(lang, key string) string {
	return T(lang, key)
}

// GetTranslations returns a copy of all loaded translations.
func GetTranslations() map[string]map[string]string {
	translationsMu.RLock()
	defer translationsMu.RUnlock()

	res := make(map[string]map[string]string, len(translations))
	for lang, dict := range translations {
		dictCopy := make(map[string]string, len(dict))
		for k, v := range dict {
			dictCopy[k] = v
		}
		res[lang] = dictCopy
	}
	return res
}

// IsValidLanguage checks if the language code is supported.
func IsValidLanguage(lang string) bool {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "en", "ru", "fr", "zh", "fa":
		return true
	default:
		return false
	}
}
