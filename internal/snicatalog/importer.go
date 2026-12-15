// Package snicatalog fetches, validates and parses the public CrUX country top
// lists published by the InternetHealthReport/crux-top-lists-country cache.
//
// The upstream repository declares no license; the README states the files are
// a cache of Google's public Chrome UX Report (CrUX) data, which Google
// licenses under CC BY 4.0 regardless of how it is obtained. Because the
// cache's own reuse terms are not established, the refresh stays disabled by
// default until the owner enables it explicitly (see the handler's
// SNI_CATALOG_REFRESH_ENABLED switch): no fetch and no write happens while it
// is off. No snapshot is bundled with this repository: data is fetched at run
// time, only when an administrator asks for a refresh on an enabled source,
// and every response carries attribution.
//
// Real country files contain ordinary http:// origins as well as eligible one
// https origin per host. A structurally valid row whose origin is not a bare
// https DNS hostname is skipped: it is never stored and never rewritten as
// https, and the rest of the file still imports. Structural damage, invalid
// buckets, byte and row caps, duplicates among accepted origins and a snapshot
// with no eligible origin still fail the whole refresh.
//
// The importer is read-only: it never probes origins, never treats an imported
// origin as an authorized deployment target, and has no scheduler of its own.
package snicatalog

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	// DefaultRawBaseURL is the raw-file base for the pinned upstream branch.
	// The layout is data/country/<cc>/<yyyymm>.csv.gz.
	DefaultRawBaseURL = "https://raw.githubusercontent.com/InternetHealthReport/crux-top-lists-country/main"
	// DefaultContentsBaseURL lists one country directory so the latest
	// snapshot can be selected without cloning the repository.
	DefaultContentsBaseURL = "https://api.github.com/repos/InternetHealthReport/crux-top-lists-country/contents"

	// DefaultMaxDownloadBytes bounds the compressed download. The largest
	// published country file observed is under 9 MiB.
	DefaultMaxDownloadBytes = 16 << 20
	// DefaultMaxUncompressedBytes bounds the decompressed CSV. A full
	// one-million-row country list is under 64 MiB.
	DefaultMaxUncompressedBytes = 64 << 20
	// DefaultMaxRows bounds the parsed origins in one snapshot.
	DefaultMaxRows = 1_500_000
	// DefaultMaxDirectoryBytes bounds the snapshot directory listing JSON.
	DefaultMaxDirectoryBytes = 1 << 20

	// Attribution and CountryNote are returned with catalog responses so an
	// operator always sees the source and the fact the country field does not
	// mean.
	Attribution = "Source: Google Chrome UX Report (CrUX) country top lists, cached by InternetHealthReport/crux-top-lists-country. Data is fetched at runtime and is not bundled with Nexus."
	CountryNote = "country is the CrUX country list an origin was imported from, not the origin's hosting location."
)

// popularityBuckets is the complete vocabulary of numeric popularity buckets
// published in the supported CrUX country lists. The November 2026 RU, US and
// DE files each contain exactly these seven values, matching Chrome's CrUX
// popularity methodology. It is the single definition parsePopularityBucket
// admits and BucketNote renders, so the documented values and the admitted
// values cannot drift apart.
var popularityBuckets = []int{1000, 5000, 10000, 50000, 100000, 500000, 1000000}

// BucketNote is returned with catalog responses so an operator sees that the
// numeric field is a popularity bucket, not an exact rank.
var BucketNote = "popularity_bucket is a CrUX popularity bucket (" + popularityBucketList() + "), not an exact rank."

func popularityBucketList() string {
	values := make([]string, len(popularityBuckets))
	for i, bucket := range popularityBuckets {
		values[i] = strconv.Itoa(bucket)
	}
	return strings.Join(values, ", ")
}

// Validation and fetch failures the HTTP layer maps to specific answers.
var (
	ErrInvalidCountry    = errors.New("invalid country code")
	ErrInvalidSnapshot   = errors.New("invalid snapshot")
	ErrStaleSnapshot     = errors.New("stale snapshot")
	ErrMalformedSnapshot = errors.New("malformed snapshot")
)

// Importer downloads and parses one CrUX country snapshot. The default values
// set by NewImporter are the production bounds; tests point the URL bases at a
// local fixture server.
type Importer struct {
	Client               *http.Client
	RawBaseURL           string
	ContentsBaseURL      string
	MaxDownloadBytes     int64
	MaxUncompressedBytes int64
	MaxRows              int
	MaxDirectoryBytes    int64
	Now                  func() time.Time
}

// NewImporter returns an importer configured for the public upstream.
func NewImporter() *Importer {
	return &Importer{
		Client:               &http.Client{Timeout: 60 * time.Second, CheckRedirect: refuseRedirect},
		RawBaseURL:           DefaultRawBaseURL,
		ContentsBaseURL:      DefaultContentsBaseURL,
		MaxDownloadBytes:     DefaultMaxDownloadBytes,
		MaxUncompressedBytes: DefaultMaxUncompressedBytes,
		MaxRows:              DefaultMaxRows,
		MaxDirectoryBytes:    DefaultMaxDirectoryBytes,
		Now:                  time.Now,
	}
}

// Result is one complete, validated snapshot ready to be stored. Skipped is
// the number of structurally valid rows whose origin is not eligible for the
// catalog (for example ordinary http origins); those rows are never stored.
type Result struct {
	Snapshot models.SNICatalogSnapshot
	Entries  []models.SNICatalogEntry
	Skipped  int
}

// ValidCountry reports whether country is a lowercase ISO-3166-1 alpha-2 code,
// which is the upstream directory name shape.
func ValidCountry(country string) bool {
	if len(country) != 2 {
		return false
	}
	return country[0] >= 'a' && country[0] <= 'z' && country[1] >= 'a' && country[1] <= 'z'
}

// ValidSnapshot reports whether snapshot is a YYYYMM month.
func ValidSnapshot(snapshot string) bool {
	if len(snapshot) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if snapshot[i] < '0' || snapshot[i] > '9' {
			return false
		}
	}
	month, err := strconv.Atoi(snapshot[4:])
	return err == nil && month >= 1 && month <= 12
}

// SnapshotStale reports whether a monthly snapshot is too old to be treated as
// current. CrUX releases month M data on the second Tuesday of M+1, so the
// newest possible snapshot at any date in month M+1 is M. A snapshot becomes
// stale from the 15th of month M+2, after the latest possible release of M+1.
func SnapshotStale(snapshot string, now time.Time) bool {
	if !ValidSnapshot(snapshot) {
		return true
	}
	year, _ := strconv.Atoi(snapshot[:4])
	month, _ := strconv.Atoi(snapshot[4:])
	staleFrom := time.Date(year, time.Month(month+2), 15, 0, 0, 0, 0, time.UTC)
	return !now.UTC().Before(staleFrom)
}

// errRedirectRefused reports an upstream response that would move the download
// off the documented endpoint. The importer refuses to follow it, so the
// recorded source URL always names the URL whose bytes were parsed.
var errRedirectRefused = errors.New("upstream redirect refused")

// refuseRedirect refuses every upstream redirect: the documented endpoints are
// fixed URLs, and following a redirect would silently change the source that
// provenance names.
func refuseRedirect(req *http.Request, via []*http.Request) error {
	return fmt.Errorf("%w: %s redirects to %s", errRedirectRefused, via[0].URL.Redacted(), req.URL.Redacted())
}

func (im *Importer) httpClient() *http.Client {
	base := im.Client
	if base == nil {
		base = &http.Client{Timeout: 60 * time.Second}
	}
	if base.CheckRedirect != nil {
		return base
	}
	// Keep the caller's transport, jar and timeout, but never inherit the
	// default redirect-following behavior: a redirect would change the source.
	return &http.Client{
		Transport:     base.Transport,
		CheckRedirect: refuseRedirect,
		Jar:           base.Jar,
		Timeout:       base.Timeout,
	}
}

func (im *Importer) now() time.Time {
	if im.Now != nil {
		return im.Now()
	}
	return time.Now()
}

func (im *Importer) rawBase() string {
	if im.RawBaseURL != "" {
		return strings.TrimRight(im.RawBaseURL, "/")
	}
	return DefaultRawBaseURL
}

func (im *Importer) contentsBase() string {
	if im.ContentsBaseURL != "" {
		return strings.TrimRight(im.ContentsBaseURL, "/")
	}
	return DefaultContentsBaseURL
}

func (im *Importer) maxDownload() int64 {
	if im.MaxDownloadBytes > 0 {
		return im.MaxDownloadBytes
	}
	return DefaultMaxDownloadBytes
}

func (im *Importer) maxUncompressed() int64 {
	if im.MaxUncompressedBytes > 0 {
		return im.MaxUncompressedBytes
	}
	return DefaultMaxUncompressedBytes
}

func (im *Importer) maxRows() int {
	if im.MaxRows > 0 {
		return im.MaxRows
	}
	return DefaultMaxRows
}

func (im *Importer) maxDirectory() int64 {
	if im.MaxDirectoryBytes > 0 {
		return im.MaxDirectoryBytes
	}
	return DefaultMaxDirectoryBytes
}

// Refresh downloads, validates and parses one country snapshot. An empty
// snapshot selects the latest monthly file listed in the upstream country
// directory. Structurally valid rows whose origin is not an eligible bare
// https hostname are skipped and counted, never stored. Nothing is written by
// this package: callers persist the returned result atomically or leave the
// previous snapshot untouched.
func (im *Importer) Refresh(ctx context.Context, country, snapshot string) (*Result, error) {
	if !ValidCountry(country) {
		return nil, fmt.Errorf("%w: %q is not a lowercase two-letter country code", ErrInvalidCountry, country)
	}
	now := im.now().UTC()
	if snapshot == "" {
		latest, err := im.latestSnapshot(ctx, country)
		if err != nil {
			return nil, err
		}
		snapshot = latest
	}
	if !ValidSnapshot(snapshot) {
		return nil, fmt.Errorf("%w: %q is not a YYYYMM month", ErrInvalidSnapshot, snapshot)
	}
	if snapshot > now.Format("200601") {
		return nil, fmt.Errorf("%w: %s is later than the current month", ErrInvalidSnapshot, snapshot)
	}
	if SnapshotStale(snapshot, now) {
		return nil, fmt.Errorf("%w: snapshot %s is older than the freshness window", ErrStaleSnapshot, snapshot)
	}

	sourceURL := im.rawBase() + "/data/country/" + country + "/" + snapshot + ".csv.gz"
	compressed, err := im.getBounded(ctx, sourceURL, im.maxDownload(), "snapshot download")
	if err != nil {
		return nil, err
	}
	entries, skipped, err := im.parseCompressedSnapshot(compressed, country, snapshot, sourceURL, now)
	if err != nil {
		return nil, err
	}
	return &Result{
		Snapshot: models.SNICatalogSnapshot{
			Country:    country,
			Snapshot:   snapshot,
			SourceURL:  sourceURL,
			ImportedAt: now,
			EntryCount: len(entries),
		},
		Entries: entries,
		Skipped: skipped,
	}, nil
}

// parseCompressedSnapshot decompresses the bounded download, enforces the
// decompressed-byte cap and parses the CSV rows.
func (im *Importer) parseCompressedSnapshot(compressed []byte, country, snapshot, sourceURL string, importedAt time.Time) ([]models.SNICatalogEntry, int, error) {
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: decompress snapshot: %v", ErrMalformedSnapshot, err)
	}
	defer func() { _ = gz.Close() }()
	raw, err := io.ReadAll(io.LimitReader(gz, im.maxUncompressed()+1))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: decompress snapshot: %v", ErrMalformedSnapshot, err)
	}
	if int64(len(raw)) > im.maxUncompressed() {
		return nil, 0, fmt.Errorf("%w: decompressed snapshot exceeds size cap (%d bytes)", ErrMalformedSnapshot, im.maxUncompressed())
	}
	return parseSnapshotCSV(bytes.NewReader(raw), country, snapshot, sourceURL, importedAt, im.maxRows())
}

// latestSnapshot lists one country directory through the public GitHub
// contents endpoint and returns the newest YYYYMM.csv.gz snapshot name.
func (im *Importer) latestSnapshot(ctx context.Context, country string) (string, error) {
	directoryURL := im.contentsBase() + "/data/country/" + country + "?ref=main"
	body, err := im.getBounded(ctx, directoryURL, im.maxDirectory(), "snapshot directory")
	if err != nil {
		return "", err
	}
	var listing []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &listing); err != nil {
		return "", fmt.Errorf("%w: snapshot directory is not a JSON listing: %v", ErrMalformedSnapshot, err)
	}
	if listing == nil {
		return "", fmt.Errorf("%w: snapshot directory listing is null", ErrMalformedSnapshot)
	}
	latest := ""
	for _, entry := range listing {
		candidate, isSnapshot, err := snapshotFileMonth(entry.Name)
		if err != nil {
			return "", err
		}
		if isSnapshot && candidate > latest {
			latest = candidate
		}
	}
	if latest == "" {
		return "", fmt.Errorf("%w: no snapshot files listed for country %s", ErrMalformedSnapshot, country)
	}
	return latest, nil
}

// snapshotFileMonth classifies one directory entry: a YYYYMM.csv.gz file yields
// its month, any other file is ignored, and a missing name or a .csv.gz name
// with an invalid month is a malformed listing.
func snapshotFileMonth(rawName string) (string, bool, error) {
	name := strings.TrimSpace(rawName)
	if name == "" {
		return "", false, fmt.Errorf("%w: snapshot directory entry has no name", ErrMalformedSnapshot)
	}
	if !strings.HasSuffix(name, ".csv.gz") {
		return "", false, nil
	}
	candidate := strings.TrimSuffix(name, ".csv.gz")
	if !ValidSnapshot(candidate) {
		return "", false, fmt.Errorf("%w: unexpected snapshot file %q", ErrMalformedSnapshot, name)
	}
	return candidate, true, nil
}

// getBounded performs one GET with a hard response-size cap and requires HTTP
// 200. It does not follow a response body larger than limit.
func (im *Importer) getBounded(ctx context.Context, rawURL string, limit int64, what string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("request %s: %w", what, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json, */*")
	resp, err := im.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", what, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("fetch %s: unexpected HTTP status %d", what, resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("%w: %s exceeds size cap (%d > %d bytes)", ErrMalformedSnapshot, what, resp.ContentLength, limit)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", what, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w: %s exceeds size cap (%d bytes)", ErrMalformedSnapshot, what, limit)
	}
	return body, nil
}

// snapshotRows accumulates one snapshot's accepted entries while parsing, so a
// single row's disposition (skipped, duplicate or accepted) lives in one place.
type snapshotRows struct {
	country, snapshot, sourceURL string
	importedAt                   time.Time
	entries                      []models.SNICatalogEntry
	firstSeen                    map[string]int
	skipped                      int
}

// add classifies one CSV row. An ineligible row is counted and dropped; an
// eligible row is refused as a duplicate if its hostname was already accepted,
// otherwise it is appended. Only parseSnapshotRow's structural errors escape.
func (s *snapshotRows) add(record []string, line int) error {
	entry, eligible, err := parseSnapshotRow(record, line, s.country, s.snapshot, s.sourceURL, s.importedAt)
	if err != nil {
		return err
	}
	if !eligible {
		s.skipped++
		return nil
	}
	if firstLine, dup := s.firstSeen[entry.Hostname]; dup {
		return fmt.Errorf("%w: line %d: duplicate origin %s (first seen on line %d)", ErrMalformedSnapshot, line, entry.Hostname, firstLine)
	}
	s.firstSeen[entry.Hostname] = line
	s.entries = append(s.entries, entry)
	return nil
}

// parseSnapshotCSV parses the documented origin,rank CSV. It fails the whole
// snapshot on a missing or wrong header, structurally malformed rows, an
// unsupported bucket, duplicates among accepted origins, and an empty or
// oversized list. A structurally valid row whose origin is not an eligible
// bare https hostname (an ordinary http origin, credentials, an explicit port,
// a path, query, fragment, IP literal or invalid hostname) is skipped: it is
// never stored and never rewritten, and the snapshot still imports. The bucket
// is stored as its bucket value, never as a rank. The row cap counts every
// data row read, skipped rows included.
func parseSnapshotCSV(r io.Reader, country, snapshot, sourceURL string, importedAt time.Time, maxRows int) ([]models.SNICatalogEntry, int, error) {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = 2
	if err := readSnapshotHeader(reader); err != nil {
		return nil, 0, err
	}

	rows := &snapshotRows{
		country:    country,
		snapshot:   snapshot,
		sourceURL:  sourceURL,
		importedAt: importedAt,
		entries:    make([]models.SNICatalogEntry, 0, 1024),
		firstSeen:  make(map[string]int),
	}
	parsedRows := 0
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %v", ErrMalformedSnapshot, err)
		}
		line, _ := reader.FieldPos(0)
		if parsedRows >= maxRows {
			return nil, 0, fmt.Errorf("%w: row limit %d exceeded", ErrMalformedSnapshot, maxRows)
		}
		parsedRows++
		if err := rows.add(record, line); err != nil {
			return nil, 0, err
		}
	}
	if len(rows.entries) == 0 {
		return nil, rows.skipped, fmt.Errorf("%w: snapshot contains no eligible https origins (%d row(s) skipped)", ErrMalformedSnapshot, rows.skipped)
	}
	return rows.entries, rows.skipped, nil
}

func readSnapshotHeader(reader *csv.Reader) error {
	header, err := reader.Read()
	if err != nil {
		return fmt.Errorf("%w: read header: %v", ErrMalformedSnapshot, err)
	}
	if !validSnapshotHeader(header) {
		return fmt.Errorf("%w: unexpected header %q,%q", ErrMalformedSnapshot, strings.TrimPrefix(header[0], "\ufeff"), header[1])
	}
	return nil
}

func validSnapshotHeader(header []string) bool {
	if len(header) != 2 {
		return false
	}
	return strings.TrimPrefix(header[0], "\ufeff") == "origin" && header[1] == "rank"
}

// parseSnapshotRow validates one CSV row. A well-formed row is either eligible
// (its origin is a bare https hostname) or ineligible (out of catalog scope,
// skipped by the caller without storing or rewriting it). Only a structurally
// bad row — an empty or non-URL origin, or a bucket outside the published CrUX
// values — returns an error.
func parseSnapshotRow(record []string, line int, country, snapshot, sourceURL string, importedAt time.Time) (models.SNICatalogEntry, bool, error) {
	hostname, eligible, err := classifyOrigin(strings.TrimSpace(record[0]))
	if err != nil {
		return models.SNICatalogEntry{}, false, fmt.Errorf("%w: line %d: %v", ErrMalformedSnapshot, line, err)
	}
	bucket, err := parsePopularityBucket(strings.TrimSpace(record[1]))
	if err != nil {
		return models.SNICatalogEntry{}, false, fmt.Errorf("%w: line %d: %v", ErrMalformedSnapshot, line, err)
	}
	if !eligible {
		return models.SNICatalogEntry{}, false, nil
	}
	return models.SNICatalogEntry{
		Country:          country,
		Origin:           models.SNICatalogOriginForHostname(hostname),
		Hostname:         hostname,
		PopularityBucket: bucket,
		Snapshot:         snapshot,
		SourceURL:        sourceURL,
		ImportedAt:       importedAt,
	}, true, nil
}

// classifyOrigin validates one upstream origin and reports whether it is
// eligible for the catalog. A bare https origin with a valid DNS hostname is
// eligible and yields its lowercase hostname. A well-formed absolute URL that
// is out of scope — an ordinary http (or other scheme) origin, embedded
// credentials, any explicit port, a path, query or fragment, an IP literal or
// an invalid hostname — is reported ineligible so the row can be skipped
// without being stored or rewritten as https; real country files contain
// thousands of ordinary http origins. A value that is not an absolute URL at
// all is malformed and fails the snapshot.
func classifyOrigin(raw string) (hostname string, eligible bool, err error) {
	if raw == "" {
		return "", false, errors.New("empty origin")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false, fmt.Errorf("invalid origin %q", raw)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", false, fmt.Errorf("origin is not an absolute URL: %q", raw)
	}
	if u.Scheme != "https" || u.User != nil {
		return "", false, nil
	}
	hostname = strings.ToLower(u.Hostname())
	if validateHostname(hostname) != nil {
		return "", false, nil
	}
	if strings.ToLower(raw) != models.SNICatalogOriginForHostname(hostname) {
		return "", false, nil
	}
	return hostname, true, nil
}

var hostnamePattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validateHostname(hostname string) error {
	if hostname == "" {
		return errors.New("empty hostname")
	}
	if len(hostname) > 253 {
		return errors.New("hostname exceeds 253 characters")
	}
	if net.ParseIP(hostname) != nil {
		return errors.New("IP literals are not hostnames")
	}
	if !hostnamePattern.MatchString(hostname) {
		return errors.New("hostname is not a valid dotted DNS name")
	}
	return nil
}

func parsePopularityBucket(raw string) (int, error) {
	if raw == "" {
		return 0, errors.New("empty popularity bucket")
	}
	bucket, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid popularity bucket %q", raw)
	}
	for _, published := range popularityBuckets {
		if bucket == published {
			return bucket, nil
		}
	}
	return 0, fmt.Errorf("unsupported popularity bucket %q", raw)
}
