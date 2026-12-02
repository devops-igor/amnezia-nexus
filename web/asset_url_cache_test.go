package web

// The identity cache holds the one thing static serving needs from it: the digest
// of an embedded asset must be computed once per path and reused, because StaticFS
// cannot change while the process runs and every render would otherwise hash the
// whole stylesheet and script set again.
//
// Three checks, because each catches what the others cannot:
//
//   - the entry appears on first use and is what later calls return, proved by
//     replacing the stored value with a sentinel: a call that recomputed the
//     digest would return the real one and fail here;
//   - concurrent first use agrees on one value, under -race;
//   - a fixture root does not read or write the embedded cache, which is what
//     lets the byte-change tests vary an asset's bytes at all.

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

// forgetCachedVersion drops one path from the cache and restores the previous
// entry afterwards, so a check can start from a cold cache without leaving the
// rest of the package with a sentinel value.
func forgetCachedVersion(t *testing.T, name string) {
	t.Helper()
	previous, had := assetVersionCache.Load(name)
	assetVersionCache.Delete(name)
	t.Cleanup(func() {
		if had {
			assetVersionCache.Store(name, previous)
			return
		}
		assetVersionCache.Delete(name)
	})
}

// shippedDigestOf is the reference computation: the SHA-256 of the bytes the
// binary embeds. It is computed here rather than read from the helper, so a
// helper that returned a constant could not satisfy it.
func shippedDigestOf(t *testing.T, name string) string {
	t.Helper()
	body, err := StaticFS.ReadFile(name)
	if err != nil {
		t.Fatalf("read the embedded asset %s: %v", name, err)
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func TestAssetURLComputesTheDigestOnceAndReusesIt(t *testing.T) {
	const path = "/static/css/tokens.css"
	const name = "static/css/tokens.css"
	forgetCachedVersion(t, name)

	url, err := AssetURL(path)
	if err != nil {
		t.Fatalf("AssetURL(%s): %v", path, err)
	}
	digest := shippedDigestOf(t, name)
	if want := path + "?v=" + digest; url != want {
		t.Fatalf("AssetURL(%s) = %q, want %q (the digest of the embedded bytes)", path, url, want)
	}

	cached, ok := assetVersionCache.Load(name)
	if !ok {
		t.Fatalf("AssetURL(%s) did not record the identity of %s, so every render recomputes it", path, name)
	}
	if got, _ := cached.(string); got != digest {
		t.Fatalf("the cache holds %q for %s, want the digest %q", got, name, digest)
	}

	// A call that consults the cache returns whatever it holds. Replacing the
	// entry with a sentinel is what distinguishes a cached value from a digest
	// recomputed on every call: a recomputation would return the real digest.
	const sentinel = "sentinel-not-a-digest"
	assetVersionCache.Store(name, sentinel)
	again, err := AssetURL(path)
	if err != nil {
		t.Fatalf("AssetURL(%s) with a populated cache: %v", path, err)
	}
	if want := path + "?v=" + sentinel; again != want {
		t.Fatalf("AssetURL(%s) = %q with the cache populated by %q, want %q; the digest is not "+
			"being reused", path, again, sentinel, want)
	}
}

func TestAssetURLConcurrentFirstUseAgreesOnOneDigest(t *testing.T) {
	const path = "/static/js/api.js"
	const name = "static/js/api.js"
	forgetCachedVersion(t, name)

	want, err := AssetURLFor(StaticFS, path)
	if err != nil {
		t.Fatalf("AssetURLFor(%s): %v", path, err)
	}

	const callers = 8
	results := make([]string, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = AssetURL(path)
		}(i)
	}
	wg.Wait()

	for i, got := range results {
		if errs[i] != nil {
			t.Fatalf("caller %d: AssetURL(%s): %v", i, path, errs[i])
		}
		if got != want {
			t.Fatalf("caller %d read %q while the shipped bytes give %q", i, got, want)
		}
	}
	cached, ok := assetVersionCache.Load(name)
	if !ok {
		t.Fatalf("concurrent first use left no cache entry for %s", name)
	}
	if got, _ := cached.(string); got != strings.TrimPrefix(want, path+"?v=") {
		t.Fatalf("the cache holds %q for %s, want %q", got, name, strings.TrimPrefix(want, path+"?v="))
	}
}

func TestAssetURLForDoesNotTouchTheEmbeddedCache(t *testing.T) {
	const name = "static/css/tables.css"
	const path = "/" + name
	forgetCachedVersion(t, name)

	root := fstest.MapFS{name: &fstest.MapFile{Data: []byte(".fixture{color:red}\n")}}
	url, err := AssetURLFor(root, path)
	if err != nil {
		t.Fatalf("AssetURLFor(fixture, %s): %v", path, err)
	}
	sum := sha256.Sum256([]byte(".fixture{color:red}\n"))
	if want := path + "?v=" + hex.EncodeToString(sum[:]); url != want {
		t.Fatalf("AssetURLFor(fixture, %s) = %q, want %q (the fixture's bytes)", path, url, want)
	}
	if _, ok := assetVersionCache.Load(name); ok {
		t.Fatalf("a fixture root populated the embedded cache for %s; a byte-change check would "+
			"then read the wrong bytes", name)
	}

	// The shipped URL is a different asset and must stay one.
	shipped, err := AssetURL(path)
	if err != nil {
		t.Fatalf("AssetURL(%s): %v", path, err)
	}
	if shipped == url {
		t.Fatalf("the fixture bytes and the embedded bytes produced the same URL %q", url)
	}
}

func TestAssetURLCachesNoFailure(t *testing.T) {
	const path = "/static/js/absent-for-cache-test.js"
	const name = "static/js/absent-for-cache-test.js"
	forgetCachedVersion(t, name)

	if _, err := AssetURL(path); err == nil {
		t.Fatalf("AssetURL(%s) of an asset this build does not ship returned no error", path)
	}
	if _, ok := assetVersionCache.Load(name); ok {
		t.Fatalf("the failed lookup for %s was cached; a later asset under that name would be "+
			"served under a stale answer", name)
	}
}
