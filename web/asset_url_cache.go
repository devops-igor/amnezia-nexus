package web

// Cache of the content identity of each embedded asset.
//
// The identity of an asset is the digest of the bytes compiled into this binary,
// and StaticFS cannot change while the process runs. Computing that digest for
// every template render would hash the whole stylesheet and script set several
// times per page, so each path is hashed once and reused afterwards. The cache is
// filled by the same AssetVersion call the other consumers use, so it holds no
// second derivation that could disagree with them.

import "sync"

// assetVersionCache maps an asset name ("static/css/tokens.css") to the digest of
// the bytes StaticFS embeds at that name. A sync.Map suits it: entries are written
// once per path and read on every render, and there is nothing to invalidate
// because the embedded filesystem is immutable for the process lifetime.
var assetVersionCache sync.Map

// cachedAssetVersion returns the digest of the bytes StaticFS embeds at name,
// computing it on first use and reusing it afterwards. An unreadable name is not
// cached: the error may be a typo that a later edit corrects, and a cached failure
// would outlive it.
//
// Only the embedded filesystem is cached. AssetURLFor serves fixtures whose bytes
// change between calls, and a cache there would answer about bytes that are gone.
func cachedAssetVersion(name string) (string, error) {
	if cached, ok := assetVersionCache.Load(name); ok {
		version, _ := cached.(string)
		return version, nil
	}
	version, err := AssetVersion(StaticFS, name)
	if err != nil {
		return "", err
	}
	stored, _ := assetVersionCache.LoadOrStore(name, version)
	version, _ = stored.(string)
	return version, nil
}
