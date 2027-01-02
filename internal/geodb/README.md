# Embedded IPv4 ASN and country table

`ip2asn.bin.gz` is a gzip-compressed sequence of 14-byte big-endian records:

| Offset | Size | Field |
|--------|------|-------|
| 0 | 4 | first IPv4 address (`uint32`) |
| 4 | 4 | last IPv4 address (`uint32`) |
| 8 | 4 | origin ASN (`uint32`) |
| 12 | 2 | ISO 3166-1 alpha-2 country code, ASCII (`--` when unassigned) |

Records are sorted by first address and do not overlap. `LoadGeoDBGz` decodes
the table into the in-memory slice and `Lookup` binary-searches it. The asset is
embedded into the binary with `//go:embed` and is the only GeoDB data source
used in production.

The asset is regenerated from the current iptoasn IPv4 TSV snapshot
(`https://iptoasn.com/data/ip2asn-v4.tsv.gz`, Public Domain PDDL v1.0) with a
checked-in geofeed corrections overlay by `scripts/refresh_geodb.py`. The
monthly `.github/workflows/geodb-freshness.yml` workflow runs
`scripts/check_geodb_freshness.py`, which compares the embedded asset with the
current upstream snapshot and overlay and opens a GitHub issue alert with the
refresh steps when the snapshot is stale or upstream differs. The current
snapshot, overlay, fetch date, record count and hashes are recorded in the
refresh section below and in `ip2asn.meta.json`. Earlier records were applied
narrowly to the baseline and are kept below as history.

## 2026-12-21 — country split for 45.157.116.0/22 (AS35661)

The baseline table contained one record:

```
45.157.116.0 - 45.157.119.255  AS35661  FR
```

Public registration data assigns the two /23 halves of that /22 to different
countries:

- RIPE `inetnum` `45.157.116.0/23`: `netname` `DE-VIRTUASYS-FRA01`, `descr`
  `VIRTUASYS FRANKFURT (FRA01DE)`, `country` `DE`.
- RIPE `inetnum` `45.157.118.0/23`: `netname` `NL-VIRTUASYS-AMS01`, `descr`
  `VIRTUASYS AMSTERDAM (AMS01NL)`, `country` `NL`.
- Both `inetnum` objects list the operator geofeed
  `https://geoloc.vsys.network/geofeed.csv`, which contains
  `45.157.116.0/23,DE,DE-HE,Frankfurt,60313` and
  `45.157.118.0/23,NL,NL-NH,Amsterdam,1012`.
- Both prefixes are originated by AS35661 (`VIRTUASYS-EU`, `VIRTUA SYSTEMS
  SAS`); the covering route object is `45.157.116.0/22`.

Sources consulted 2026-12-21 UTC: the RIPE whois records above via
`https://stat.ripe.net/data/whois/data.json?resource=45.157.116.0` and
`...?resource=45.157.118.0`, the prefix origins via
`https://stat.ripe.net/data/prefix-overview/data.json?resource=45.157.116.0/23`
and `...?resource=45.157.118.0/23`, and the operator geofeed.

The single record at 0-based index 45797 in the decompressed table was replaced
by two records that cover exactly the same addresses:

| First address | Last address | ASN | Country | Record bytes (hex) |
|---------------|--------------|-----|---------|--------------------|
| 45.157.116.0 | 45.157.119.255 | 35661 | FR (removed) | `2d9d74002d9d77ff00008b4d4652` |
| 45.157.116.0 | 45.157.117.255 | 35661 | DE | `2d9d74002d9d75ff00008b4d4445` |
| 45.157.118.0 | 45.157.119.255 | 35661 | NL | `2d9d76002d9d77ff00008b4d4e4c` |

Every other record is byte-identical to the baseline, the table stays sorted and
non-overlapping, and the union of covered IPv4 addresses is unchanged.

Encoding: the corrected decompressed table was encoded with
`gzip.compress(raw, compresslevel=9, mtime=0)`. The same encoding reproduces the
baseline asset byte-for-byte from its decompressed bytes, so the re-encode adds
no unrelated compression drift.

| Asset | SHA-256 | Size (bytes) | Records | Decompressed (bytes) |
|-------|---------|--------------|---------|----------------------|
| Baseline | `63d5383c1c859467850a9834a04c0e3a3e2b8e6bac104205dafca2928d837763` | 2969567 | 405551 | 5677714 |
| Corrected | `d50d35f222cc8c5ac2cea7ca250d6b26ebe6b3aa3ee87cd119908d97d435ad7c` | 2969571 | 405552 | 5677728 |

`internal/geodb/geodb_test.go` pins the split boundaries, the corrected country
for 45.157.116.240, and the unchanged neighbouring records.

## 2027-01-02 — country correction for 45.88.200.0-45.88.202.255 (AS56655)

The baseline table contained one record whose country was unassigned:

```
45.88.200.0 - 45.88.202.255  AS56655  --
```

Public registration and operator data for the covered prefixes:

- RIPE `inetnum` `45.88.201.0/24` (`netname` `GIGAHOST-NET`) lists
  `country` `NL` and `geofeed`
  `https://as56655.net/geofeed.csv`.
- The operator geofeed `https://as56655.net/geofeed.csv` lists
  `45.88.200.0/24`, `45.88.201.0/24`, `45.88.202.0/24` and `45.88.203.0/24`
  as `NO` (`NO-38`, Sandefjord, `3241`).
- RIPE `prefix-overview` reports `45.88.200.0/24`, `45.88.201.0/24` and
  `45.88.202.0/24` announced by AS56655 (`GIGAHOST Gigahost AS`);
  `45.88.203.0/24` is not announced and is not covered by any table record.

The RIPE `inetnum` `country` attribute (`NL`) and the operator geofeed (`NO`)
disagree. The geofeed is the operator's physical-location statement for the
same prefixes and is what the #1151 correction used, so the record takes `NO`.

Sources consulted 2027-01-01 UTC: the RIPE whois record via
`https://stat.ripe.net/data/whois/data.json?resource=45.88.201.238`, the
prefix origins via
`https://stat.ripe.net/data/prefix-overview/data.json?resource=45.88.200.0/24`,
`...?resource=45.88.201.0/24`, `...?resource=45.88.202.0/24` and
`...?resource=45.88.203.0/24`, and the operator geofeed.

The single record at 0-based index 41330 in the decompressed table changed only
its country field:

| First address | Last address | ASN | Country | Record bytes (hex) |
|---------------|--------------|-----|---------|--------------------|
| 45.88.200.0 | 45.88.202.255 | 56655 | `--` (removed) | `2d58c8002d58caff0000dd4f2d2d` |
| 45.88.200.0 | 45.88.202.255 | 56655 | NO | `2d58c8002d58caff0000dd4f4e4f` |

Every other record is byte-identical to the baseline, the table stays sorted and
non-overlapping, the record count and the union of covered IPv4 addresses are
unchanged, and 45.88.203.0/24 remains outside the table.

Encoding: the corrected decompressed table was encoded with
`gzip.compress(raw, compresslevel=9, mtime=0)`. The same encoding reproduces the
baseline asset byte-for-byte from its decompressed bytes, so the re-encode adds
no unrelated compression drift.

| Asset | SHA-256 | Size (bytes) | Records | Decompressed (bytes) |
|-------|---------|--------------|---------|----------------------|
| Baseline | `d50d35f222cc8c5ac2cea7ca250d6b26ebe6b3aa3ee87cd119908d97d435ad7c` | 2969571 | 405552 | 5677728 |
| Corrected | `14cb8569cafd6e068b0218e5b0be642134990f510eb23bcd8d3f6f93a9260bae` | 2969568 | 405552 | 5677728 |

Decompressed SHA-256: baseline
`c80af76ae5f6df15e649d9373a4104fd5688b1d69d46c7f74a87fa7042a24b0c`, corrected
`2f0a29cbafa82ab5fba0efafe24e87ca7cb77da2365097790dad4fa5019e7005`.

`internal/geodb/geodb_test.go` pins the corrected record boundaries, the
AS56655/NO lookup for 45.88.201.238, and the unchanged neighbouring records.

## 2027-01-01 — refresh from the iptoasn IPv4 snapshot with geofeed overlay

The embedded table was regenerated from the current iptoasn IPv4 TSV snapshot
with the checked-in geofeed overlay applied instead of patching individual
records. Every record now comes from that upstream snapshot; the earlier
sections above are kept as history.

- Source: `https://iptoasn.com/data/ip2asn-v4.tsv.gz`
- Licence: Public Domain (PDDL v1.0),
  `https://opendatacommons.org/licenses/pddl/1.0/` (stated on the iptoasn data
  page, consulted 2027-01-01 UTC)
- Fetched at (UTC): 2027-01-01T23:32:31Z
- Upstream snapshot SHA-256:
  `54dd2d2a11bdd9847d988b9b5bdcff0c938da2db57a6bcef88c47dbf3c6eeb5b`
- Upstream rows: 543740 (462759 routed, 80981 unrouted skipped)
- Overlay: `internal/geodb/geofeed_overlay.tsv`, SHA-256
  `2835b0d6bdfb8e1b508c7f68f6fec1e53cbb28ff3da621ce4c82a97aaefbf77b`

Conversion rules:

- Unrouted upstream ranges (ASN 0, country `None`) are not stored. An address
  no source can classify stays absent from the table (`Lookup` reports
  `found=false`) rather than carrying a guessed country.
- A routed range whose upstream country is unknown (`None` or `Unknown`) keeps
  its record with the stored country `--`, which `Lookup` reports as
  `found=true` with an empty country.
- The overlay replaces the country of each listed prefix with verified geofeed
  data. Each prefix must be fully covered by upstream ranges of a single origin
  ASN, and the overlay keeps that origin ASN unchanged.

Overlay contents applied:

| Prefix | Country | Source |
|--------|---------|--------|
| `45.157.116.0/23` | `DE` | RIPE inetnum `DE-VIRTUASYS-FRA01` + `https://geoloc.vsys.network/geofeed.csv` |
| `45.157.118.0/23` | `NL` | RIPE inetnum `NL-VIRTUASYS-AMS01` + `https://geoloc.vsys.network/geofeed.csv` |

The upstream snapshot still lists `45.157.116.0-45.157.119.255` as `AS35661
FR`; the overlay splits it into the two `/23` records above (the #1151
correction). The upstream snapshot itself lists `45.88.200.0-45.88.202.255` as
`AS56655 NO`, so the #1192 correction needs no overlay entry.

| Asset | SHA-256 | Size (bytes) | Records | Decompressed (bytes) |
|-------|---------|--------------|---------|----------------------|
| Refreshed | `961f00ae2a8467e1ecead18379b670591aecae548ffa0c5133880e47b419554d` | 3276665 | 462760 | 6478640 |

Decompressed SHA-256:
`e24f1c97e066bf95859b92addf7928d08fb628795a44b74f16b6c251aff3d801`.
Encoding: `gzip.compress(raw, compresslevel=9, mtime=0)`, byte-identical across
runs from the same upstream snapshot and overlay.

Pinned lookups in `internal/geodb/geodb_test.go`:

- `45.88.201.238` -> AS56655 `NO` (also `45.88.200.0` and `45.88.202.255`).
- `45.157.116.240` -> AS35661 `DE`, `45.157.118.150` -> AS35661 `NL`; controls
  `45.157.115.255` -> AS39855 `US` and `45.157.120.0` -> AS60781 `NL`.
- `45.88.196.0` / `45.88.199.255` -> AS47583 `LT` and `45.88.208.0` ->
  AS212667 `RU` (the upstream snapshot reports `LT` where the earlier table had
  `CY`); `45.88.203.0` and `45.88.207.255` remain uncovered.
- `2.26.176.0` -> AS4593 with stored `--` / empty country (explicit unknown);
  `1.0.1.0` and `1.0.8.1` are unrouted and absent.

Refresh procedure:

```bash
python3 scripts/refresh_geodb.py                 # fetch, convert, overlay, validate, write asset + meta
python3 scripts/refresh_geodb.py --dry-run --print-provenance
python3 -m pytest tests/test_geodb_refresh.py
go test ./internal/geodb/...
python3 scripts/check_geodb_freshness.py         # dry-run freshness check
```

`ip2asn.meta.json` records the source URL, licence, fetch timestamp, upstream
row and record counts, overlay digest and asset hashes; `check_geodb_freshness.py`
reads it plus the embedded asset. The freshness monitor runs monthly on the 1st
at 06:00 UTC and on `workflow_dispatch`; it alerts with a deduplicated
`[GeoDB Freshness]` GitHub issue when the snapshot is older than 90 days or the
effective labelled IPv4 mapping of the current upstream snapshot plus overlay
differs from the embedded asset. The comparison coalesces adjacent or
overlapping ranges with the same `(asn, country)` label on each side and sweeps
every address boundary, so upstream ranges that are split or merged without
changing that mapping, description-only edits and re-encoded upstream bytes do
not raise an alert. The raw upstream digest is still recorded in the report as
provenance; overlapping ranges with conflicting labels are reported as
differences. Age is measured as exact elapsed time: exactly 90 days is still
fresh and any fraction past 90 days is stale. A confirmed stale snapshot still
opens its alert issue when the upstream comparison fails, with the failure
recorded in the issue problems. It never commits, pushes, auto-merges or
modifies production state, and production still reads only the embedded table
with no runtime network dependency.
