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

The repository has no automated refresh path for this table, and the origin of
the baseline table is not recorded in the repository. Corrections are therefore
applied narrowly to the affected records and recorded below.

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
