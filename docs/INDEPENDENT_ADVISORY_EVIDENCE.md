# Independent advisory evidence (opt-in)

Set INDEPENDENT_ADVISORY_CATALOG_PATH to an absolute operator-controlled JSON file outside scanned workspaces and INDEPENDENT_ADVISORY_CATALOG_SHA256 to its expected SHA-256. The file is an array of independently acquired OSV-format records. RepoLens does not download or authenticate an advisory publisher in this mode; the operator establishes provenance and freshness. A digest pins bytes, not publisher authenticity. Do not use a scanned repository's records as an authority.

Supported scope: exact PyPI declarations, explicit affected versions and simple OSV ECOSYSTEM ranges. Unsupported ranges, withdrawn advisories, ambiguous identities and platform qualifiers remain unknown. Even a range match does not prove installation or runtime reachability. Observations are not counted as confirmed application vulnerabilities. Cache reuse is conservatively disabled when a catalog is configured. No network calls or package imports are required.

The existing frozen accuracy corpus must remain unchanged. This mode requires separately curated real advisory data before claiming real-world coverage.
