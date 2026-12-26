# Changelog

## v0.3.0

- **Breaking** — Generated IDs now match go-vex. Replace `Document.generate_canonical_id` with `#canonical_hash` or `#regenerate_id` on a timestamped document.
- Added PURL matching. Use the `subcomponents` filter for direct subcomponents, which no longer match as products.
- Added bounded reads, strict validation and atomic writes. Fixed timestamp inheritance, versioning and deduplication during merges.
- Requires Crystal 1.21 or later.

## v0.2.0

- Added nested subcomponents, statement history, canonical IDs, document merging and validation warnings.

## v0.1.0

- First release
