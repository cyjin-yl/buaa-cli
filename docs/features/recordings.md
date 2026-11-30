# Recording catalog search and local object verification

`buaa recordings search` reads an existing Life-compatible local SQLite catalog. Provide its absolute `catalog` path, a literal `query` phrase and `authorized: true` in JSON on stdin. Use `asset_id` to restrict the search to one exact segment-owning asset. `limit` defaults to 20 and accepts 1 through 100. See the table and FTS5 index requirements in the [local catalog schema](../RECORDINGS.md#minimal-local-catalog-schema).

Search matches phrases against segment text and checks each reported hit against its current text. Results are ordered by signed SQLite segment ID. Pass `next_cursor` back as `cursor` with the same catalog, query and asset filter. Each request uses one read transaction. The catalog identity binds the canonical path and open device/inode. It is possible for catalog contents to change between pages while that identity remains stable.

Hits carry segment timing in milliseconds and a SHA-256 of the retrieved UTF-8 text. Unknown timings remain null. Provenance follows outgoing `transcript_of` and `derived_from` relations and reports terminal audio or video candidates separately from the segment-owning asset. Resolution is bounded to 16 hops, 64 asset IDs and 128 edges. Missing assets, cycles, missing originals and limits produce explicit issues and incomplete provenance. Search labels object hashes `catalog_declared_not_blob_verified` and reports `source_objects_fetched: false`.

## Verify one supplied local object

`buaa recordings verify` compares a file you already have with the byte count and SHA-256 declared for exactly one catalog asset. Supply an absolute local SQLite path, an absolute `local_path`, `authorized: true` and `asset_id` in JSON on stdin. You may use the exact `bucket` and `object_key` pair in place of `asset_id`. Missing assets and ambiguous locator pairs are refused.

```sh
printf '%s\n' '{
  "catalog": "/private/catalog.sqlite",
  "local_path": "/private/objects/lecture.mp4",
  "authorized": true,
  "asset_id": "lecture-original"
}' | buaa recordings verify
```

The object must be a regular file owned by the invoking user, with exactly one link and no group or other permission bits. Its immediate directory must be owned by that user and have mode `0700`. The object path refuses symlinks, including directory components. The verifier streams bytes from the admitted file descriptor, with a 64 GiB declaration limit and a read bound of the declared byte count plus one byte to detect growth. It refuses missing objects, byte count or digest mismatches, and file identity or metadata changes detected during verification.

A match returns the catalog identity and an `asset` object with `asset_id`, `bytes`, `sha256`, `hash_verification: "supplied_local_object_blob_verified"` and `source_objects_fetched: false`. The reply reports `network_access: false` and omits the local file path. The match establishes equality with the selected catalog declaration for the supplied bytes. Remote existence, origin, source rights and media validity remain unverified. Verification does not write to the catalog or change search provenance. Operator attestation is required for both operations. `buaa schema` describes both request and success response formats.
