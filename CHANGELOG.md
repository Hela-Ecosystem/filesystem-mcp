## [3.2.0] - 2027-01-02

### Security
- HTTP mode requires a bearer token (`HELA_MEMBRANE_HTTP_TOKEN`) on every address except numeric loopback, and refuses to start without one unless `HELA_MEMBRANE_HTTP_ALLOW_INSECURE=true` or `--allow-insecure-http` is given. `Host` and `Origin` are validated on every request. Only `GET /healthz` is open, and it no longer reports the version. (`filesystem-mcp#38`)
- `HELA_ALLOWED_ROOTS` covers resources, cached resource data, glob patterns, an omitted `directory`, archive extraction and paths with `..` after a symbolic link. (`filesystem-mcp#37`)
- `extract_archive` refuses links, special files and ambiguous names, never writes through an existing link, and has entry and size limits.

### Changed
- **Breaking for HTTP deployments:** set a token before upgrading. `--host localhost` counts as a network address; use `127.0.0.1`. DNS names, proxies and mapped ports need `HELA_MEMBRANE_HTTP_ALLOWED_HOSTS`. Request bodies are limited to 1 MiB (`HELA_MEMBRANE_HTTP_MAX_BODY_BYTES`).
- A workspace root that is missing or not a directory, or a value that names no root, stops the server instead of being ignored.
- `extract_archive` skips files that already exist instead of overwriting them, and fails when nothing could be extracted. Results with skipped entries carry `status: "degraded"`.
- `find_files` and `search_in_files` reject absolute patterns and `..`, never follow links in a pattern, and report `unreadable` entries. `maxDepth` now limits the depth; `find_files` ignored it, and `search_in_files` treated it as a minimum.
- The `file://search/cache/{query}` resource searches the workspace roots, or the working directory without roots, instead of `/`. It is bounded and marks partial results.
- `get_directory_size` counts a symbolic link as itself rather than its target.
- `minimatch` replaces `glob` as a direct dependency.

### Fixed
- A search pattern that can match the empty string no longer hangs the server.

## [3.1.0] - 2027-01-02

### Added
- `verify_dataset_integrity` compares a transformed JSON, JSONL, CSV, TSV or FASTA file with its source: record counts, missing/null/empty fields, payload bytes per record (per field and overall), SHA-256 of both files and sample hashes. A failed check, an unreadable file or an invalid argument returns `status: "failed"` with MCP `isError` in both envelope modes, so `hela.pipe` stops before the next step. The tool is read-only, annotated as such, and covered by `HELA_ALLOWED_ROOTS`.

## [3.0.6] - 2026-11-22

### Fixed
- `read_file` takes byte ranges, so a `limit` or `offset` that landed mid-character produced U+FFFD and lost the character for good; paging a non-ASCII file corrupted one at every boundary. Text encodings now snap both ends to character boundaries and return `startByte`/`endByte` plus the byte range actually consumed, so a caller can resume losslessly. (`filesystem-mcp#25`)
- `extract_archive` reports every entry. Path-traversal entries were already rejected but silently, so a partial extraction reported plain success and the archive's suspicious content was never surfaced. The response now carries `extracted` (count), `entries`, and `skipped` with a reason per entry. (`filesystem-mcp#26`)
- `watch_file` can deliver events. They were collected into a local array that was discarded on return, so a watcher consumed a handle and reported `events: []` forever. Events are buffered per path, a repeat `watch_file` call returns what accumulated since the previous call, `stop_watching` returns the remainder, and the tool now waits for chokidar's initial scan before reporting success — writes in that window were previously missed. (`filesystem-mcp#27`)
- `compare_files` reports `size` in bytes like every other tool, adds `characters` for the code-unit count, and counts lines without treating a trailing newline as an extra empty line. (`filesystem-mcp#28`)

## [3.0.5] - 2026-11-19

### Changed
- Upgrade Zod to 4.6 and glob to 14, preserving file search and discovery behavior.

## [3.0.4] - 2026-11-19

### Changed
- npm audit fix clears seven advisories. Three remain and need breaking majors (zod 3 to 4, glob 10 to 14); tracked separately.

## [3.0.3] - 2026-11-18

### Fixed
- Keep advertised MCP and HTTP server versions in sync with package metadata through a single-source version guard.

# Changelog

All notable changes to this project.

## [3.0.2] - 2026-11-18

### Security
- Do not follow symlinks while listing, finding, or searching within a workspace root.
- Add edge-case coverage for symlink escapes, archive expansion, watcher cleanup, and large file handling.

## [3.0.1] - 2026-11-13

### Fixed
- Replaced Unix-only cleanup with the portable Node maintenance runner.
- Accumulated recursive directory sizes correctly.

### Changed
- Declared the distributed server under GPL-3.0-or-later and synchronized documentation.

## [3.0.0] - 2026-10-31

### Changed
- **Version reset to 3.0.0** — per-server version metadata baseline reset (Phase 7). All `package.json`, MCP `ServerInfo.version`, and HTTP metadata now report `3.0.0`. This is a metadata/interface baseline reset; for `hela-plastid` it is not an upgrade from the previous `4.2.0` advert.
