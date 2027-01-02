# HeLa Membrane: canonical tools

Server version **3.2.0**. Generated from the ecosystem schema catalog; regenerate with `npm run docs:generate -- --servers` in the ecosystem checkout.

Only names advertised by `tools/list` are listed here. Older aliases in migration examples are not additional tools. Runtime namespace prefixes are optional and do not change these server-local names.

## `archive_files`

Create archive from files

## `compare_files`

Compare two files and show differences

## `copy_file`

Copy file from source to destination

## `create_directory`

Create directory with optional recursive creation

## `delete_file`

Delete file or directory

## `extract_archive`

Extract a ZIP archive to destination. Reports extracted and skipped entries; unsafe entries (path traversal, links, special files) and entries whose file already exists are skipped with a reason, and status is then 'degraded'.

## `find_files`

Find files matching a pattern

## `get_directory_size`

Get directory size recursively

## `get_file_info`

Get detailed file information including metadata

## `list_directory`

List directory contents with optional filtering and recursion

## `move_file`

Move file from source to destination

## `read_file`

Canonical local file read (use instead of hela-nucleus terminal_cat). Read file content with optional encoding and range

## `search_in_files`

Search for text patterns in files

## `stop_watching`

Stop watching a file or directory

## `verify_dataset_integrity`

Check that a transformed dataset kept its records and payload: compares source and target record counts, missing/null/empty required fields and payload bytes per record, and returns metrics, SHA-256 hashes and sample hashes. Reads JSON, JSONL, CSV, TSV and FASTA by file suffix, up to 64 MiB and 1,000,000 records per file. Any failed check returns status "failed" with isError, so hela.pipe stops. It detects gross loss, not changed meaning.

## `watch_file`

Watch file or directory for changes. Repeat calls return the events buffered since the previous call; stop_watching returns any remaining events.

## `write_file`

Write content to file with optional encoding and directory creation
