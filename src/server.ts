import { promises as fs } from 'fs';
import type { z } from 'zod';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  ListResourcesRequestSchema,
  ReadResourceRequestSchema,
  Resource,
} from '@modelcontextprotocol/sdk/types.js';
import { FileOperations } from './file-operations.js';
import { DirectoryOperations } from './directory-operations.js';
import { AdvancedOperations } from './advanced-operations.js';
import { assertContained, loadWorkspacePolicy, policyCheck, scanRoots, type WorkspacePolicy } from './policy.js';
import { textResult, errorResult, datasetIntegrityResult } from './envelope.js';
import { DatasetIntegrityOperations, VERIFY_DATASET_TOOL, failedIntegrityReport } from './dataset-integrity.js';
import { HttpAdapter } from './http-adapter.js';
import { VERSION } from './version.js';

interface DirectoryStructure {
  name: string;
  type: 'directory';
  path: string;
  children: Array<{
    name: string;
    type: 'file' | 'directory';
    path: string;
    size: number;
  }>;
  stats: {
    totalFiles: number;
    totalDirs: number;
    totalSize: number;
  };
  error?: string;
}
import {
  ReadFileSchema,
  WriteFileSchema,
  CopyFileSchema,
  MoveFileSchema,
  DeleteFileSchema,
  CreateDirectorySchema,
  ListDirectorySchema,
  FindFilesSchema,
  SearchInFilesSchema,
  WatchFileSchema,
  CompareFilesSchema,
  VerifyDatasetIntegritySchema,
  ArchiveFilesSchema,
  GetFileInfoSchema,
  ExtractArchiveSchema,
  StopWatchingSchema,
  DirectorySizeSchema
} from './types.js';

/**
 * FileSystem MCP Server
 * Provides comprehensive file system operations via Model Context Protocol
 */
export class FileSystemMCPServer {
  private server: Server;
  private readonly policy: WorkspacePolicy = loadWorkspacePolicy();
  private cache: Map<string, { data: Record<string, unknown>; timestamp: number; ttl: number }> = new Map();
  private readonly DEFAULT_CACHE_TTL = 5 * 60 * 1000; // 5 minutes
  private readonly FILE_WATCH_CACHE_TTL = 30 * 1000; // 30 seconds for watch status
  private readonly MAX_CACHE_ENTRIES = 100;
  private httpAdapter?: HttpAdapter;

  constructor() {
    this.server = this.createMcpServer();
    this.setupErrorHandling();
  }

  public createMcpServer(): Server {
    const server = new Server(
      {
        name: 'filesystem-mcp-server',
        version: VERSION,
      },
      {
        capabilities: {
          tools: {},
          resources: {},
        },
      }
    );

    this.setupToolHandlers(server);
    this.setupResourceHandlers(server);
    return server;
  }

  private getCachedData(key: string): Record<string, unknown> | null {
    const cached = this.cache.get(key);
    if (!cached) return null;

    if (Date.now() - cached.timestamp > cached.ttl) {
      this.cache.delete(key);
      return null;
    }

    return cached.data;
  }

  private setCachedData(key: string, data: Record<string, unknown>, ttl: number = this.DEFAULT_CACHE_TTL): void {
    while (this.cache.size >= this.MAX_CACHE_ENTRIES) {
      const oldest = this.cache.keys().next().value;
      if (oldest === undefined) break;
      this.cache.delete(oldest);
    }
    this.cache.set(key, {
      data,
      timestamp: Date.now(),
      ttl
    });
  }


  private setupToolHandlers(server: Server = this.server): void {
    // List available tools
    server.setRequestHandler(ListToolsRequestSchema, async () => {
      return {
        tools: [
          {
            name: 'read_file',
            description: 'Canonical local file read (use instead of hela-nucleus terminal_cat). Read file content with optional encoding and range',
            inputSchema: {
              type: 'object',
              properties: {
                path: { type: 'string', description: 'Path to the file to read' },
                encoding: { 
                  type: 'string', 
                  enum: ['utf8', 'utf16le', 'latin1', 'base64', 'hex', 'ascii', 'binary'],
                  default: 'utf8',
                  description: 'File encoding'
                },
                offset: { type: 'number', description: 'Byte offset to start reading from' },
                limit: { type: 'number', description: 'Maximum number of bytes to read' }
              },
              required: ['path']
            }
          },
          {
            name: 'write_file',
            description: 'Write content to file with optional encoding and directory creation',
            inputSchema: {
              type: 'object',
              properties: {
                path: { type: 'string', description: 'Path to the file to write' },
                content: { type: 'string', description: 'Content to write to the file' },
                encoding: { 
                  type: 'string', 
                  enum: ['utf8', 'utf16le', 'latin1', 'base64', 'hex', 'ascii', 'binary'],
                  default: 'utf8',
                  description: 'File encoding'
                },
                createDirs: { type: 'boolean', default: false, description: 'Create parent directories if they don\'t exist' },
                append: { type: 'boolean', default: false, description: 'Append to file instead of overwriting' }
              },
              required: ['path', 'content']
            }
          },
          {
            name: 'copy_file',
            description: 'Copy file from source to destination',
            inputSchema: {
              type: 'object',
              properties: {
                source: { type: 'string', description: 'Source file path' },
                destination: { type: 'string', description: 'Destination file path' },
                overwrite: { type: 'boolean', default: false, description: 'Overwrite destination if it exists' },
                preserveTimestamps: { type: 'boolean', default: true, description: 'Preserve file timestamps' }
              },
              required: ['source', 'destination']
            }
          },
          {
            name: 'move_file',
            description: 'Move file from source to destination',
            inputSchema: {
              type: 'object',
              properties: {
                source: { type: 'string', description: 'Source file path' },
                destination: { type: 'string', description: 'Destination file path' },
                overwrite: { type: 'boolean', default: false, description: 'Overwrite destination if it exists' }
              },
              required: ['source', 'destination']
            }
          },
          {
            name: 'delete_file',
            description: 'Delete file or directory',
            inputSchema: {
              type: 'object',
              properties: {
                path: { type: 'string', description: 'Path to delete' },
                recursive: { type: 'boolean', default: false, description: 'Recursively delete directories' },
                force: { type: 'boolean', default: false, description: 'Force deletion even if path doesn\'t exist' }
              },
              required: ['path']
            }
          },
          {
            name: 'get_file_info',
            description: 'Get detailed file information including metadata',
            inputSchema: {
              type: 'object',
              properties: {
                path: { type: 'string', description: 'Path to get information for' },
                followSymlinks: { type: 'boolean', default: true, description: 'Follow symbolic links' }
              },
              required: ['path']
            }
          },
          {
            name: 'create_directory',
            description: 'Create directory with optional recursive creation',
            inputSchema: {
              type: 'object',
              properties: {
                path: { type: 'string', description: 'Directory path to create' },
                recursive: { type: 'boolean', default: false, description: 'Create parent directories recursively' },
                mode: { type: 'string', description: 'Directory permissions in octal format' }
              },
              required: ['path']
            }
          },
          {
            name: 'list_directory',
            description: 'List directory contents with optional filtering and recursion',
            inputSchema: {
              type: 'object',
              properties: {
                path: { type: 'string', description: 'Directory path to list' },
                recursive: { type: 'boolean', default: false, description: 'List contents recursively' },
                includeHidden: { type: 'boolean', default: false, description: 'Include hidden files and directories' },
                maxDepth: { type: 'number', description: 'Maximum depth for recursive listing' },
                fileTypes: { 
                  type: 'array', 
                  items: { type: 'string', enum: ['file', 'directory', 'symlink'] },
                  description: 'Filter by file types'
                }
              },
              required: ['path']
            }
          },
          {
            name: 'find_files',
            description: 'Find files matching a pattern',
            inputSchema: {
              type: 'object',
              properties: {
                pattern: { type: 'string', description: 'Glob pattern to match files' },
                directory: { type: 'string', default: '.', description: 'Directory to search in' },
                maxDepth: { type: 'number', description: 'Maximum search depth' },
                includeHidden: { type: 'boolean', default: false, description: 'Include hidden files' },
                fileTypes: { 
                  type: 'array', 
                  items: { type: 'string', enum: ['file', 'directory', 'symlink'] },
                  description: 'Filter by file types'
                },
                caseSensitive: { type: 'boolean', default: false, description: 'Case-sensitive pattern matching' }
              },
              required: ['pattern']
            }
          },
          {
            name: 'search_in_files',
            description: 'Search for text patterns in files',
            inputSchema: {
              type: 'object',
              properties: {
                pattern: { type: 'string', description: 'Text pattern to search for' },
                directory: { type: 'string', default: '.', description: 'Directory to search in' },
                filePattern: { type: 'string', description: 'Glob pattern for files to search' },
                maxDepth: { type: 'number', description: 'Maximum search depth' },
                includeHidden: { type: 'boolean', default: false, description: 'Include hidden files' },
                caseSensitive: { type: 'boolean', default: false, description: 'Case-sensitive search' },
                wholeWord: { type: 'boolean', default: false, description: 'Match whole words only' },
                contextLines: { type: 'number', default: 2, description: 'Number of context lines around matches' }
              },
              required: ['pattern']
            }
          },
          {
            name: 'watch_file',
            description: 'Watch file or directory for changes. Repeat calls return the events buffered since the previous call; stop_watching returns any remaining events.',
            inputSchema: {
              type: 'object',
              properties: {
                path: { type: 'string', description: 'Path to watch' },
                recursive: { type: 'boolean', default: false, description: 'Watch recursively' },
                ignoreInitial: { type: 'boolean', default: true, description: 'Ignore initial events' },
                ignored: { type: 'array', items: { type: 'string' }, description: 'Patterns to ignore' }
              },
              required: ['path']
            }
          },
          {
            name: 'stop_watching',
            description: 'Stop watching a file or directory',
            inputSchema: {
              type: 'object',
              properties: {
                path: { type: 'string', description: 'Path to stop watching' }
              },
              required: ['path']
            }
          },
          {
            name: 'compare_files',
            description: 'Compare two files and show differences',
            inputSchema: {
              type: 'object',
              properties: {
                file1: { type: 'string', description: 'First file path' },
                file2: { type: 'string', description: 'Second file path' },
                ignoreWhitespace: { type: 'boolean', default: false, description: 'Ignore whitespace differences' },
                ignoreCase: { type: 'boolean', default: false, description: 'Ignore case differences' }
              },
              required: ['file1', 'file2']
            }
          },
          {
            name: VERIFY_DATASET_TOOL,
            description: 'Check that a transformed dataset kept its records and payload: compares source and target record counts, missing/null/empty required fields and payload bytes per record, and returns metrics, SHA-256 hashes and sample hashes. Reads JSON, JSONL, CSV, TSV and FASTA by file suffix, up to 64 MiB and 1,000,000 records per file. Any failed check returns status "failed" with isError, so hela.pipe stops. It detects gross loss, not changed meaning.',
            annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
            inputSchema: {
              type: 'object',
              properties: {
                sourcePath: { type: 'string', minLength: 1, description: 'Original dataset, kept unchanged by the transformation' },
                targetPath: { type: 'string', minLength: 1, description: 'Transformed dataset to verify' },
                requiredFields: {
                  type: 'array',
                  items: { type: 'string', minLength: 1, maxLength: 256 },
                  minItems: 1,
                  maxItems: 128,
                  uniqueItems: true,
                  description: 'Exact top-level keys or column names that must hold a value in every record of both files, e.g. ["sequence"]. Default: source string keys (JSON/JSONL), all columns (CSV/TSV), or sequence (FASTA)'
                },
                minPayloadRatio: {
                  type: 'number',
                  minimum: 0,
                  maximum: 1,
                  default: 0.5,
                  description: 'Minimum target/source mean payload bytes per record, for each field and overall. Use 1 when nothing may shrink'
                },
                allowRowDelta: {
                  anyOf: [{ type: 'boolean' }, { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER }],
                  default: false,
                  description: 'Record count tolerance: false requires equal counts, N allows a difference of up to N records, true allows any non-empty target'
                }
              },
              required: ['sourcePath', 'targetPath']
            }
          },
          {
            name: 'archive_files',
            description: 'Create archive from files',
            inputSchema: {
              type: 'object',
              properties: {
                files: { type: 'array', items: { type: 'string' }, description: 'Files to archive' },
                archivePath: { type: 'string', description: 'Archive file path' },
                format: { type: 'string', enum: ['zip', 'tar', 'gzip'], default: 'zip', description: 'Archive format' },
                compressionLevel: { type: 'number', default: 6, description: 'Compression level (0-9)' },
                includeHidden: { type: 'boolean', default: false, description: 'Include hidden files' },
                excludePatterns: { type: 'array', items: { type: 'string' }, description: 'Patterns to exclude' }
              },
              required: ['files', 'archivePath']
            }
          },
          {
            name: 'extract_archive',
            description: "Extract a ZIP archive to destination. Reports extracted and skipped entries; unsafe entries (path traversal, links, special files) and entries whose file already exists are skipped with a reason, and status is then 'degraded'.",
            inputSchema: {
              type: 'object',
              properties: {
                archivePath: { type: 'string', description: 'Archive file path' },
                destination: { type: 'string', description: 'Extraction destination' }
              },
              required: ['archivePath', 'destination']
            }
          },
          {
            name: 'get_directory_size',
            description: 'Get directory size recursively',
            inputSchema: {
              type: 'object',
              properties: {
                path: { type: 'string', description: 'Directory path' }
              },
              required: ['path']
            }
          }
        ]
      };
    });

    // Handle tool calls
    server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const { name, arguments: args } = request.params;

      try {
        // Defaults are applied before the policy check, and the checked object is the one that runs.
        const checked = <S extends z.ZodType<Record<string, unknown>>>(schema: S): Promise<z.output<S>> =>
          policyCheck(this.policy, name, schema.parse(args ?? {}));
        switch (name) {
          case 'read_file':
            {
            const readResult = await FileOperations.readFile(await checked(ReadFileSchema));
            return textResult(name, readResult);
            }
          
          case 'write_file':
            {
            const writeResult = await FileOperations.writeFile(await checked(WriteFileSchema));
            return textResult(name, writeResult);
            }
          
          case 'copy_file':
            {
            const copyResult = await FileOperations.copyFile(await checked(CopyFileSchema));
            return textResult(name, copyResult);
            }
          
          case 'move_file':
            {
            const moveResult = await FileOperations.moveFile(await checked(MoveFileSchema));
            return textResult(name, moveResult);
            }
          
          case 'delete_file':
            {
            const deleteResult = await FileOperations.deleteFile(await checked(DeleteFileSchema));
            return textResult(name, deleteResult);
            }
          
          case 'get_file_info':
            {
            const infoResult = await FileOperations.getFileInfo(await checked(GetFileInfoSchema));
            return textResult(name, infoResult);
            }
          
          case 'create_directory':
            {
            const createDirResult = await DirectoryOperations.createDirectory(await checked(CreateDirectorySchema));
            return textResult(name, createDirResult);
            }
          
          case 'list_directory':
            {
            const listResult = await DirectoryOperations.listDirectory(await checked(ListDirectorySchema));
            return textResult(name, listResult);
            }
          
          case 'find_files':
            {
            const findResult = await DirectoryOperations.findFiles(await checked(FindFilesSchema), this.policy);
            return textResult(name, findResult);
            }
          
          case 'search_in_files':
            {
            const searchResult = await AdvancedOperations.searchInFiles(await checked(SearchInFilesSchema), this.policy);
            return textResult(name, searchResult);
            }
          
          case 'watch_file':
            {
            const watchResult = await AdvancedOperations.watchFile(await checked(WatchFileSchema));
            return textResult(name, watchResult);
            }
          
          case 'stop_watching':
            {
            const stopWatchResult = await AdvancedOperations.stopWatching((await checked(StopWatchingSchema)).path);
            return textResult(name, stopWatchResult);
            }
          
          case 'compare_files':
            {
            const compareResult = await AdvancedOperations.compareFiles(await checked(CompareFilesSchema));
            return textResult(name, compareResult);
            }

          case VERIFY_DATASET_TOOL:
            return datasetIntegrityResult(
              await DatasetIntegrityOperations.verifyDatasetIntegrity(await checked(VerifyDatasetIntegritySchema), this.policy)
            );
          
          case 'archive_files':
            {
            const archiveResult = await AdvancedOperations.archiveFiles(await checked(ArchiveFilesSchema));
            return textResult(name, archiveResult);
            }
          
          case 'extract_archive':
            {
            const { archivePath, destination } = await checked(ExtractArchiveSchema);
            const extractResult = await AdvancedOperations.extractArchive(archivePath, destination, this.policy);
            return textResult(name, extractResult, undefined, extractResult.status === 'degraded' ? [extractResult.message] : []);
            }
          
          case 'get_directory_size':
            {
            const sizeResult = await DirectoryOperations.getDirectorySize((await checked(DirectorySizeSchema)).path);
            return textResult(name, sizeResult);
            }
          
          default:
            throw new Error(`Unknown tool: ${name}`);
        }
      } catch (error) {
        if (name === VERIFY_DATASET_TOOL) return datasetIntegrityResult(failedIntegrityReport(error));
        return errorResult(name, error instanceof Error ? error.message : 'Unknown error');
      }
    });
  }

  // Resource definitions
  private get resources(): Resource[] {
    return [
      {
        uri: "file://metadata/{path}",
        name: "File/Directory Metadata",
        description: "Cached metadata for files and directories including permissions, size, modification dates, and ownership",
        mimeType: "application/json",
      },
      {
        uri: "file://directory/{path}",
        name: "Directory Contents Cache",
        description: "Cached directory listing with file details, sizes, and metadata for faster browsing",
        mimeType: "application/json",
      },
      {
        uri: "file://search/cache/{query}",
        name: "File Search Results Cache",
        description: "Cached results from a file content search across the allowed workspace roots, or the working directory when none are set. Bounded in files, matches, size and time; partial results are marked",
        mimeType: "application/json",
      },
      {
        uri: "file://watch/status/{path}",
        name: "File Watch Status",
        description: "Current status and recent events for file system watchers",
        mimeType: "application/json",
      },
      {
        uri: "file://recent/{type}",
        name: "Recently Accessed Files",
        description: "Recently read, written, or modified files of specified type (read/write/modified)",
        mimeType: "application/json",
      },
      {
        uri: "file://structure/{path}",
        name: "Directory Tree Structure",
        description: "Hierarchical directory structure with file counts and size summaries",
        mimeType: "application/json",
      },
      {
        uri: "file://content/preview/{path}",
        name: "File Content Preview",
        description: "Cached preview of file content (first lines/chars) for quick inspection",
        mimeType: "application/json",
      },
    ];
  }

  private setupResourceHandlers(server: Server = this.server): void {
    // List resources handler
    server.setRequestHandler(ListResourcesRequestSchema, async () => {
      return {
        resources: this.resources,
      };
    });

    // Read resource handler
    server.setRequestHandler(ReadResourceRequestSchema, async (request: { params: { uri: string } }) => {
      const { uri } = request.params;

      try {
        if (uri.startsWith("file://metadata/")) {
          const { path, target, identity } = await this.resourcePath(uri, "file://metadata/");
          return await this.cachedResource(uri, ['metadata', path, ...identity], async () => ({
            path,
            metadata: await FileOperations.getFileInfo({ path: target, followSymlinks: true }),
          }));
        }

        if (uri.startsWith("file://directory/")) {
          const { path, target, identity } = await this.resourcePath(uri, "file://directory/");
          return await this.cachedResource(uri, ['directory', path, ...identity], async () => ({
            path,
            contents: await DirectoryOperations.listDirectory({ path: target, recursive: false, includeHidden: false }),
          }));
        }

        if (uri.startsWith("file://search/cache/")) {
          const query = this.decodeResourcePayload(uri, "file://search/cache/");
          const roots = await scanRoots(this.policy);
          return await this.cachedResource(uri, ['search_cache', query, ...roots], async () => ({
            query,
            results: await AdvancedOperations.searchWorkspace(query, this.policy),
          }));
        }

        // Simplified: reports no live watcher state, but only for paths the policy allows.
        if (uri.startsWith("file://watch/status/")) {
          const { path, identity } = await this.resourcePath(uri, "file://watch/status/");
          return await this.cachedResource(uri, ['watch_status', path, ...identity], async () => ({
            path,
            isWatching: false,
            lastEvents: [],
          }), this.FILE_WATCH_CACHE_TTL);
        }

        // Simplified: access tracking does not exist, so the list is always empty.
        if (uri.startsWith("file://recent/")) {
          const type = uri.slice("file://recent/".length);
          return await this.cachedResource(uri, ['recent_files', type], async () => ({ type, files: [], count: 0 }));
        }

        if (uri.startsWith("file://structure/")) {
          const { path, target, identity } = await this.resourcePath(uri, "file://structure/");
          return await this.cachedResource(uri, ['directory_structure', path, ...identity], async () => ({
            path,
            structure: await this.getDirectoryStructure(target),
          }));
        }

        if (uri.startsWith("file://content/preview/")) {
          const { path, target, identity } = await this.resourcePath(uri, "file://content/preview/");
          return await this.cachedResource(uri, ['content_preview', path, ...identity], async () => ({
            path,
            preview: await this.getFilePreview(target),
          }));
        }

        throw new Error(`Unknown resource: ${uri}`);
      } catch (error) {
        throw new Error(`Failed to read resource ${uri}: ${error instanceof Error ? error.message : String(error)}`);
      }
    });
  }

  /** Payload after an exact resource prefix, percent-decoded once. */
  private decodeResourcePayload(uri: string, prefix: string): string {
    let payload: string;
    try {
      payload = decodeURIComponent(uri.slice(prefix.length));
    } catch {
      throw new Error('Malformed percent-encoding in resource URI');
    }
    if (!payload || payload.includes('\0')) throw new Error('Resource URI payload is empty or contains NUL');
    return payload;
  }

  /**
   * Authorizes a path resource. This runs on every read, before the cache is consulted; `identity` belongs in the
   * cache key, so a path that now leads to another file never returns the earlier file's data.
   */
  private async resourcePath(uri: string, prefix: string): Promise<{ path: string; target: string; identity: string[] }> {
    if (/[?#]/.test(uri)) throw new Error('Resource URI must not contain a query or fragment; percent-encode the path');
    const path = this.decodeResourcePayload(uri, prefix);
    const canonical = await assertContained(this.policy, path);
    const stats = await fs.stat(canonical).catch((error: NodeJS.ErrnoException) => {
      if (error.code === 'ENOENT') return undefined;
      throw error;
    });
    return {
      path,
      target: this.policy.enforced ? canonical : path,
      identity: [canonical, stats ? `${stats.dev}:${stats.ino}` : 'missing', ...this.policy.roots],
    };
  }

  private async cachedResource(
    uri: string,
    key: string[],
    load: () => Promise<Record<string, unknown>>,
    ttl: number = this.DEFAULT_CACHE_TTL,
  ): Promise<{ contents: Array<{ uri: string; mimeType: string; text: string }> }> {
    const cacheKey = JSON.stringify(key);
    const hit = this.getCachedData(cacheKey);
    const data = hit ? { ...hit, cached: true } : { ...await load(), cached: false, timestamp: new Date().toISOString() };
    if (!hit) this.setCachedData(cacheKey, data, ttl);
    return { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(data, null, 2) }] };
  }

  private async getDirectoryStructure(path: string): Promise<DirectoryStructure> {
    try {
      const result = await DirectoryOperations.listDirectory({ path, recursive: false, includeHidden: false });
      const contents = result.success ? (result.data?.items || []) : [];
      const structure: DirectoryStructure = {
        name: path.split('/').pop() || path,
        type: 'directory',
        path: path,
        children: [],
        stats: {
          totalFiles: 0,
          totalDirs: 0,
          totalSize: 0
        }
      };

      for (const item of contents) {
        if (item.type === 'directory') {
          structure.stats.totalDirs++;
          // For deep structure, we'd recurse here but keeping it shallow for performance
          structure.children.push({
            name: item.name,
            type: 'directory',
            path: item.path,
            size: item.size || 0
          });
        } else {
          structure.stats.totalFiles++;
          structure.stats.totalSize += item.size || 0;
          structure.children.push({
            name: item.name,
            type: 'file',
            path: item.path,
            size: item.size || 0
          });
        }
      }

      return structure;
    } catch (error) {
      return {
        name: path.split('/').pop() || path,
        type: 'directory',
        path: path,
        error: error instanceof Error ? error.message : String(error),
        children: [],
        stats: { totalFiles: 0, totalDirs: 0, totalSize: 0 }
      };
    }
  }

  private async getFilePreview(path: string): Promise<Record<string, unknown>> {
    try {
      // Get basic file info first
      const statsResult = await FileOperations.getFileInfo({ path, followSymlinks: true });

      if (statsResult.success && statsResult.data) {
        const stats = statsResult.data;

        if (stats.isDirectory) {
          return {
            path,
            type: 'directory',
            preview: 'Directory contents',
            size: stats.size,
            canPreview: false
          };
        }

      // Try to read first few lines/chars
      let preview = '';
      let canPreview = false;

      try {
        const result = await FileOperations.readFile({ path, encoding: 'utf8', offset: 0, limit: 1024 });
        if (result.success && result.data?.content) {
          const content = typeof result.data.content === 'string' ? result.data.content : result.data.content.toString();
          preview = content.slice(0, 500); // First 500 chars
          canPreview = true;
        } else {
          preview = 'Unable to read file content';
          canPreview = false;
        }
      } catch {
        preview = 'Binary file or read error';
        canPreview = false;
      }

      return {
        path,
        type: 'file',
        preview,
        canPreview,
        size: stats.size,
        mimeType: this.guessMimeType(path),
        encoding: canPreview ? 'utf8' : 'binary'
      };
      } else {
        return {
          path,
          type: 'unknown',
          preview: 'Unable to get file info',
          canPreview: false,
          error: 'File info not available'
        };
      }
    } catch (error) {
      return {
        path,
        type: 'unknown',
        preview: 'Unable to generate preview',
        canPreview: false,
        error: error instanceof Error ? error.message : String(error)
      };
    }
  }

  private guessMimeType(path: string): string {
    const ext = path.split('.').pop()?.toLowerCase();
    const mimeTypes: Record<string, string> = {
      'txt': 'text/plain',
      'json': 'application/json',
      'js': 'application/javascript',
      'ts': 'application/typescript',
      'md': 'text/markdown',
      'html': 'text/html',
      'css': 'text/css',
      'xml': 'application/xml',
      'yaml': 'application/yaml',
      'yml': 'application/yaml',
      'py': 'text/x-python',
      'java': 'text/x-java-source',
      'c': 'text/x-c',
      'cpp': 'text/x-c++',
      'h': 'text/x-c',
      'hpp': 'text/x-c++',
      'sh': 'application/x-shellscript',
      'bash': 'application/x-shellscript',
      'png': 'image/png',
      'jpg': 'image/jpeg',
      'jpeg': 'image/jpeg',
      'gif': 'image/gif',
      'svg': 'image/svg+xml',
      'pdf': 'application/pdf',
      'zip': 'application/zip',
      'tar': 'application/x-tar',
      'gz': 'application/gzip'
    };

    return mimeTypes[ext || ''] || 'application/octet-stream';
  }

  private setupErrorHandling(): void {
    // Handle process cleanup
    process.on('SIGINT', async () => {
      await AdvancedOperations.cleanup();
      process.exit(0);
    });

    process.on('SIGTERM', async () => {
      await AdvancedOperations.cleanup();
      process.exit(0);
    });

    process.on('uncaughtException', async (error) => {
      console.error('Uncaught Exception:', error);
      await AdvancedOperations.cleanup();
      process.exit(1);
    });

    process.on('unhandledRejection', async (reason) => {
      console.error('Unhandled Rejection:', reason);
      await AdvancedOperations.cleanup();
      process.exit(1);
    });
  }

  async run(options: { transport?: 'stdio' | 'http'; port?: number; host?: string; allowInsecureHttp?: boolean } = {}): Promise<void> {
    const envTransport = process.env['MCP_TRANSPORT'];
    const transportMode = options.transport || (envTransport === 'http' ? 'http' : 'stdio');
    if (transportMode === 'http') {
      const envPort = process.env['PORT'];
      const envHost = process.env['HOST'];
      const port = options.port ?? (envPort ? parseInt(envPort, 10) : 8013);
      const host = options.host ?? envHost ?? '0.0.0.0';
      this.httpAdapter = new HttpAdapter(() => this.createMcpServer(), {
        port,
        host,
        ...(options.allowInsecureHttp ? { security: { allowInsecure: true } } : {}),
      });
      await this.httpAdapter.start();
    } else {
      const transport = new StdioServerTransport();
      await this.server.connect(transport);
      console.error('FileSystem MCP Server running on stdio');
    }
  }

  async stop(): Promise<void> {
    if (this.httpAdapter) {
      await this.httpAdapter.close();
    }
    await AdvancedOperations.cleanup();
  }
}
