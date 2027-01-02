import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { AdvancedOperations } from '../dist/advanced-operations.js';
import { DirectoryOperations } from '../dist/directory-operations.js';
import { assertContained, loadWorkspacePolicy } from '../dist/policy.js';
import { FileSystemMCPServer } from '../dist/server.js';

const base = await fs.realpath(await fs.mkdtemp(join(tmpdir(), 'hela-containment-')));
const startDirectory = process.cwd();
after(async () => {
  process.chdir(startDirectory);
  await fs.rm(base, { recursive: true, force: true });
});
const FULL_ACCESS = { enforced: false, roots: [] };
const SECRET = 'outside-secret';

let sequence = 0;
/** allowed/ and outside/ side by side, with links from the first into the second. */
async function fixture() {
  const home = join(base, `case-${sequence++}`);
  const root = join(home, 'allowed');
  const outside = join(home, 'outside');
  await fs.mkdir(join(root, 'sub', 'deep'), { recursive: true });
  await fs.mkdir(join(outside, 'dir'), { recursive: true });
  await fs.mkdir(join(home, 'allowed-sibling'));
  await fs.writeFile(join(home, 'allowed-sibling', 'secret.txt'), SECRET);
  await fs.writeFile(join(outside, 'secret.txt'), SECRET);
  await fs.writeFile(join(outside, 'dir', 'secret.txt'), SECRET);
  await fs.writeFile(join(root, 'top.txt'), 'inside-text top');
  await fs.writeFile(join(root, '.hidden.txt'), 'inside-text hidden');
  await fs.writeFile(join(root, 'sub', 'mid.txt'), 'inside-text mid');
  await fs.writeFile(join(root, 'sub', 'deep', 'Low.TXT'), 'inside-text low');
  await fs.symlink(outside, join(root, 'linked'));
  await fs.symlink(join(outside, 'secret.txt'), join(root, 'secret-link'));
  await fs.symlink(join(root, 'secret-link'), join(root, 'chained-link'));
  return { home, root, outside, policy: { enforced: true, roots: [root] } };
}

async function withRoots(value, callback, alias) {
  const previous = [process.env.HELA_ALLOWED_ROOTS, process.env.ALLOWED_ROOTS];
  const set = (name, next) => { if (next === undefined) delete process.env[name]; else process.env[name] = next; };
  set('HELA_ALLOWED_ROOTS', value);
  set('ALLOWED_ROOTS', alias);
  try {
    return await callback();
  } finally {
    set('HELA_ALLOWED_ROOTS', previous[0]);
    set('ALLOWED_ROOTS', previous[1]);
  }
}

async function withClient(roots, callback) {
  await withRoots(roots?.join(':'), async () => {
    const client = new Client({ name: 'containment', version: '1.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([new FileSystemMCPServer().createMcpServer().connect(serverTransport), client.connect(clientTransport)]);
    try {
      await callback({
        read: async uri => JSON.parse((await client.readResource({ uri })).contents[0].text),
        call: async (name, args) => {
          try {
            return JSON.parse((await client.callTool({ name, arguments: args })).content[0].text);
          } catch (error) {
            return { success: false, error: String(error.message) };
          }
        },
      });
    } finally {
      await client.close();
    }
  });
}

/** Paths opened, listed or read while the callback runs. Link resolution itself is not recorded. */
async function touchedPaths(callback) {
  const names = ['open', 'readFile', 'readdir', 'opendir', 'access', 'stat'];
  const originals = names.map(name => fs[name]);
  const touched = [];
  names.forEach((name, index) => { fs[name] = (path, ...rest) => { touched.push(String(path)); return originals[index].call(fs, path, ...rest); }; });
  try {
    await callback();
  } finally {
    names.forEach((name, index) => { fs[name] = originals[index]; });
  }
  return touched;
}

const PATH_RESOURCES = ['metadata', 'directory', 'watch/status', 'structure', 'content/preview'];

test('path resources refuse everything outside the roots before touching it', async () => {
  const { home, root, outside } = await fixture();
  const escapes = [
    outside, join(outside, 'secret.txt'), join(home, 'allowed-sibling'), join(home, 'allowed-sibling', 'secret.txt'),
    join(root, 'linked'), join(root, 'linked', 'secret.txt'), join(root, 'secret-link'), join(root, 'chained-link'),
    `${root}/../outside/secret.txt`, join(outside, 'missing'),
  ];
  await withClient([root], async ({ read }) => {
    for (const resource of PATH_RESOURCES) {
      for (const path of escapes) {
        for (const payload of [path, encodeURIComponent(path), path.replaceAll('.', '%2e')]) {
          const touched = await touchedPaths(() => assert.rejects(read(`file://${resource}/${payload}`), /escapes configured workspace roots/, `${resource} ${payload}`));
          assert.deepEqual(touched, []);
        }
      }
      for (const payload of ['', '%00', `${encodeURIComponent(root)}%00`, '%', '%zz', '%C3%28']) await assert.rejects(read(`file://${resource}/${payload}`), /percent-encoding|empty or contains NUL/);
      await assert.rejects(read(`file://${resource}/${root}/top.txt?x=1`), /query or fragment/);
    }
    assert.equal((await read(`file://metadata/${encodeURIComponent(join(root, 'top.txt'))}`)).metadata.success, true);
    await assert.rejects(read(`file://content/preview/${root}/linked/dir/../secret.txt`), /escapes configured/);
    // The kernel would follow the link and then "..", reaching the outside file; the checked path is allowed/outside/secret.txt.
    const behindLink = `${root}/linked/../outside/secret.txt`;
    assert.equal(await fs.readFile(behindLink, 'utf8'), SECRET);
    for (const resource of PATH_RESOURCES) {
      const payload = await read(`file://${resource}/${behindLink}`).catch(error => ({ error: String(error.message) }));
      const text = JSON.stringify(payload);
      assert.ok(!text.includes(SECRET) && !text.includes(`"size":${SECRET.length}`), `${resource}: ${text}`);
      if (resource === 'metadata') assert.equal(payload.metadata.success, false);
    }
    assert.equal((await read(`file://metadata/${join(root, '%252e%252e')}`)).metadata.success, false, 'decoded once: a literal name, not a parent');
    assert.match((await read(`file://content/preview/${join(root, 'top.txt')}`)).preview.preview, /inside-text/);
    assert.ok((await read(`file://structure/${root}`)).structure.children.every(child => !child.name.includes('link')));
  });
});

test('a cached resource is authorized again and does not outlive the file it described', async () => {
  const { root, outside } = await fixture();
  const path = join(root, 'top.txt');
  const uri = `file://content/preview/${path}`;
  await withClient([root], async ({ read }) => {
    assert.equal((await read(uri)).cached, false);
    assert.equal((await read(uri)).cached, true);
    await fs.writeFile(join(root, 'next'), 'replaced');
    await fs.rename(join(root, 'next'), path);
    const replaced = await read(uri);
    assert.equal(replaced.cached, false);
    assert.equal(replaced.preview.preview, 'replaced');
    await fs.rm(path);
    await fs.symlink(join(outside, 'secret.txt'), path);
    await assert.rejects(read(uri), /escapes configured workspace roots/);
  });
});

test('the search resource stays inside the roots, each file once', async () => {
  const { home, root, outside } = await fixture();
  const other = join(home, 'second');
  await fs.mkdir(other);
  await fs.writeFile(join(other, 'more.txt'), 'inside-text second');
  await withClient([root, join(root, 'sub'), other], async ({ read }) => {
    const touched = await touchedPaths(async () => {
      const { results } = await read('file://search/cache/inside-text');
      assert.equal(results.success, true);
      assert.deepEqual(results.data.results.map(result => relative(home, result.path)).sort(), ['allowed/sub/deep/Low.TXT', 'allowed/sub/mid.txt', 'allowed/top.txt', 'second/more.txt']);
      assert.equal(results.data.partial, false);
    });
    assert.ok(touched.length > 0 && touched.every(path => path.startsWith(root) || path.startsWith(other)), touched.join());
    assert.ok(touched.every(path => !path.startsWith(outside)));
    assert.equal((await read(`file://search/cache/${SECRET}`)).results.data.totalMatches, 0);
  });
});

test('without roots the search resource covers the working directory, not the whole disk', async () => {
  const { root } = await fixture();
  process.chdir(join(root, 'sub'));
  try {
    await withClient(undefined, async ({ read }) => {
      const { results } = await read('file://search/cache/inside-text');
      assert.deepEqual(results.data.directories, [join(root, 'sub')]);
      assert.equal(results.data.results.length, 2);
    });
  } finally {
    process.chdir(startDirectory);
  }
});

test('search limits stop the scan and say so', async () => {
  const { root, policy } = await fixture();
  await fs.writeFile(join(root, 'big.txt'), 'inside-text '.repeat(1000));
  const unlimited = { entries: 1e6, files: 1e6, matches: 1e6, fileBytes: 1e6, responseBytes: 1e9, milliseconds: 60000 };
  const search = limits => AdvancedOperations.searchWorkspace('inside-text', policy, { ...unlimited, ...limits });
  assert.equal((await search({})).data.partial, false);
  for (const [limit, value] of [['entries', 2], ['files', 1], ['matches', 2], ['responseBytes', 600], ['milliseconds', -1]]) {
    const result = await search({ [limit]: value });
    assert.equal(result.status, 'degraded', limit);
    assert.equal(result.data.limitReached, limit);
    assert.ok(result.data.totalMatches < 1003, 'less than the full result');
  }
  const oversized = await search({ fileBytes: 100 });
  assert.equal(oversized.data.partial, true);
  assert.equal(oversized.data.skipped.oversized, 1);
  assert.ok(oversized.data.totalMatches > 0);
});

test('a pattern that matches the empty string terminates', { timeout: 5000 }, async () => {
  const { root, policy } = await fixture();
  const result = await AdvancedOperations.searchInFiles({ pattern: 'x*', directory: join(root, 'sub'), filePattern: 'mid.txt' }, policy);
  assert.equal(result.success, true);
  assert.equal(result.data.results[0].matches.length, 'inside-text mid'.length + 1, 'one per position, including the end');
});

test('an omitted or empty directory is checked like an explicit one', async () => {
  const { root, outside } = await fixture();
  const requests = [['find_files', { pattern: '*' }], ['search_in_files', { pattern: SECRET }]];
  try {
    await withClient([root], async ({ call }) => {
      process.chdir(outside);
      for (const [name, args] of requests) {
        const denied = await call(name, args);
        assert.ok(!JSON.stringify(denied).includes('secret.txt'), name);
        assert.notEqual(denied.success, true);
        assert.notEqual((await call(name, { ...args, directory: '' })).success, true);
      }
      process.chdir(root);
      for (const [name, args] of requests) assert.equal((await call(name, args)).success, true, name);
    });
  } finally {
    process.chdir(startDirectory);
  }
});

test('globs cannot name anything outside the requested directory', async () => {
  const { home, root, outside, policy } = await fixture();
  const twoRoots = { enforced: true, roots: [join(root, 'sub'), outside] };
  const rejected = [
    '../*', '../outside/*', 'sub/../../outside/*', '/etc/*', join(outside, '*'), 'C:/x', 'C:\\x', '\\\\server\\share', '..\\*', '..',
    '{../outside,sub}/*', '{sub,..}/outside/*', '{/etc,sub}/*', '@(..|sub)/*', '+(../outside)/*', '*\0', 'a'.repeat(2000), '{1..50}{1..50}',
  ];
  for (const pattern of rejected) {
    for (const scope of [policy, FULL_ACCESS]) {
      const found = await DirectoryOperations.findFiles({ pattern, directory: root }, scope);
      assert.equal(found.success, false, pattern);
      assert.match(found.error, /INVALID_PATTERN/);
      const searched = await AdvancedOperations.searchInFiles({ pattern: SECRET, filePattern: pattern, directory: root }, scope);
      assert.match(searched.error, /INVALID_PATTERN/, pattern);
    }
  }
  for (const pattern of ['linked/*.txt', 'linked/**', '**/linked/**/*', '**/secret.txt', '[.][.]/outside/*', '?(.).\\./outside/*', '*link*', 'linked/dir/secret.txt']) {
    for (const scope of [policy, twoRoots, FULL_ACCESS]) {
      const directory = scope === twoRoots ? join(root, 'sub') : root;
      const touched = await touchedPaths(async () => {
        assert.deepEqual((await DirectoryOperations.findFiles({ pattern, directory }, scope)).data?.files ?? [], [], pattern);
        assert.equal((await AdvancedOperations.searchInFiles({ pattern: SECRET, filePattern: pattern, directory }, scope)).data?.totalMatches ?? 0, 0, pattern);
      });
      assert.ok(touched.every(path => !path.startsWith(outside)), pattern);
    }
  }
  assert.match((await AdvancedOperations.searchInFiles({ pattern: '\\.\\./x', directory: home }, FULL_ACCESS)).message, /completed/, 'the content pattern is a regex, not a path');
});

test('ordinary globs still work', async () => {
  const { root, policy } = await fixture();
  const find = async (pattern, options = {}) => (await DirectoryOperations.findFiles({ pattern, directory: root, ...options }, policy)).data.files.map(entry => relative(root, entry.path)).sort();
  assert.deepEqual(await find('*.txt'), ['top.txt']);
  assert.deepEqual(await find('./*.txt'), ['top.txt']);
  assert.deepEqual(await find('*.txt', { includeHidden: true }), ['.hidden.txt', 'top.txt']);
  assert.deepEqual(await find('.hidden*'), ['.hidden.txt']);
  assert.deepEqual(await find('**/*.txt'), ['sub/deep/Low.TXT', 'sub/mid.txt', 'top.txt']);
  assert.deepEqual(await find('**/*.txt', { caseSensitive: true }), ['sub/mid.txt', 'top.txt']);
  assert.deepEqual(await find('**/*.txt', { maxDepth: 2 }), ['sub/mid.txt', 'top.txt']);
  assert.deepEqual(await find('{top,sub/mid}.txt'), ['sub/mid.txt', 'top.txt']);
  assert.deepEqual(await find('sub/**/*', { fileTypes: ['directory'] }), ['sub/deep']);
  assert.deepEqual(await find('*/'), ['sub']);
  const touched = await touchedPaths(() => find('*.txt'));
  assert.ok(touched.every(path => !path.includes('sub')), 'directories that cannot match are not read');
});

test('a parent segment after a link is not resolved by the kernel behind the check', async () => {
  const { root, outside } = await fixture();
  await fs.symlink(join(outside, 'dir'), join(root, 'dir-link'));
  const sneaky = `${root}/dir-link/../secret.txt`;
  assert.equal(await fs.readFile(sneaky, 'utf8'), SECRET, 'the raw path does reach the outside file');
  await withClient([root], async ({ call }) => {
    assert.ok(!JSON.stringify(await call('read_file', { path: sneaky })).includes(SECRET));
    await call('write_file', { path: sneaky, content: 'overwritten' });
    await call('write_file', { path: `${root}/dir-link/../created.txt`, content: 'escaped' });
  });
  await assert.rejects(fs.access(join(outside, 'created.txt')));
  assert.equal(await fs.readFile(join(outside, 'secret.txt'), 'utf8'), SECRET);
});

test('resolution errors are not mistaken for missing files', async (t) => {
  const { root, outside, policy } = await fixture();
  assert.equal(await assertContained(policy, join(root, 'new', 'deep', 'file')), join(root, 'new', 'deep', 'file'));
  await fs.symlink(join(outside, 'not-there'), join(root, 'dangling'));
  await fs.symlink(join(root, 'loop'), join(root, 'loop'));
  for (const path of ['dangling', 'dangling/child']) await assert.rejects(assertContained(policy, join(root, path)), /dangling symbolic link/);
  await assert.rejects(assertContained(policy, join(root, 'loop', 'child')), { code: 'ELOOP' });
  await withClient([root], async ({ call }) => { await call('write_file', { path: join(root, 'dangling'), content: 'x' }); });
  await assert.rejects(fs.access(join(outside, 'not-there')));
  if (process.getuid?.() === 0) return t.diagnostic('running as root: permission case skipped');
  const locked = join(root, 'locked');
  await fs.mkdir(join(locked, 'inner'), { recursive: true });
  await fs.chmod(locked, 0);
  try {
    await assert.rejects(assertContained(policy, join(locked, 'inner', 'x')), { code: 'EACCES' });
  } finally {
    await fs.chmod(locked, 0o700);
  }
});

test('configured roots are canonical, frozen and never silently dropped', async () => {
  const { home, root } = await fixture();
  await fs.symlink(root, join(home, 'root-link'));
  const load = (value, alias) => withRoots(value, async () => loadWorkspacePolicy(), alias);
  assert.deepEqual(await load(`${join(home, 'root-link')}:${root}: `), { enforced: true, roots: [root] });
  assert.ok(Object.isFrozen((await load(root)).roots));
  assert.deepEqual((await load(root, home)).roots, [root], 'HELA_ALLOWED_ROOTS wins');
  assert.deepEqual((await load('', home)).roots, [home]);
  assert.equal((await load(undefined)).enforced, false);
  for (const broken of [' ', ':', join(home, 'missing'), join(root, 'top.txt'), `${root}:${join(home, 'missing')}`]) {
    await assert.rejects(load(broken, home), /HELA_ALLOWED_ROOTS/, JSON.stringify(broken));
  }
});

test('get_directory_size counts links as links', async () => {
  const { root, outside } = await fixture();
  await fs.writeFile(join(outside, 'secret.txt'), 'x'.repeat(100000));
  assert.ok((await DirectoryOperations.getDirectorySize(root)).data.totalSize < 10000);
});

/** Builds a ZIP from [name, content, unixMode?] members; the mode includes the file type bits. */
function zip(path, members) {
  execFileSync('python3', ['-c', `
import json, sys, warnings, zipfile
warnings.simplefilter('ignore')
with zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED) as archive:
    for name, content, mode in json.load(sys.stdin):
        info = zipfile.ZipInfo('placeholder')
        info.filename = name
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = mode << 16
        archive.writestr(info, content)
`, path], { input: JSON.stringify(members.map(([name, content, mode = 0]) => [name, content, mode])) });
  return path;
}
const reasons = result => Object.fromEntries(result.data.skipped.map(({ entry, reason }) => [entry, reason]));

test('extraction refuses hostile members and keeps the safe ones', async () => {
  const { home, root, policy } = await fixture();
  const archive = zip(join(root, 'mixed.zip'), [
    ['good.txt', 'good'], ['./dot/ok.txt', 'ok', 0o100644], ['folder/', '', 0o040755], ['folder/in.txt', 'in'],
    ['../up.txt', 'x'], ['a/../../up2.txt', 'x'], ['/abs.txt', 'x'], ['C:/drive.txt', 'x'], ['back\\..\\slash.txt', 'x'], ['double//slash.txt', 'x'],
    ['link', '/etc/passwd', 0o120777], ['fifo', '', 0o010644], ['liar', 'x', 0o040755], ['good.txt', 'second'], ['good.txt/child', 'x'],
  ]);
  const out = join(root, 'out');
  const result = await AdvancedOperations.extractArchive(archive, out, policy);
  assert.equal(result.success, true);
  assert.equal(result.status, 'degraded');
  assert.deepEqual(result.data.entries, ['good.txt', './dot/ok.txt', 'folder/in.txt']);
  const skipped = reasons(result);
  for (const name of ['../up.txt', 'a/../../up2.txt', '/abs.txt', 'C:/drive.txt']) assert.match(skipped[name], /traversal/, name);
  for (const name of ['back\\..\\slash.txt', 'double//slash.txt']) assert.match(skipped[name], /separator/, name);
  for (const name of ['link', 'fifo', 'liar']) assert.match(skipped[name], /special file/, name);
  assert.match(skipped['good.txt'], /duplicate/);
  assert.match(skipped['good.txt/child'], /file where a directory is needed/);
  assert.equal(await fs.readFile(join(out, 'good.txt'), 'utf8'), 'good');
  assert.deepEqual((await fs.readdir(out)).sort(), ['dot', 'folder', 'good.txt']);
  for (const name of ['up.txt', 'up2.txt']) for (const where of [home, root]) await assert.rejects(fs.access(join(where, name)));
});

test('extraction does not write through links or over files that are already there', async () => {
  const { root, outside, policy } = await fixture();
  const out = join(root, 'out');
  await fs.mkdir(out);
  await fs.symlink(outside, join(out, 'parent'));
  await fs.symlink(join(outside, 'secret.txt'), join(out, 'leaf'));
  await fs.symlink(join(outside, 'created-by-link'), join(out, 'dangling'));
  await fs.link(join(outside, 'secret.txt'), join(out, 'hard'));
  await fs.writeFile(join(out, 'existing'), 'keep');
  const archive = zip(join(root, 'a.zip'), [['parent/secret.txt', 'x'], ['parent/dir/new', 'x'], ['parent/', ''], ['leaf', 'x'], ['dangling', 'x'], ['hard', 'x'], ['existing', 'x'], ['dangling/x', 'x'], ['fresh', 'new']]);
  for (const scope of [policy, FULL_ACCESS]) {
    await fs.rm(join(out, 'fresh'), { force: true });
    const result = await AdvancedOperations.extractArchive(archive, out, scope);
    assert.deepEqual(result.data.entries, ['fresh']);
    const skipped = reasons(result);
    for (const name of ['parent/secret.txt', 'parent/dir/new', 'parent/', 'dangling/x']) assert.match(skipped[name], /symbolic link/, name);
    for (const name of ['leaf', 'dangling', 'hard', 'existing']) assert.match(skipped[name], /already exists/, name);
  }
  assert.equal(await fs.readFile(join(outside, 'secret.txt'), 'utf8'), SECRET);
  assert.equal(await fs.readFile(join(out, 'existing'), 'utf8'), 'keep');
  assert.deepEqual((await fs.readdir(outside)).sort(), ['dir', 'secret.txt']);
  assert.deepEqual(await fs.readdir(join(outside, 'dir')), ['secret.txt']);

  await fs.symlink(join(root, 'sub'), join(root, 'destination-link'));
  for (const suffix of ['', '/']) {
    assert.match((await AdvancedOperations.extractArchive(archive, join(root, 'destination-link') + suffix, policy)).error, /symbolic link/);
  }
  assert.match((await AdvancedOperations.extractArchive(archive, join(root, 'linked', 'x'), policy)).error, /escapes configured/);
  const allExist = await AdvancedOperations.extractArchive(zip(join(root, 'b.zip'), [['existing', 'x']]), out, policy);
  assert.equal(allExist.success, false, 'nothing extracted is not a success');
});

test('extraction limits count real bytes and remove what was written', async () => {
  const { root, policy } = await fixture();
  const archive = zip(join(root, 'bomb.zip'), [['small', 'ok'], ['large', 'A'.repeat(300000)], ['later', 'ok']]);
  const limits = { entries: 10, memberBytes: 1e6, totalBytes: 1e6 };
  const attempt = async (overrides, pattern) => {
    const out = join(root, `out-${Object.keys(overrides)[0]}`);
    await fs.mkdir(out);
    await fs.writeFile(join(out, 'unrelated'), 'keep');
    const result = await AdvancedOperations.extractArchive(archive, out, policy, { ...limits, ...overrides });
    assert.equal(result.success, false);
    assert.match(result.error, pattern);
    assert.deepEqual(await fs.readdir(out), ['unrelated']);
  };
  await attempt({ entries: 2 }, /more than 2 entries/);
  await attempt({ memberBytes: 1000 }, /'large' expands beyond 1000 bytes/);
  await attempt({ totalBytes: 200000 }, /Archive expands beyond/);

  const damaged = await fs.readFile(archive);
  damaged.fill(0xff, 60, 120);
  await fs.writeFile(join(root, 'damaged.zip'), damaged);
  const failed = await AdvancedOperations.extractArchive(join(root, 'damaged.zip'), join(root, 'out-damaged'), policy);
  assert.equal(failed.success, false);
  assert.deepEqual(await fs.readdir(join(root, 'out-damaged')), []);
});
