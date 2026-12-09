// node list-count.mjs BUILT_TREE snapshot|verify|inspect CASE SNAPSHOT [--fixed-rss]
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createReadStream, existsSync, readFileSync} from 'node:fs';
import {join, resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {pathToFileURL} from 'node:url';

const [tree, command, source, destination, rssMode] = process.argv.slice(2);
assert.ok(['snapshot', 'verify', 'inspect'].includes(command));
assert.ok(rssMode === undefined || rssMode === '--fixed-rss');
if (rssMode) {
  const resourceUsage = process.resourceUsage.bind(process);
  process.resourceUsage = () => ({...resourceUsage(), maxRSS: 65536});
}
const gateway = name => pathToFileURL(resolve(tree, 'packages/mcp-gateway/dist', name)).href;
const location = {historyFile: resolve(source, 'history.jsonl'), storage: resolve(source, 'records')};
const {snapshotCase, verifySnapshot} = await import(gateway('operations.js'));
const {inspectCaseWithOwnedFacts} = await import(gateway('inspect-owned.js'));
const result = command === 'inspect' ? inspectCaseWithOwnedFacts(location) : command === 'verify' ?
  verifySnapshot(resolve(destination)) : snapshotCase({...location, directory: resolve(destination)});
console.log(JSON.stringify(result));

if (command === 'verify') {
  assert.equal(result.status, 'PRIVATE_SNAPSHOT_VERIFIED');
  assert.equal(result.memory.mode, 'BOUNDED');
}
if (command === 'verify' && !existsSync(join(destination, 'snapshot.jsonl'))) {
  const bytes = readFileSync(join(destination, 'snapshot.json'));
  const manifest = JSON.parse(bytes);
  assert.equal(manifest.version, 'irontrellis-private-snapshot/1');
  assert.ok(Array.isArray(manifest.files));
  console.log(JSON.stringify({manifestFiles: manifest.files.length, manifestSha256: createHash('sha256').update(bytes).digest('hex')}));
  assert.equal(result.files, manifest.files.length);
  assert.equal(result.memory.commandListEntries, manifest.files.length, 'public count must equal listed paths');
} else if (command !== 'inspect') {
  // The generator walked and hashed the source tree independently. Count
  // manifest rows independently of the gateway's trailer and public result.
  const census = JSON.parse(readFileSync(join(source, 'manifest.json')));
  const manifest = join(destination, 'snapshot.jsonl'), hash = createHash('sha256');
  let files = 0, directories = 0;
  const stream = createReadStream(manifest);
  stream.on('data', chunk => hash.update(chunk));
  for await (const line of createInterface({input: stream, crlfDelay: Infinity})) {
    const row = JSON.parse(line);
    if (typeof row.path === 'string') {
      if (row.directory === true) directories++;
      else files++;
    }
  }
  console.log(JSON.stringify({recordFiles: census.files, recordDirectories: census.directories,
    manifestFiles: files, manifestDirectories: directories, manifestSha256: hash.digest('hex')}));
  assert.equal(census.files, 100000);
  assert.equal(census.directories, 101);
  assert.equal(files, census.files + 2);
  assert.equal(directories, census.directories);
  const expected = command === 'snapshot' ? census.files + census.directories : files + directories;
  if (command === 'verify') assert.equal(result.files, expected);
  assert.equal(result.memory.commandListEntries, expected, 'public count must equal listed paths');
}
