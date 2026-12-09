"""Inventory the history line readers and find new physical line consumers."""
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
# Physical newline consumers sharing vocabulary with history readers include
# companion codecs. Pin each observed site, not merely a file name.
markers = re.compile(r"""(?:\.split\(\s*(?:b?["']\\n|/\\r?\??\\n)|\.indexOf\(\s*(?:0[xX]0?[aA]|10)\b|\.find\(b['"]\\n|\.splitlines\(|createInterface\(|for line in (?:file|handle)|readline\()""")
history = re.compile(r'recordHash|history(File|_file)|HistoryFormat|history\.jsonl|history_path')
inventory = {
    'packages/core/src/store.ts': ['readGenesisLine','lineEnds','loadBytes','parseLine','reportHistoryLines'],
    'packages/core/src/migrate.ts': ['lastRecordHash','parseReadOnlyRecord'],
    'packages/core/src/s1/foundation.ts': ['scanHistoryBody','AuthenticatedEventReader'],
    'packages/core/src/held-event-backing.ts': ['AuthenticatedEventReader'],
    'packages/core/src/ordinary-held-replay.ts': ['openOrdinaryHeldReplay','loadBytes'],
    'packages/core/src/replay-held-combined-owner.ts': ['replayHeldWithCombinedOwner','scanHistory'],
    'python/src/irontrellis/store.py': ['read_history','read_history_text','replay_history_bytes'],
}
def counts(files):
    return {name:len(markers.findall(text)) for name,text in files.items() if history.search(text) and markers.search(text)}

sources = {str(p.relative_to(root)):p.read_text() for src in ('packages/core/src','packages/mcp-gateway/src','python/src/irontrellis')
           for p in (root/src).rglob('*') if p.suffix in ('.mjs','.py','.ts')}
formats = {
    'migrate.ts': 'source hash probe for migrations, legacy/1/2',
    'foundation.ts': 'line 0 all formats; format 2 scan and authenticated positional read',
    'store.ts': 'ordinary load and genesis hint for legacy/1/2; report-lines for read-only formats',
    'store.py': 'read_history and replay_history_bytes accept legacy/1; parse and refuse format 2',
    'ordinary-held-replay.ts': 'legacy/1 after scanner handoff',
    'replay-held-combined-owner.ts': 'format 2, empty or read-only handoff',
    'held-event-backing.ts': 'format 2 held event through positional reader',
}
for name, entries in inventory.items():
    for entry in entries: assert entry in sources[name], (name,entry)
    print('entry points', name, entries, formats[Path(name).name])
pinned = dict(line.split() for line in Path(__file__).with_name('m20-line-sites.txt').read_text().splitlines())
pinned = {name:int(count) for name,count in pinned.items()}
def check_inventory(files):
    observed = counts(files)
    differences = {k:(pinned.get(k),observed.get(k)) for k in sorted(pinned.keys()|observed.keys())
                   if pinned.get(k) != observed.get(k)}
    if differences: raise ValueError(differences)

check_inventory(sources)
planted = 'packages/core/src/extra-history-reader.ts'
sources[planted] = """import {readFileSync} from 'node:fs';
export function lines(historyFile:string){return readFileSync(historyFile,'utf8').split('\\n');}"""
try:
    check_inventory(sources)
except ValueError as err:
    assert err.args == ({planted:(None,1)},)
    print('unregistered reader detected',err.args[0])
else:
    raise AssertionError('unregistered reader passed the same inventory check')
