"""Generate AT-M20 fixtures from signed read-only seeds. Padding excludes the LF."""
import argparse
import hashlib
import json
from pathlib import Path
import re

LIMIT = 8_388_608
CAPS = {'legacy': 64 << 20, 'format1': 1 << 30, 'format2': 1 << 30}
FAULTS = ('eventByte', 'recordHash', 'previousHash', 'invalidUtf8', 'duplicateKey', 'number1.0')
SPACES = b' ' * (1 << 20)


def cases(seeds):
    for fmt, cap in CAPS.items():
        history = (seeds / fmt / 'history.jsonl').read_bytes()
        assert history.endswith(b'\n')
        lines = history[:-1].split(b'\n')
        spec = [('valid', None)]
        if fmt == 'format2':
            spec += [(fault, pos) for pos in (0, len(lines)//2, len(lines)-1) for fault in FAULTS]
            spec += [(kind, None) for kind in ('bom', 'cut', 'empty')]
        spec += [(f'length-{length}', pos) for pos in (0, 1) for length in (LIMIT, LIMIT + 1)]
        spec.append(('cap', None))
        for kind, pos in spec:
            name = '-'.join(map(str, (fmt, kind) if pos is None else (fmt, kind, pos)))
            yield dict(id=name, format=fmt, kind=kind, position=pos, events=len(lines),
                       baselineHead=json.loads(lines[-1])['recordHash'], cap=cap), lines


def changed(kind, line):
    if kind in ('eventByte', 'invalidUtf8'):
        # Modify a byte inside the event, preserving record boundaries.
        start = re.search(rb'"event":\{.*?"id":"', line).end()
        replacement = b'\xff' if kind == 'invalidUtf8' else (b'X' if line[start:start+1] != b'X' else b'Y')
        return line[:start] + replacement + line[start+1:]
    if kind == 'recordHash':
        at = line.index(b'"recordHash":"0x') + len(b'"recordHash":"0x')
        return line[:at] + (b'0' if line[at:at+1] != b'0' else b'1') + line[at+1:]
    if kind == 'previousHash':
        return re.sub(rb'"previousHash":(?:null|"0x[0-9a-f]+")', b'"previousHash":"0x'+b'f'*64+b'"', line, count=1)
    if kind == 'duplicateKey':
        return line.replace(b'"event":', b'"version":"irontrellis-portable-file-store/2","event":', 1)
    if kind == 'number1.0':
        return re.sub(rb'"timestamp":\d+', b'"timestamp":1.0', line, count=1)
    raise ValueError(kind)


def chunks(case, lines):
    kind, position = case['kind'], case['position']
    if kind == 'empty':
        return
    if kind == 'bom':
        yield b'\xef\xbb\xbf'
    base_size = sum(len(line)+1 for line in lines)
    remaining = case['cap'] + 1 - base_size if kind == 'cap' else 0
    for i, line in enumerate(lines):
        padding = 0
        if i == position:
            if kind.startswith('length-'):
                padding = int(kind.split('-')[1]) - len(line)
                assert padding > 0
            else:
                edit = changed(kind, line)
                assert line != edit
                line = edit
        if kind == 'cut' and i == len(lines)-1:
            yield line[:-7]
            return
        if kind == 'cap' and i > 0:
            padding = remaining // (len(lines)-i)
            remaining -= padding
            if case['format'] == 'format2':
                assert len(line) + padding <= LIMIT
        yield line
        while padding:
            n = min(len(SPACES), padding)
            yield SPACES[:n]
            padding -= n
        yield b'\n'
    assert not remaining


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seeds', type=Path, default=Path(__file__).resolve().parent/'seeds')
    parser.add_argument('--one', help='generate only this case ID')
    parser.add_argument('--out', type=Path, help='new histories under this directory (one <id>.jsonl per case)')
    args = parser.parse_args()
    if args.out:
        args.out.mkdir(mode=0o700, parents=True, exist_ok=True)
    matched = False
    for case, lines in cases(args.seeds):
        if args.one and case['id'] != args.one:
            continue
        matched = True
        handle = None
        try:
            if args.out:
                target = args.out/(case['id']+'.jsonl')
                handle = target.open('xb')
                target.chmod(0o600)
            digest, size = hashlib.sha256(), 0
            for block in chunks(case, lines):
                digest.update(block)
                size += len(block)
                if handle: handle.write(block)
        finally:
            if handle: handle.close()
        if case['kind'] == 'cap': assert size == case['cap'] + 1
        print(json.dumps(dict(case, size=size, sha256=digest.hexdigest())), flush=True)
    if not matched:
        parser.error('unknown case ID')


if __name__ == '__main__':
    main()
