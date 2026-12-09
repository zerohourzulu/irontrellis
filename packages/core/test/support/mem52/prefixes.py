"""Cut exact historical bytes at completed real calls, record source and output digests."""
import hashlib,json,pathlib,sys
source=pathlib.Path(sys.argv[1]); folder=pathlib.Path(sys.argv[2]); sizes=sorted(map(int,sys.argv[3:]))
folder.mkdir(parents=True,exist_ok=True)
with source.open('rb') as f:
    calls=0
    files=[(n,(folder/f'{n}.jsonl').open('xb')) for n in sizes]
    try:
        for line in f:
            for n,out in files:
                if calls<n:out.write(line)
            if json.loads(line)['event']['type']=='TRANSACTION_INTENT_CONSUMED':calls+=1
            if calls==sizes[-1]:break
        assert calls==sizes[-1]
    finally:
        for n,out in files:out.close()
for file in [source]+[folder/f'{n}.jsonl' for n in sizes]:
    h=hashlib.sha256()
    with file.open('rb') as f:
        for block in iter(lambda:f.read(1024**2),b''):h.update(block)
    print(file,file.stat().st_size,h.hexdigest())
