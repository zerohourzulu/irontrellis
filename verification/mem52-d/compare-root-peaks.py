"""Compare full and repeated anchor logs after their two fresh replay processes exit."""
import json
from pathlib import Path
import sys

def read(name):
    x=json.loads(Path(name).read_text())
    assert x["observerSamples"]>0 and x["counts"]["commits"]==20000
    assert x["reported"]["tables"]==x["observedPeaks"]["tables"]
    return x

one, many=map(read,sys.argv[1:])
assert one["head"]==many["head"] and one["historySha256"]==many["historySha256"]
n1=one["reported"]["plannedPositions"]
n2=many["reported"]["plannedPositions"]
assert (n1,n2)==(1,20000)
before=one["observedPeaks"]["tables"]
after=many["observedPeaks"]["tables"]
limit=88*(n2-n1)
print(json.dumps(dict(onePosition=before,allPositions=after,delta=after-before,
                      additionalPositions=n2-n1,limit=limit,bytesPerAdditionalPosition=(after-before)/(n2-n1))))
assert after-before<=limit,"table growth exceeds 88 bytes per extra position"
