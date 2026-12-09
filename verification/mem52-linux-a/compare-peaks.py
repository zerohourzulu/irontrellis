"""Compare heapUsed peaks from two fresh, identically instrumented Linux processes."""
import json
import sys
from pathlib import Path
small, large = [json.loads(Path(p).read_text()) for p in sys.argv[1:]]
assert (small["names"], large["names"]) == (4097, 100000)
delta = large["peakHeap"] - small["peakHeap"]
limit = 2 * 1024**2
print(json.dumps(dict(smallPeak=small["peakHeap"], largePeak=large["peakHeap"],
                      difference=delta, limit=limit, sizes=[small["names"], large["names"]],
                      sampling=small["measurement"], withinLimit=abs(delta)<=limit)))
sys.exit(int(abs(delta) > limit))
