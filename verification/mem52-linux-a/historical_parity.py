"""Historical report allowances from MR-3 and MR-3b; same-build comparisons are separate."""
from copy import deepcopy
import json


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def without_memory(report):
    result = report.copy()
    del result["memory"]
    return result


def historical_reports(old, current, inspect):
    left, right = deepcopy(old), deepcopy(current)
    for report in (left, right):
        for key in ("memory", "youngGenerationBound", "oldGenerationGrowth"):
            report.pop(key, None)
    if inspect:
        if "inspectionScope" in left or right.pop("inspectionScope") != "GLOBAL":
            raise ValueError("Unexpected inspectionScope")
        if canonical(left["limits"].pop("recordEntries")) != "4096" or right["limits"].pop("recordEntries") is not None:
            raise ValueError("Unexpected limits.recordEntries")
    differences = {
        key: [{"present": key in report, "value": report.get(key)} for report in (left, right)]
        for key in sorted(left.keys() | right.keys())
        if key not in left or key not in right or canonical(left[key]) != canonical(right[key])
    }
    return left, right, differences
