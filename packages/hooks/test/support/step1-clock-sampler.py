#!/usr/bin/env python3
# MEASUREMENT SUPPORT (item 17, step 1, M7; plan 07 section 5.2, MR-531 B; Astra files/20261215-astra-rc33-plan07-section5-01.md
# 4cc3296c): the Linux clock sampler, run beside each invocation (started before it, stopped after it). One header line: the
# boot id, this process's time namespace and the one its children get, the clocksource, CLK_TCK, CLOCK_MONOTONIC's resolution.
# Then every --interval-ms one sample: the boot id and clocksource read first, then MONOTONIC (m0), BOOTTIME, REALTIME,
# MONOTONIC (m1), consecutively, as integer nanoseconds written as decimal strings. The reader keeps each offset X - m as
# [X - m1, X - m0] and requires every offset steady within 1 ms over a trial's [P, E] (step1-m7-bound.mjs clockCertificate).
# A check on the shared-clock assumption, not proof against invisible VM pauses. Stops on SIGTERM or SIGINT, or after
# --duration-ms. Linux only (CLOCK_BOOTTIME, /proc time namespaces): elsewhere it exits 2. --invocation names the M7
# invocation it is started for (its header's "invocation"; the reader pairs one sampler file with one invocation).
import argparse, json, os, signal, sys, time

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--interval-ms", type=int, default=50)
    ap.add_argument("--duration-ms", type=int, default=0)
    ap.add_argument("--invocation", required=True)
    a = ap.parse_args()
    if not sys.platform.startswith("linux"):
        print("step1-clock-sampler: Linux only (CLOCK_BOOTTIME and /proc time namespaces)", file=sys.stderr)
        return 2
    def rd(p):
        with open(p) as f:
            return f.read().strip()
    boot_path, cs_path = "/proc/sys/kernel/random/boot_id", "/sys/devices/system/clocksource/clocksource0/current_clocksource"
    M, B, R = time.CLOCK_MONOTONIC, time.CLOCK_BOOTTIME, time.CLOCK_REALTIME
    header = {"kind": "header", "bootId": rd(boot_path), "timeNs": os.readlink("/proc/self/ns/time"), "timeForChildrenNs": os.readlink("/proc/self/ns/time_for_children"),
              "clocksource": rd(cs_path), "clkTck": os.sysconf("SC_CLK_TCK"), "monoResNs": int(round(time.clock_getres(M) * 1e9)), "pid": os.getpid(),
              "intervalMs": a.interval_ms, "invocation": a.invocation, "python": sys.version.split()[0], "kernel": os.uname().release}
    stop = [False]
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: stop.__setitem__(0, True))
    with open(a.out, "w", buffering=1) as f:
        f.write(json.dumps(header) + "\n")
        start, i = time.clock_gettime_ns(M), 0
        while not stop[0]:
            boot, cs = rd(boot_path), rd(cs_path)
            m0 = time.clock_gettime_ns(M); b = time.clock_gettime_ns(B); r = time.clock_gettime_ns(R); m1 = time.clock_gettime_ns(M)
            f.write(json.dumps({"kind": "sample", "i": i, "m0": str(m0), "boot": str(b), "real": str(r), "m1": str(m1), "cs": cs, "bootId": boot}) + "\n")
            i += 1
            if a.duration_ms and m1 - start >= a.duration_ms * 1000000:
                break
            time.sleep(a.interval_ms / 1000)
    return 0

if __name__ == "__main__":
    sys.exit(main())
