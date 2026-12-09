/** Internal ownership gate for a composite whose borrowed operations share one resource. */
export function sharedLifecycle(closeResource: () => void | PromiseLike<void>, closedError: () => Error) {
  let active = 0;
  let closing = false;
  let resolveClose: (() => void) | undefined;
  let rejectClose: ((error: unknown) => void) | undefined;
  let closePromise: Promise<void> | undefined;
  let disposed = false;

  function disposeWhenDrained(): void {
    if (!closing || active !== 0 || disposed) return;
    disposed = true;
    // A shared store may have asynchronous attestations or witness work to
    // settle after the admitted operations drain. Keep close pending until the
    // owner-supplied teardown has settled, and propagate its failure once.
    Promise.resolve().then(closeResource).then(resolveClose!, rejectClose!);
  }

  function enter(): () => void {
    if (closing) throw closedError();
    active++;
    let finished = false;
    return () => {
      if (finished) return;
      finished = true;
      active--;
      disposeWhenDrained();
    };
  }

  return Object.freeze({
    /** Admit before invoking work so even synchronous throws are accounted for. */
    async run<T>(work: () => T | PromiseLike<T>): Promise<T> {
      const leave = enter();
      try { return await work(); } finally { leave(); }
    },
    runSync<T>(work: () => T): T {
      const leave = enter();
      try { return work(); } finally { leave(); }
    },
    close(): Promise<void> {
      if (closePromise !== undefined) return closePromise;
      closing = true;
      closePromise = new Promise<void>((resolve, reject) => { resolveClose = resolve; rejectClose = reject; });
      disposeWhenDrained();
      return closePromise;
    },
  });
}
