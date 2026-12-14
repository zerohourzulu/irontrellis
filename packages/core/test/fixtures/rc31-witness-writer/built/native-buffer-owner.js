let current;
/** The bounded replay calls shared synchronous codecs that have no owner in their public API. */
export function withNativeOwner(owner, run) {
    const previous = current;
    current = owner?.stage3A ? owner : undefined;
    try {
        return run();
    }
    finally {
        current = previous;
    }
}
export function currentNativeOwner() { return current; }
export function withNativeBuffers(views, run) {
    return current === undefined ? run() : current.withScratch('', views, run, 'buffers');
}
//# sourceMappingURL=native-buffer-owner.js.map