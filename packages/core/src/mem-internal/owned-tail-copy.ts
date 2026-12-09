import type { SourceTailShape } from './owner-contract-100.ts';
/** Detached metadata copy; this does not grant RootState or source-FD access. */
export function tightOwnedLastLine(bytes: Buffer): Buffer;
export function tightOwnedLastLine(bytes: undefined): undefined;
export function tightOwnedLastLine(bytes: Buffer | undefined): Buffer | undefined;
export function tightOwnedLastLine(bytes: Buffer | undefined): Buffer | undefined {
    if (bytes === undefined) return undefined;
    const owned = Buffer.allocUnsafeSlow(bytes.length);
    owned.set(bytes);
    return owned;
}
export function tailShape(bytes: Buffer | undefined): SourceTailShape | undefined {
    return bytes === undefined ? undefined : Object.freeze({ bytes: bytes.length, byteOffset: bytes.byteOffset, backingBytes: bytes.buffer.byteLength });
}
