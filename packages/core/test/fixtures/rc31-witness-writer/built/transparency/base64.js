/**
 * Standard base64 with padding (RFC 4648 §4), strict: the decoder accepts only
 * the canonical spelling (alphabet, padding and zero trailing bits), so every
 * byte string has exactly one accepted text form.
 */
import { dedicatedBuffer } from "../staging-buffer.js";
import { withNativeBuffers } from "../native-buffer-owner.js";
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
export function encodeBase64(bytes) {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
}
/** The decoded bytes, or `undefined` when `text` is not canonical padded base64. */
export function decodeBase64(text) {
    if (typeof text !== "string" || !BASE64.test(text))
        return undefined;
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const padding = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
    if (padding && (alphabet.indexOf(text[text.length - padding - 1]) & (padding === 2 ? 15 : 3)))
        return undefined;
    const bytes = dedicatedBuffer(Buffer.byteLength(text, "base64"));
    return withNativeBuffers([bytes], () => {
        bytes.write(text, 0, bytes.length, "base64");
        return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    });
}
//# sourceMappingURL=base64.js.map