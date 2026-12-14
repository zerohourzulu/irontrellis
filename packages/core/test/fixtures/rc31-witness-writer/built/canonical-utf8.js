/** Shared scalar emission for canonical records and authenticated source events. */
export class EncodingFallback extends Error {
}
const HEX2 = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, "0"));
/** UTF-8 of a borrowed string, with the record encoder's optional quote and C0 escapes.
 * The destination may flush at any byte boundary. No substring or encoded copy is retained. */
export function emitRecordString(value, quoted, byte) {
    if (quoted)
        byte(34);
    for (let i = 0; i < value.length; i++) {
        const cp = value.codePointAt(i);
        if (quoted && (cp === 34 || cp === 92)) {
            byte(92);
            byte(cp);
        }
        else if (quoted && cp < 32) {
            byte(92);
            byte(117);
            byte(48);
            byte(48);
            byte(HEX2[cp].charCodeAt(0));
            byte(HEX2[cp].charCodeAt(1));
        }
        else if (cp < 128)
            byte(cp);
        else if (cp < 2048) {
            byte(192 | (cp >> 6));
            byte(128 | (cp & 63));
        }
        else {
            if (cp >= 0xd800 && cp <= 0xdfff)
                throw new EncodingFallback();
            if (cp < 65536)
                byte(224 | (cp >> 12));
            else {
                i++;
                byte(240 | (cp >> 18));
                byte(128 | ((cp >> 12) & 63));
            }
            byte(128 | ((cp >> 6) & 63));
            byte(128 | (cp & 63));
        }
    }
    if (quoted)
        byte(34);
}
/** Protocol integers can be emitted with no decimal string, including at zero staging headroom. */
export function emitInteger(value, byte) {
    if (typeof value === "number") {
        if (value < 0) {
            byte(45);
            value = -value;
        }
        emitSafeMagnitude(value, byte);
        return;
    }
    if (value < 0n) {
        byte(45);
        value = -value;
    }
    let place = 1n;
    while (place * 10n <= value)
        place *= 10n;
    while (place > 0n) {
        byte(48 + Number(value / place));
        value %= place;
        place /= 10n;
    }
}
/** The canonical encoder validates numbers as safe integers before delivering them. */
function emitSafeMagnitude(value, byte) {
    const prefix = Math.floor(value / 10);
    if (prefix > 0)
        emitSafeMagnitude(prefix, byte);
    byte(48 + (value - prefix * 10));
}
//# sourceMappingURL=canonical-utf8.js.map