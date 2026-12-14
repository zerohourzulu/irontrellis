/**
 * MR-489 item 1 (Astra at 48a05d7a): a value read from a private file (a key file, a key reference) is never put into a user-visible
 * message whole, and never through JSON.stringify. Only a short printable string is shown, at most 40 characters of printable
 * ASCII, between quotes; anything else is named by its kind and size ("(a string of 512 characters, not shown)").
 */
export function shownValue(value) {
    if (typeof value === "string") {
        if (value.length === 0)
            return "(an empty string)";
        return /^[\x20-\x7e]{1,40}$/.test(value) ? `"${value}"` : `(a string of ${value.length} characters, not shown)`;
    }
    if (value === null)
        return "(null)";
    if (value === undefined)
        return "(missing)";
    return `(${Array.isArray(value) ? "a list" : `a ${typeof value}`}, not shown)`;
}
/** Field names from a private file: each shown as shownValue shows a value (a list of them, joined). Not for private files any more
 * (MR-491: `unknownFieldsReason`); kept for values that are not private. */
export const shownFields = (names) => names.map((n) => shownValue(n)).join(", ");
/**
 * MR-491 (Astra at 9bb195ee): a length cap is not confidentiality, since a short printable value can be secret. So nothing read from a
 * PRIVATE file (a key file, a key reference) is echoed, in a message or in structured detail: unknown field names are counted, and
 * every other defect gets a closed reason. shownValue stays for values that are not private (tool input, flags).
 */
export const unknownFieldsReason = (count) => `it has ${count} field${count === 1 ? "" : "s"} this version does not know`;
//# sourceMappingURL=shown.js.map