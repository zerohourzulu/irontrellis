/**
 * f22 step 6 (MR-193): a caught error's closed cause, for a refusal's text: its own code token (an engine code, an errno), else
 * its class name ("SyntaxError"), else "error". Never its message: a runtime or library message can carry a path, input
 * content or system text (LAYER-DESIGN-02 §5). A file error is said in plain words first ("it does not exist (ENOENT)").
 */
import { refusalShape } from "./refusal-shape.js";
const FILE_WORDS = Object.freeze({ ...refusalShape.ERRNO_TEXT, ENOTREGULAR: "it is not a regular file (a FIFO, a device or a directory)" });
export function causeToken(error) {
    const code = refusalShape.ownToken(error, "code", 64);
    if (code !== undefined)
        return Object.hasOwn(FILE_WORDS, code) && code !== "OTHER" ? `${FILE_WORDS[code]} (${code})` : code;
    const name = error instanceof Error ? error.name : undefined;
    return typeof name === "string" && /^[A-Z][A-Za-z]{2,40}$/.test(name) ? name : "error";
}
//# sourceMappingURL=cause-token.js.map