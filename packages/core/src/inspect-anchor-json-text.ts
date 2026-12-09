/** Private syntax-text reduction only. This is not a JSON parser or a validation/authority substitute. */
export class CompactAnchorJsonText {
  #quoted = false;
  #escaped = false;
  #outsideWhitespace = false;
  #input = 0;
  #output = 0;
  #largestFragment = 0;
  push(source: string): string {
    let result = '', start = 0;
    for (let at = 0; at < source.length; at++) {
      const code = source.charCodeAt(at);
      if (this.#quoted) {
        if (this.#escaped) this.#escaped = false;
        else if (code === 92) this.#escaped = true;
        else if (code === 34) this.#quoted = false;
      } else if (code === 32 || code === 9 || code === 10 || code === 13) {
        // Keep ONE separator: deleting it could change invalid "1 2" or "tr ue" into valid tokens.
        if (!this.#outsideWhitespace) result += source.slice(start, at) + ' ';
        start = at + 1; this.#outsideWhitespace = true;
      } else {
        this.#outsideWhitespace = false;
        if (code === 34) this.#quoted = true;
      }
    }
    result += source.slice(start);
    this.#input += source.length; this.#output += result.length;
    this.#largestFragment = Math.max(this.#largestFragment, result.length);
    return result;
  }
  stats() { return Object.freeze({ inputCodeUnits: this.#input, outputCodeUnits: this.#output, maximumFragmentCodeUnits: this.#largestFragment }); }
}
