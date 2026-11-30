import { describe, expect, it } from "vitest";
import { CanonicalizationError, canonicalize } from "../src/index.js";

describe("RFC 8785 canonical JSON (JCS)", () => {
  it("matches the RFC 8785 section 3.3 test vector", () => {
    const input = {
      numbers: [333333333.33333329, 1e30, 4.5, 2e-3, 0.000000000000000000000000001],
      string: "\u20ac$\x0f\nA'B\"\\\\\"/",
      literals: [null, true, false],
    };
    const expected =
      '{"literals":[null,true,false],' +
      '"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],' +
      '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}';
    expect(canonicalize(input).toString("utf-8")).toBe(expected);
  });

  it("sorts object keys by UTF-16 code units (above-BMP U+1D11E precedes U+E000)", () => {
    const sample = {
      "\uE000": "bmp-private-use",
      "\u{1D11E}": "musical-symbol",
    };
    // UTF-16 code units: U+1D11E is 0xD834 0xDD1E (< 0xE000).
    expect(canonicalize(sample).toString("utf-8")).toBe(
      '{"\u{1D11E}":"musical-symbol","\uE000":"bmp-private-use"}',
    );
  });

  it("normalizes -0 to 0 and rejects non-finite numbers, undefined, and circular objects", () => {
    expect(canonicalize({ z: -0 }).toString("utf-8")).toBe('{"z":0}');
    expect(() => canonicalize(Number.NaN)).toThrow(CanonicalizationError);
    expect(() => canonicalize(Number.POSITIVE_INFINITY)).toThrow(CanonicalizationError);
    expect(() => canonicalize({ a: undefined })).toThrow(CanonicalizationError);
    expect(() => canonicalize("\ud800")).toThrow(CanonicalizationError);

    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(() => canonicalize(cyclic)).toThrow(CanonicalizationError);
  });
});
