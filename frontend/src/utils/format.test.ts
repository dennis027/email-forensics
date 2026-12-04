import { describe, expect, it } from "vitest";
import { defang, formatBytes } from "./format";

describe("defang", () => {
  it("breaks scheme, dots and at-signs", () => {
    expect(defang("http://paypa1-secure.xyz/login")).toBe("hxxp[://]paypa1-secure[.]xyz/login");
    expect(defang("https://a.b")).toBe("hxxps[://]a[.]b");
    expect(defang("ceo@victim-c0rp.com")).toBe("ceo[@]victim-c0rp[.]com");
  });
  it("handles empty values", () => expect(defang("")).toBe(""));
});

describe("formatBytes", () => {
  it("scales units", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
  });
});
