import { describe, expect, test } from "bun:test";
import { sanitizeFilename } from "../src/sanitize.ts";

describe("sanitizeFilename", () => {
  test("preserves normal and Swedish UTF-8 filenames", () => {
    expect(sanitizeFilename("screenshot.png")).toBe("screenshot.png");
    expect(sanitizeFilename("skärmdump-åäö.png")).toBe("skärmdump-åäö.png");
    expect(sanitizeFilename("report.2026-11-29.pdf")).toBe("report.2026-11-29.pdf");
  });

  test("strips POSIX and Windows directory traversal components", () => {
    expect(sanitizeFilename("../../etc/passwd")).toBe("passwd");
    expect(sanitizeFilename("/etc/shadow")).toBe("shadow");
    expect(sanitizeFilename("..\\..\\Windows\\System32\\cmd.exe")).toBe("cmd.exe");
    expect(sanitizeFilename("a/b/c/file.txt")).toBe("file.txt");
  });

  test("strips control characters, NUL bytes, and Unicode bidi overrides", () => {
    expect(sanitizeFilename("evil\x00.png")).toBe("evil.png");
    expect(sanitizeFilename("line\nbreak\r\t.txt")).toBe("linebreak.txt");
    // Right-to-left override attack: "report\u202egnp.exe"
    expect(sanitizeFilename("report\u202egnp.exe")).toBe("reportgnp.exe");
  });

  test("handles dotfiles, dot segments, and empty strings safely", () => {
    expect(sanitizeFilename("")).toBe("download");
    expect(sanitizeFilename(".")).toBe("download");
    expect(sanitizeFilename("..")).toBe("download");
    expect(sanitizeFilename("...")).toBe("download");
    expect(sanitizeFilename(".bashrc")).toBe("_bashrc");
    expect(sanitizeFilename("..hidden.txt")).toBe("_hidden.txt");
  });

  test("caps overly long filenames while preserving extension", () => {
    const longName = `${"å".repeat(150)}.png`;
    const result = sanitizeFilename(longName);
    expect(new TextEncoder().encode(result).byteLength).toBeLessThanOrEqual(200);
    expect(result.endsWith(".png")).toBe(true);
  });
});
