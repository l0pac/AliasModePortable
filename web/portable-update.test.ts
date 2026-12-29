import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describeDesktopUpdateResult, parseDesktopUpdateResult } from "./desktop-update-result.ts";
import { offlineNotice, parsePortableOffer, portableError } from "./portable-update.ts";
import { updateErrorCodes } from "../portable/update/contract.ts";

test("the banner and settings show the pinned digest and install only on click", () => {
  const app = readFileSync(join(import.meta.dir, "app.tsx"), "utf8");
  expect(app.match(/<PortableDetails offer=/g)).toHaveLength(2);
  expect(app).toContain("SHA-256 {offer.sha256}");
  expect(app).toContain('invoke("update_now", { onProgress, pin: { digest, sha256 } })');
  expect(app.slice(app.indexOf("const checkDesktopUpdate ="), app.indexOf("const installDesktopUpdate =")))
    .not.toContain("update_now");
  const offer = { digest: "a".repeat(64), sha256: "b".repeat(64), build: 23, size: 50408 };
  expect(parsePortableOffer({ ...offer, path: "ignored" })).toEqual(offer);
  for (const bad of [{ digest: ".." }, { sha256: "" }, { build: -1 }, { size: 0.1 }])
    expect(() => parsePortableOffer({ ...offer, ...bad })).toThrow();
});

test("Portable failures and results are localized without displaying untrusted text", () => {
  for (const locale of ["ru-RU", "zh-CN", "zh-TW"]) {
    const catalog = JSON.parse(readFileSync(join(import.meta.dir, "locales", locale + ".json"), "utf8"));
    for (const message of [offlineNotice, ...updateErrorCodes.map(portableError)]) expect(catalog[message]).toBeTruthy();
    for (const result of ["committed", "restored"]) {
      const parsed = parseDesktopUpdateResult({ state: "portable", result, kind: "apply", reason: "secret/path" });
      const summary = describeDesktopUpdateResult(parsed!, key => catalog[key]);
      expect(summary.title).toBeTruthy();
      expect(summary.detail).toBeTruthy();
      expect(summary.detail).not.toContain("secret");
      expect(summary.tone).toBe(result === "committed" ? "success" : "warning");
    }
  }
});
