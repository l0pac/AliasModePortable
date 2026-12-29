import { expect, test } from "bun:test";
import {
  updateSuccessAlreadyShown,
  updateBannerDismissedAtStartup,
  UPDATE_RESULT_SHOWN_KEY,
  updateResultAlreadyShown,
  updateResultId,
  describeDesktopUpdateResult,
  NATIVE_UPDATE_ERRORS,
  parseDesktopUpdateResult,
} from "./desktop-update-result.ts";
import { translate } from "./i18n.tsx";
import enUS from "./locales/en-US.json";
import ruRU from "./locales/ru-RU.json";
import zhCN from "./locales/zh-CN.json";

test("parses only safe durable desktop update results", () => {
  expect(parseDesktopUpdateResult(null)).toBeNull();
  expect(parseDesktopUpdateResult({
    state: "portable", id: "a".repeat(32), kind: "apply", result: "committed", reason: null,
  })).toEqual({ state: "portable", id: "a".repeat(32), kind: "apply", result: "committed", reason: null });
  const portable = parseDesktopUpdateResult({ state: "portable", kind: "apply", result: "restored", reason: "FILE_BUSY" });
  expect(portable).toMatchObject({ state: "portable", id: null });
  expect(updateResultId(portable!)).toBe("legacy");
  expect(updateResultAlreadyShown(portable, "legacy")).toBe(true);
  expect(updateResultAlreadyShown(portable, null)).toBe(false);
  expect(parseDesktopUpdateResult({
    state: "succeeded",
    fromVersion: "0.1.0-beta.47",
    version: "0.1.0-beta.48",
    expectedRoot: "C:\\private\\install",
  })).toEqual({
    state: "succeeded",
    fromVersion: "0.1.0-beta.47",
    version: "0.1.0-beta.48",
  });
  expect(parseDesktopUpdateResult({
    state: "installedRelaunchUnconfirmed",
    version: "0.1.0-beta.48",
  })).toEqual({
    state: "installedRelaunchUnconfirmed",
    version: "0.1.0-beta.48",
  });
  expect(parseDesktopUpdateResult({
    state: "failedOrInterrupted",
    fromVersion: "0.1.0-beta.47",
    expectedVersion: "0.1.0-beta.48",
    reason: "browserCleanup",
  })).toEqual({
    state: "failedOrInterrupted",
    fromVersion: "0.1.0-beta.47",
    expectedVersion: "0.1.0-beta.48",
    reason: "browserCleanup",
  });
});

test("committed Portable attempts show once without dismissal and restored attempts wait for dismissal", () => {
  const prefs = new Map<string, string>();
  const start = (id: string, kind: "apply" | "rollback", result: "committed" | "restored") =>
    updateBannerDismissedAtStartup({ state: "portable", id, kind, result, reason: null },
      key => prefs.get(key) ?? null, (key, value) => prefs.set(key, value));
  for (const kind of ["apply", "rollback"] as const) {
    for (const id of ["a".repeat(32), "b".repeat(32)]) {
      expect(start(id, kind, "committed")).toBe(false);
      expect(start(id, kind, "committed")).toBe(true);
    }
    const restored = "c".repeat(32);
    expect(start(restored, kind, "restored")).toBe(false);
    expect(start(restored, kind, "restored")).toBe(false);
    prefs.set(UPDATE_RESULT_SHOWN_KEY, restored);
    expect(start(restored, kind, "restored")).toBe(true);
  }
});

test("identical installer errors are distinct attempts even with an old dismissal cookie", () => {
  const failure = { state: "failedOrInterrupted", fromVersion: "1", expectedVersion: "2", reason: "browserCleanup" } as const;
  expect(updateResultId(failure)).toBeNull();
  for (let launch = 0; launch < 2; launch++) {
    expect(updateBannerDismissedAtStartup(failure, () => "failure:1:2:browserCleanup",
      () => { throw Error("cannot persist an installer failure"); })).toBe(false);
  }
  expect(updateResultAlreadyShown({ state: "installedRelaunchUnconfirmed", version: "2" }, "relaunch:2")).toBe(false);
});

test("rejects malformed or unknown durable update results", () => {
  for (const value of [
    undefined,
    {},
    { state: "succeeded", version: "0.1.0-beta.48" },
    { state: "installedRelaunchUnconfirmed", version: "" },
    {
      state: "failedOrInterrupted",
      fromVersion: "0.1.0-beta.47",
      expectedVersion: "0.1.0-beta.48",
      reason: "privateDiagnostic",
    },
  ]) {
    expect(() => parseDesktopUpdateResult(value)).toThrow("AliasMode returned an invalid update result.");
  }
});


// Mock t function that does simple interpolation
const mockT = (key: string, values?: Record<string, string>): string => {
  let result = key;
  if (values) {
    for (const [k, v] of Object.entries(values)) {
      result = result.replace(`{${k}}`, v);
    }
  }
  return result;
};

test("describes confirmed, unconfirmed, and failed updates without private diagnostics", () => {
  expect(describeDesktopUpdateResult({
    state: "succeeded",
    fromVersion: "0.1.0-beta.47",
    version: "0.1.0-beta.48",
  }, mockT)).toEqual({
    tone: "success",
    title: "AliasMode 0.1.0-beta.48 installed successfully.",
    detail: "Updated from 0.1.0-beta.47 and verified the installed app after restart.",
  });
  expect(describeDesktopUpdateResult({
    state: "installedRelaunchUnconfirmed",
    version: "0.1.0-beta.48",
  }, mockT).detail).toContain("launch it from Windows Start");
  expect(describeDesktopUpdateResult({
    state: "failedOrInterrupted",
    fromVersion: "0.1.0-beta.47",
    expectedVersion: "0.1.0-beta.48",
    reason: "installationUnconfirmed",
  }, mockT).detail).toContain("full offline installer without uninstalling");
});

const tables = {
  "en-US": enUS as Record<string, string>,
  "ru-RU": ruRU as Record<string, string>,
  "zh-CN": zhCN as Record<string, string>,
};

test("lists every error text the native updater can return", async () => {
  const rust = (await Bun.file(new URL("../src-tauri/src/releases.rs", import.meta.url)).text()).split("#[cfg(test)]")[0]!;
  const native = [...new Set([...rust.matchAll(/"((?:AliasMode|The update|An update)[^"{}]*\.)"/g)].map((match) => match[1]!))];
  expect(native.toSorted()).toEqual([...NATIVE_UPDATE_ERRORS].toSorted());
});

test("translates every native updater error in English, Russian and Chinese", () => {
  for (const message of NATIVE_UPDATE_ERRORS) {
    expect(translate(tables, "en-US", message)).toBe(message);
    for (const language of ["ru-RU", "zh-CN"]) {
      const translated = translate(tables, language, message);
      expect(translated).not.toBe(message);
      expect(translated.length).toBeGreaterThan(0);
    }
  }
});

test("names the download step, not the check, when a download fails", () => {
  const downloadErrors = NATIVE_UPDATE_ERRORS.filter((message) => /update download|downloaded update/.test(message));
  expect(downloadErrors).toHaveLength(3);
  for (const message of downloadErrors) {
    expect(message).not.toContain("could not check");
    expect(message).toContain("Your browsers are still open.");
  }
  expect(translate(tables, "ru-RU", "The update download was interrupted. Your browsers are still open. Try again."))
    .toBe("Загрузка обновления прервана. Браузеры остаются открытыми. Повторите попытку.");
  expect(translate(tables, "zh-CN", "The update download stopped because no data arrived for 1 minute. Your browsers are still open. Check your connection and try again."))
    .toBe("更新下载已停止，因为 1 分钟内没有收到数据。浏览器仍保持打开。请检查网络连接后重试。");
});

test("translates the download progress size and reconnect texts", () => {
  expect(translate(tables, "en-US", "{downloaded} of {total} MB", { downloaded: "110", total: "263" })).toBe("110 of 263 MB");
  expect(translate(tables, "ru-RU", "{downloaded} of {total} MB", { downloaded: "110", total: "263" })).toBe("110 из 263 МБ");
  expect(translate(tables, "zh-CN", "{downloaded} of {total} MB", { downloaded: "110", total: "263" })).toBe("110 / 263 MB");
  expect(translate(tables, "ru-RU", "Connection lost. Reconnecting…")).toBe("Соединение прервано. Повторное подключение…");
  expect(translate(tables, "zh-CN", "Connection lost. Reconnecting…")).toBe("连接中断。正在重新连接…");
});

test("a successful update shows once per version; warnings and failures always show", () => {
  const success = { state: "succeeded", fromVersion: "0.1.0-beta.79", version: "0.1.0-beta.80" } as const;
  expect(updateSuccessAlreadyShown(success, null)).toBe(false);
  expect(updateSuccessAlreadyShown(success, "0.1.0-beta.79")).toBe(false);
  expect(updateSuccessAlreadyShown(success, "0.1.0-beta.80")).toBe(true);
  expect(updateSuccessAlreadyShown({ state: "installedRelaunchUnconfirmed", version: "0.1.0-beta.80" }, "0.1.0-beta.80")).toBe(false);
  expect(updateSuccessAlreadyShown(null, "0.1.0-beta.80")).toBe(false);
});

