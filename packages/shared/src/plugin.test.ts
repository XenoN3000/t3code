import * as NodeServices from "@effect/platform-node/NodeServices";
import { it } from "@effect/vitest";
import type { ExternalEditorDescriptor } from "@t3tools/contracts/editor";
import type { PluginCommandContribution } from "@t3tools/contracts/plugin";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import { describe, expect } from "vite-plus/test";

import { resolveEditorCommand } from "./editor.ts";
import * as HostProcess from "./HostProcess.ts";
import { createChatMarkdownSanitizeSchema, rehypeNormalizeLocalFileLinks } from "./markdownHast.ts";
import {
  decodePluginBridgeNotificationExit,
  decodePluginBridgeRequest,
  decodePluginBridgeResponseExit,
  hasPluginBridgePermission,
  isAllowedPluginExternalUrl,
  PLUGIN_BRIDGE_CHANNEL,
  PLUGIN_BRIDGE_VERSION,
  PLUGIN_STORAGE_MAX_VALUE_BYTES,
  requiredPermissionForPluginBridgeMethod,
} from "./pluginBridge.ts";
import {
  buildPluginCommandArgv,
  manifestToPluginDescriptor,
  parsePluginManifestJson,
} from "./pluginManifest.ts";
import {
  buildPluginRelayHtml,
  injectPluginCsp,
  injectPluginDocumentBootstrap,
  normalizePluginAssetCspPrefix,
  PLUGIN_IFRAME_SANDBOX,
  pluginContentSecurityPolicy,
  readPluginCsp,
} from "./pluginSandbox.ts";

const rscodeEditor: ExternalEditorDescriptor = {
  id: "rscode",
  label: "RSCode",
  commands: ["rscode"],
  baseArgs: ["--reuse-window"],
  launchStyle: "goto",
  remoteScheme: "rscode",
  pluginId: "rscode-tools",
};

describe("plugin manifest parser", () => {
  it("parses valid manifests, normalizes ./ relative paths, and builds runtime descriptors", () => {
    const result = parsePluginManifestJson(
      JSON.stringify({
        apiVersion: 1,
        id: "rscode-tools",
        name: "RSCode Tools",
        version: "0.2.0",
        permissions: ["context:read", "notifications"],
        csp: {
          connectDomains: ["https://api.example.com"],
        },
        editors: [
          {
            id: "rscode",
            label: "RSCode",
            commands: ["rscode"],
            launchStyle: "goto",
            remoteScheme: "rscode",
            icon: "./assets/rscode.svg",
          },
        ],
        panels: [
          {
            id: "inspector",
            title: "Inspector",
            location: "right-panel",
            entry: "./ui/index.html",
            icon: "./assets/panel.svg",
          },
        ],
        commands: [
          {
            id: "doctor",
            label: "Doctor",
            command: "openspec",
            baseArgs: ["doctor", "--json"],
          },
        ],
      }),
      { expectedPluginId: "rscode-tools", filePath: "/plugins/rscode-tools/plugin.json" },
    );

    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(result.manifest.editors[0]?.icon).toBe("assets/rscode.svg");
    expect(result.manifest.panels[0]?.entry).toBe("ui/index.html");

    const descriptor = manifestToPluginDescriptor(result.manifest, {
      enabled: true,
      directoryPath: "/plugins/rscode-tools",
    });
    expect(descriptor.enabled).toBe(true);
    expect(descriptor.editors).toEqual([
      {
        pluginId: "rscode-tools",
        id: "rscode",
        label: "RSCode",
        commands: ["rscode"],
        launchStyle: "goto",
        remoteScheme: "rscode",
        iconRelativePath: "assets/rscode.svg",
      },
    ]);
    expect(descriptor.panels).toEqual([
      {
        pluginId: "rscode-tools",
        id: "inspector",
        title: "Inspector",
        location: "right-panel",
        entry: "ui/index.html",
        iconRelativePath: "assets/panel.svg",
      },
    ]);
    expect(descriptor.commands).toEqual([
      {
        pluginId: "rscode-tools",
        id: "doctor",
        label: "Doctor",
        command: "openspec",
        baseArgs: ["doctor", "--json"],
        timeoutMs: 30_000,
      },
    ]);
  });

  it("builds argv for declared commands and rejects adversarial arg-smuggling inputs", () => {
    const initCmd: PluginCommandContribution = {
      id: "init",
      label: "Init",
      command: "openspec",
      baseArgs: ["init", "--no-animation"],
      timeoutMs: 30_000,
      params: [
        { name: "tools", kind: "flag", flag: "--tools", valueKind: "stringList", format: "slug" },
        { name: "noCopilotCloud", kind: "flag", flag: "--no-copilot-cloud", valueKind: "boolean" },
      ],
    };
    expect(
      buildPluginCommandArgv(initCmd, {
        tools: ["claude", "codex"],
        noCopilotCloud: true,
      }),
    ).toEqual({
      ok: true,
      argv: ["init", "--no-animation", "--tools", "claude,codex", "--no-copilot-cloud"],
    });
    expect(buildPluginCommandArgv(initCmd, { tools: [], noCopilotCloud: false })).toEqual({
      ok: true,
      argv: ["init", "--no-animation"],
    });

    const statusCmd: PluginCommandContribution = {
      id: "status",
      label: "Status",
      command: "openspec",
      baseArgs: ["status", "--json"],
      timeoutMs: 30_000,
      params: [
        { name: "change", kind: "flag", flag: "--change", valueKind: "string", format: "slug" },
      ],
    };
    expect(buildPluginCommandArgv(statusCmd, { change: "plugin-workspace" })).toEqual({
      ok: true,
      argv: ["status", "--json", "--change", "plugin-workspace"],
    });

    const validateCmd: PluginCommandContribution = {
      id: "validate",
      label: "Validate",
      command: "openspec",
      baseArgs: ["validate", "--json", "--no-interactive"],
      timeoutMs: 30_000,
      params: [
        { name: "all", kind: "flag", flag: "--all", valueKind: "boolean" },
        { name: "strict", kind: "flag", flag: "--strict", valueKind: "boolean" },
        {
          name: "report",
          kind: "flag",
          flag: "--report",
          valueKind: "enum",
          values: ["findings", "summary"],
          equalsStyle: true,
        },
        { name: "target", kind: "positional", format: "slug" },
      ],
    };
    expect(
      buildPluginCommandArgv(validateCmd, {
        all: false,
        strict: true,
        report: "findings",
        target: "add-auth",
      }),
    ).toEqual({
      ok: true,
      argv: ["validate", "--json", "--no-interactive", "--strict", "--report=findings", "add-auth"],
    });

    const archiveCmd: PluginCommandContribution = {
      id: "archive",
      label: "Archive",
      command: "openspec",
      baseArgs: ["archive", "-y", "--json"],
      timeoutMs: 30_000,
      params: [{ name: "change", kind: "positional", required: true, format: "slug" }],
    };
    expect(buildPluginCommandArgv(archiveCmd, { change: "add-auth" })).toEqual({
      ok: true,
      argv: ["archive", "-y", "--json", "add-auth"],
    });

    // Adversarial inputs
    expect(buildPluginCommandArgv(archiveCmd, {}).ok).toBe(false);
    expect(buildPluginCommandArgv(archiveCmd, { change: "--force" }).ok).toBe(false);
    expect(buildPluginCommandArgv(archiveCmd, { change: "ok", extra: "bad" }).ok).toBe(false);
    expect(buildPluginCommandArgv(archiveCmd, { change: "bad\0slug" }).ok).toBe(false);
    expect(buildPluginCommandArgv(archiveCmd, { change: "bad\nslug" }).ok).toBe(false);
    expect(buildPluginCommandArgv(archiveCmd, { change: "bad\rslug" }).ok).toBe(false);
    expect(buildPluginCommandArgv(archiveCmd, { change: "Bad_Slug!" }).ok).toBe(false);
    expect(buildPluginCommandArgv(archiveCmd, { change: "a".repeat(257) }).ok).toBe(false);
    expect(buildPluginCommandArgv(validateCmd, { report: "xml" }).ok).toBe(false);
    expect(buildPluginCommandArgv(initCmd, { tools: ["claude,codex"] }).ok).toBe(false);
    expect(buildPluginCommandArgv(initCmd, { tools: ["ok", "bad\nid"] }).ok).toBe(false);

    // Explicit positional values allowlist may permit a dash-prefixed token
    const dashEnumCmd: PluginCommandContribution = {
      id: "read-stdin-marker",
      label: "Marker",
      command: "openspec",
      baseArgs: ["show"],
      timeoutMs: 30_000,
      params: [{ name: "target", kind: "positional", values: ["-"] }],
    };
    expect(buildPluginCommandArgv(dashEnumCmd, { target: "-" })).toEqual({
      ok: true,
      argv: ["show", "-"],
    });
    expect(buildPluginCommandArgv(dashEnumCmd, { target: "--exec" }).ok).toBe(false);
  });

  it("reports diagnostics for size limits, bad JSON, directory mismatches, and schema errors", () => {
    const oversized = parsePluginManifestJson("{}", { maxBytes: 1 });
    expect(oversized.ok).toBe(false);

    const invalidJson = parsePluginManifestJson("{not-json", { directoryName: "broken" });
    expect(invalidJson.ok).toBe(false);

    const mismatch = parsePluginManifestJson(
      JSON.stringify({ id: "actual-id", name: "Actual", version: "1.0.0" }),
      { expectedPluginId: "folder-id" },
    );
    expect(mismatch.ok).toBe(false);
    if (!mismatch.ok) {
      expect(mismatch.diagnostics[0]?.phase).toBe("discovery");
    }

    const builtInConflict = parsePluginManifestJson(
      JSON.stringify({
        id: "override-plugin",
        name: "Override",
        version: "1.0.0",
        editors: [{ id: "vscode", label: "VS Code", commands: ["code"] }],
      }),
    );
    expect(builtInConflict.ok).toBe(false);
  });
});

describe("plugin sandbox & CSP", () => {
  it("builds strict opaque-origin sandbox & token-scoped asset CSP without allow-same-origin", () => {
    expect(PLUGIN_IFRAME_SANDBOX).not.toContain("allow-same-origin");
    expect(PLUGIN_IFRAME_SANDBOX).not.toContain("allow-top-navigation");

    expect(
      normalizePluginAssetCspPrefix(
        "https://app.example.com:3773/api/assets/tok.sig/ui/nested/index.html?x=1",
      ),
    ).toBe("https://app.example.com:3773/api/assets/tok.sig/");
    expect(
      normalizePluginAssetCspPrefix("https://app.example.com/api/other/file.js"),
    ).toBeUndefined();
    expect(normalizePluginAssetCspPrefix("javascript:alert(1)")).toBeUndefined();

    const csp = readPluginCsp({
      connectDomains: ["https://api.example.com", "javascript:alert(1)"],
      resourceDomains: ["https://cdn.example.com"],
    });
    expect(csp).toEqual({
      connectDomains: ["https://api.example.com"],
      resourceDomains: ["https://cdn.example.com"],
    });

    const policy = pluginContentSecurityPolicy(csp, {
      assetPrefixUrl: "http://127.0.0.1:3773/api/assets/signed.tok/ui/index.html",
    });
    expect(policy).toContain("default-src 'none'");
    expect(policy).toContain(
      "script-src 'unsafe-inline' http://127.0.0.1:3773/api/assets/signed.tok/ https://cdn.example.com",
    );
    expect(policy).toContain("connect-src https://api.example.com");
    expect(policy).not.toContain("'self'");

    const html = injectPluginDocumentBootstrap(
      injectPluginCsp("<!doctype html><html><body>hi</body></html>", undefined),
      { initialTheme: "dark" },
    );
    expect(html).toContain('<meta http-equiv="Content-Security-Policy"');
    expect(html).toContain("colorScheme");
    expect(html.indexOf("Content-Security-Policy")).toBeLessThan(html.indexOf("<script>"));
  });
});

describe("plugin postMessage bridge", () => {
  it("validates requests, permission mapping, external URLs, and storage caps", () => {
    const req = decodePluginBridgeRequest({
      channel: PLUGIN_BRIDGE_CHANNEL,
      version: PLUGIN_BRIDGE_VERSION,
      kind: "request",
      id: "req-1",
      method: "showToast",
      params: { message: "Build succeeded", tone: "success" },
    });
    expect(req?.method).toBe("showToast");

    expect(requiredPermissionForPluginBridgeMethod("getTheme")).toBeNull();
    expect(requiredPermissionForPluginBridgeMethod("showToast")).toBe("notifications");
    expect(hasPluginBridgePermission(["context:read"], "getTheme")).toBe(true);
    expect(hasPluginBridgePermission(["context:read"], "showToast")).toBe(false);
    expect(hasPluginBridgePermission(["notifications"], "showToast")).toBe(true);

    expect(isAllowedPluginExternalUrl("https://docs.example.com/plugin")).toBe(true);
    expect(isAllowedPluginExternalUrl("javascript:alert(1)")).toBe(false);
    expect(isAllowedPluginExternalUrl("https://user:pass@example.com")).toBe(false);

    expect(
      decodePluginBridgeRequest({
        channel: PLUGIN_BRIDGE_CHANNEL,
        version: PLUGIN_BRIDGE_VERSION,
        kind: "request",
        id: "req-2",
        method: "openExternal",
        params: { url: "file:///etc/passwd" },
      }),
    ).toBeUndefined();

    expect(
      decodePluginBridgeRequest({
        channel: PLUGIN_BRIDGE_CHANNEL,
        version: PLUGIN_BRIDGE_VERSION,
        kind: "request",
        id: "req-3",
        method: "storageSet",
        params: { key: "k", value: "a".repeat(PLUGIN_STORAGE_MAX_VALUE_BYTES + 1) },
      }),
    ).toBeUndefined();

    expect(
      decodePluginBridgeResponseExit({
        channel: PLUGIN_BRIDGE_CHANNEL,
        version: PLUGIN_BRIDGE_VERSION,
        kind: "response",
        id: "req-1",
        ok: true,
        result: { ok: true },
      })._tag,
    ).toBe("Success");

    expect(
      decodePluginBridgeNotificationExit({
        channel: PLUGIN_BRIDGE_CHANNEL,
        version: PLUGIN_BRIDGE_VERSION,
        kind: "notification",
        event: "themeChanged",
        payload: { theme: "dark" },
      })._tag,
    ).toBe("Success");

    expect(requiredPermissionForPluginBridgeMethod("listProjects")).toBe("context:read");
    expect(requiredPermissionForPluginBridgeMethod("workspaceListEntries")).toBe("workspace:read");
    expect(requiredPermissionForPluginBridgeMethod("workspaceReadFile")).toBe("workspace:read");
    expect(requiredPermissionForPluginBridgeMethod("workspaceWriteFile")).toBe("workspace:write");
    expect(requiredPermissionForPluginBridgeMethod("runCommand")).toBe("commands:run");

    expect(
      decodePluginBridgeRequest({
        channel: PLUGIN_BRIDGE_CHANNEL,
        version: PLUGIN_BRIDGE_VERSION,
        kind: "request",
        id: "req-lp",
        method: "listProjects",
      })?.method,
    ).toBe("listProjects");

    const listEntriesReq = decodePluginBridgeRequest({
      channel: PLUGIN_BRIDGE_CHANNEL,
      version: PLUGIN_BRIDGE_VERSION,
      kind: "request",
      id: "req-wle",
      method: "workspaceListEntries",
    });
    expect(listEntriesReq?.method).toBe("workspaceListEntries");
    expect(listEntriesReq?.params).toEqual({});

    expect(
      decodePluginBridgeRequest({
        channel: PLUGIN_BRIDGE_CHANNEL,
        version: PLUGIN_BRIDGE_VERSION,
        kind: "request",
        id: "req-wrf",
        method: "workspaceReadFile",
        params: { relativePath: "openspec/config.yaml", allowMissing: true },
      })?.method,
    ).toBe("workspaceReadFile");

    expect(
      decodePluginBridgeRequest({
        channel: PLUGIN_BRIDGE_CHANNEL,
        version: PLUGIN_BRIDGE_VERSION,
        kind: "request",
        id: "req-wwf",
        method: "workspaceWriteFile",
        params: {
          cwd: "/repo",
          relativePath: "openspec/changes/x/tasks.md",
          contents: "- [x] Done\n",
          ifRevisions: ["rev-1"],
        },
      })?.method,
    ).toBe("workspaceWriteFile");

    expect(
      decodePluginBridgeRequest({
        channel: PLUGIN_BRIDGE_CHANNEL,
        version: PLUGIN_BRIDGE_VERSION,
        kind: "request",
        id: "req-rc",
        method: "runCommand",
        params: {
          commandId: "validate",
          cwd: "/repo",
          params: { strict: true, target: "add-auth" },
        },
      })?.method,
    ).toBe("runCommand");

    expect(
      decodePluginBridgeResponseExit({
        channel: PLUGIN_BRIDGE_CHANNEL,
        version: PLUGIN_BRIDGE_VERSION,
        kind: "response",
        id: "req-wwf",
        ok: false,
        error: { code: "CONFLICT", message: "File changed on disk." },
      })._tag,
    ).toBe("Success");
  });
});

describe("generalized markdown editor links", () => {
  it("normalizes and allows custom plugin goto schemes when descriptors are supplied", () => {
    const schema = createChatMarkdownSanitizeSchema([rscodeEditor]);
    expect(schema.protocols?.href).toContain("rscode");

    const tree = {
      type: "element",
      tagName: "a",
      properties: { href: "rscode://file/repo/src/main.ts:12:4" },
      children: [],
    };
    rehypeNormalizeLocalFileLinks({ editors: [rscodeEditor] })(tree);
    expect(tree.properties.href).toBe("rscode://file/repo/src/main.ts:12:4");
  });
});

it.layer(NodeServices.layer)("generalized resolveEditorCommand", (it) => {
  it.effect.skipIf(HostProcess.Platform.defaultValue() === "win32")(
    "resolves plugin-contributed editors on PATH without membership in static EDITORS",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const binDir = yield* fs.makeTempDirectoryScoped();
        const exePath = path.join(binDir, "rscode");
        yield* fs.writeFileString(exePath, "#!/bin/sh\nexit 0\n");
        yield* fs.chmod(exePath, 0o755);

        const resolved = yield* resolveEditorCommand(rscodeEditor, { PATH: binDir });
        expect(Option.isSome(resolved)).toBe(true);
        if (Option.isSome(resolved)) {
          expect(resolved.value).toEqual({
            command: "rscode",
            baseArgs: ["--reuse-window"],
          });
        }
      }),
  );
});

describe("buildPluginRelayHtml", () => {
  it("isolates plugin frames without allow-same-origin and forwards only frame.contentWindow traffic", () => {
    const html = buildPluginRelayHtml(
      "https://env.test/api/assets/tok/ui/index.html",
      "secret-</script>",
    );
    expect(html).not.toContain("secret-</script>");

    const script = /<script>([\s\S]*)<\/script>/.exec(html)![1]!;
    const relayed: Array<unknown> = [];
    const frameMessages: Array<unknown> = [];
    const attributes = new Map<string, string>();
    const listeners = new Map<string, (event: unknown) => void>();
    const frameWindow = { postMessage: (msg: unknown) => frameMessages.push(msg) };
    const frame = {
      contentWindow: frameWindow,
      src: "",
      setAttribute: (k: string, v: string) => attributes.set(k, v),
      addEventListener: (type: string, fn: (event: unknown) => void) =>
        listeners.set(`frame:${type}`, fn),
    };
    const hostWindow = {
      ReactNativeWebView: {
        postMessage: (raw: string) => relayed.push(JSON.parse(raw)),
      },
      addEventListener: (type: string, fn: (event: unknown) => void) => listeners.set(type, fn),
      __t3PluginReceive: undefined as ((m: unknown) => void) | undefined,
    };

    new Function("window", "document", script)(hostWindow, {
      createElement: () => frame,
      body: { append: () => {} },
    });

    expect(attributes.get("sandbox")).toBe(PLUGIN_IFRAME_SANDBOX);
    expect(attributes.get("sandbox")).not.toContain("allow-same-origin");
    expect(attributes.get("referrerpolicy")).toBe("no-referrer");

    listeners.get("frame:load")!({});
    listeners.get("message")!({ source: { spoof: true }, data: { method: "spoof" } });
    listeners.get("message")!({ source: frameWindow, data: { method: "getTheme" } });
    listeners.get("message")!({ source: hostWindow, data: { t3Host: { ok: true } } });
    hostWindow.__t3PluginReceive?.({ event: "themeChanged" });
    listeners.get("frame:load")!({});

    expect(relayed).toEqual([
      { secret: "secret-</script>", message: { t3: "loaded" } },
      { secret: "secret-</script>", message: { method: "getTheme" } },
      { secret: "secret-</script>", message: { t3: "navigated" } },
    ]);
    expect(frameMessages).toEqual([{ ok: true }, { event: "themeChanged" }]);
  });
});
