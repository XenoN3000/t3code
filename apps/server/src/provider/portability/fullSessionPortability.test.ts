import { describe, expect, it } from "@effect/vitest";
import * as NodeServices from "@effect/platform-node/NodeServices";
import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import { isSafeRelativeAuthPath } from "@t3tools/contracts/providerPortability";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import * as SecretResolver from "@t3tools/secret-provider-core/server/SecretResolver";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";

import {
  captureFullSessionBundle,
  getFullSessionEligibility,
  restoreFullSessionBundle,
} from "./fullSessionPortability.ts";

describe("fullSessionPortability", () => {
  it("validates relative auth paths and rejects traversal", () => {
    expect(isSafeRelativeAuthPath("auth.json")).toBe(true);
    expect(isSafeRelativeAuthPath("opencode/auth.json")).toBe(true);
    expect(isSafeRelativeAuthPath("../auth.json")).toBe(false);
    expect(isSafeRelativeAuthPath("/etc/passwd")).toBe(false);
    expect(isSafeRelativeAuthPath("a\\b.json")).toBe(false);
    expect(isSafeRelativeAuthPath("C:/auth.json")).toBe(false);
    expect(isSafeRelativeAuthPath("./auth.json")).toBe(false);
    expect(isSafeRelativeAuthPath("auth\0.json")).toBe(false);
  });

  it("reports full-session eligibility for built-in drivers and keeps unknown drivers off", () => {
    const codex = getFullSessionEligibility(ProviderDriverKind.make("codex"));
    expect(codex.canExportFullSession).toBe(true);
    expect(codex.fullSessionRequiresRotatingWarning).toBe(true);

    const opencode = getFullSessionEligibility(ProviderDriverKind.make("opencode"));
    expect(opencode.canExportFullSession).toBe(true);
    expect(opencode.fullSessionRequiresRotatingWarning).toBe(false);

    const custom = getFullSessionEligibility(ProviderDriverKind.make("acpRegistry"));
    expect(custom.canExportFullSession).toBe(false);
  });

  it.effect(
    "captures Codex auth.json and ambient OPENAI_API_KEY, skips symlinks, and restores into an isolated home",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const tempRoot = yield* fs.makeTempDirectoryScoped({ prefix: "t3-full-session-" });
        const fakeHome = path.join(tempRoot, "home");
        const fakeCodexHome = path.join(fakeHome, ".codex");
        const destStateDir = path.join(tempRoot, "dest-state");
        yield* fs.makeDirectory(fakeCodexHome, { recursive: true });
        yield* fs.writeFileString(
          path.join(fakeCodexHome, "auth.json"),
          JSON.stringify({ tokens: { refresh_token: "synthetic-refresh-token" } }),
        );

        const captured = yield* captureFullSessionBundle({
          driver: ProviderDriverKind.make("codex"),
          instanceId: ProviderInstanceId.make("codex-src"),
          config: {},
          environment: undefined,
          includeFullSession: true,
          includeResolvedVaultSecrets: false,
          hostEnv: { OPENAI_API_KEY: "sk-ambient-synthetic-1234" },
          homeDir: fakeHome,
        });

        expect(captured.bundle).toBeDefined();
        expect(captured.bundle?.rotatingSession).toBe(true);
        expect(captured.bundle?.authFiles?.length).toBe(1);
        expect(captured.bundle?.envVars).toEqual({
          OPENAI_API_KEY: "sk-ambient-synthetic-1234",
        });
        expect(captured.redactValues).toContain("sk-ambient-synthetic-1234");

        const restored = yield* restoreFullSessionBundle({
          stateDir: destStateDir,
          driver: ProviderDriverKind.make("codex"),
          instanceId: ProviderInstanceId.make("codex-dest"),
          bundle: captured.bundle!,
          existingConfig: {},
          existingEnvironment: undefined,
        });

        expect(restored.isolatedHomeDir).toBeDefined();
        expect(restored.configPatch.homePath).toBe(restored.isolatedHomeDir);
        const restoredAuth = yield* fs.readFileString(
          path.join(restored.isolatedHomeDir!, "auth.json"),
        );
        expect(restoredAuth).toContain("synthetic-refresh-token");
        expect(restored.environment?.find((v) => v.name === "CODEX_HOME")?.value).toBe(
          restored.isolatedHomeDir,
        );
        expect(restored.environment?.find((v) => v.name === "OPENAI_API_KEY")?.value).toBe(
          "sk-ambient-synthetic-1234",
        );

        const symlinkHome = path.join(tempRoot, "symlink-home");
        const symlinkCodex = path.join(symlinkHome, ".codex");
        yield* fs.makeDirectory(symlinkCodex, { recursive: true });
        yield* fs.symlink(
          path.join(fakeCodexHome, "auth.json"),
          path.join(symlinkCodex, "auth.json"),
        );
        const skippedSymlink = yield* captureFullSessionBundle({
          driver: ProviderDriverKind.make("codex"),
          instanceId: ProviderInstanceId.make("codex-sym"),
          config: {},
          environment: undefined,
          includeFullSession: true,
          includeResolvedVaultSecrets: false,
          hostEnv: {},
          homeDir: symlinkHome,
        });
        expect(skippedSymlink.bundle).toBeUndefined();
      }).pipe(Effect.scoped, Effect.provide(NodeServices.layer)),
  );

  it.effect(
    "captures OpenCode auth.json + serverPassword and snapshots resolved vault secret values",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const tempRoot = yield* fs.makeTempDirectoryScoped({ prefix: "t3-full-session-vault-" });
        const xdgData = path.join(tempRoot, "xdg-data");
        yield* fs.makeDirectory(path.join(xdgData, "opencode"), { recursive: true });
        yield* fs.writeFileString(
          path.join(xdgData, "opencode", "auth.json"),
          JSON.stringify({ provider: { type: "api", key: "synthetic-opencode-key" } }),
        );

        const vaultRef = {
          provider: SecretProviderId.make("1password"),
          reference: SecretReferencePath.make("op://Private/Anthropic/api-key"),
        };
        const resolverLayer = Layer.succeed(SecretResolver.SecretResolver, {
          read: (refs) =>
            Effect.succeed(
              refs.map((ref) =>
                ref.reference === vaultRef.reference ? "sk-resolved-from-vault-9999" : undefined,
              ),
            ),
          invalidate: () => Effect.void,
          label: () => Effect.succeed("1Password"),
        });

        const captured = yield* captureFullSessionBundle({
          driver: ProviderDriverKind.make("opencode"),
          instanceId: ProviderInstanceId.make("opencode-src"),
          config: { serverPassword: "synthetic-server-pass" },
          environment: [
            {
              name: ProviderInstanceEnvironmentVariableName.make("OPENCODE_CUSTOM_KEY"),
              value: vaultRef,
              sensitive: true,
              valueRedacted: false,
            },
          ],
          includeFullSession: true,
          includeResolvedVaultSecrets: true,
          hostEnv: { XDG_DATA_HOME: xdgData },
          homeDir: tempRoot,
        }).pipe(Effect.provide(resolverLayer));

        expect(captured.bundle?.rotatingSession).toBe(false);
        expect(captured.bundle?.authFiles?.[0]?.targetRoot).toBe("xdg_data");
        expect(captured.bundle?.configFields).toEqual({
          serverPassword: "synthetic-server-pass",
        });
        expect(captured.bundle?.resolvedSecrets).toEqual([
          {
            reference: vaultRef,
            envVarName: "OPENCODE_CUSTOM_KEY",
            value: "sk-resolved-from-vault-9999",
          },
        ]);

        const restored = yield* restoreFullSessionBundle({
          stateDir: path.join(tempRoot, "dest-state"),
          driver: ProviderDriverKind.make("opencode"),
          instanceId: ProviderInstanceId.make("opencode-dest"),
          bundle: captured.bundle!,
          existingConfig: {},
          existingEnvironment: undefined,
        });

        expect(restored.configPatch.serverPassword).toBe("synthetic-server-pass");
        expect(restored.environment?.find((v) => v.name === "OPENCODE_CUSTOM_KEY")?.value).toBe(
          "sk-resolved-from-vault-9999",
        );
        expect(restored.environment?.find((v) => v.name === "XDG_DATA_HOME")?.value).toBe(
          path.join(restored.isolatedHomeDir!, "xdg-data"),
        );
      }).pipe(Effect.scoped, Effect.provide(NodeServices.layer)),
  );
});
