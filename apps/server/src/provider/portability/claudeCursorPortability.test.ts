import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, expect, it, vi } from "@effect/vitest";
import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import {
  PortabilityAccountEligibility,
  PortabilitySafeSettings,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import {
  buildAccountEligibility,
  projectSafeInstanceSettings,
  resolveDriverPortability,
  resolveMethodPortability,
} from "@t3tools/provider-core/server/portability";
import { CursorDriver } from "@t3tools/provider-cursor/server";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";

import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import * as ServerConfig from "../../config.ts";
import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import { ClaudeDriver } from "../Drivers/ClaudeDriver.ts";
import {
  CredentialPortability,
  layer as credentialPortabilityLayer,
} from "./credentialPortability.ts";

const decodeSafeSettingsStrict = decodePortabilityPublicStrict(PortabilitySafeSettings);
const decodeAccountEligibilityStrict = decodePortabilityPublicStrict(PortabilityAccountEligibility);

const testLayer = credentialPortabilityLayer.pipe(
  Layer.provideMerge(
    ServerSecretStore.layer.pipe(
      Layer.provide(
        ServerConfig.layerTest(process.cwd(), { prefix: "t3-claude-cursor-portability-test-" }),
      ),
      Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
    ),
  ),
);

describe("ClaudeDriver portability", () => {
  it("keeps CLI-owned subscription, Console, and SSO logins external and disables local_host_auth", () => {
    const resolved = resolveDriverPortability(ClaudeDriver);
    expect(resolved.declared).toBe(true);
    expect(resolved.credentialExportable).toBe(false);
    expect(resolved.singleOwnerTransferSupported).toBe(false);
    expect(resolved.executionModes).toEqual(["host"]);
    expect(resolved.executionModes).not.toContain("local_host_auth");

    for (const methodId of ["claudeai", "console", "sso"] as const) {
      const method = resolveMethodPortability(ClaudeDriver, methodId);
      expect(method.declared).toBe(true);
      expect(method.credentialOwner).toBe("provider");
      expect(method.credentialExportable).toBe(false);
      expect(method.singleOwnerTransferSupported).toBe(false);
      expect(method.disposition).toBe("external_sign_in_required");
      expect(method.executionModes).toEqual(["host"]);
      expect(method.executionModes).not.toContain("local_host_auth");
      expect(method.reasons.some((reason) => reason.code === "provider_external_login")).toBe(true);
      expect(method.fallbackAlternatives.map((alt) => alt.kind)).toEqual(
        expect.arrayContaining(["sign_in", "link_account", "config_only_import"]),
      );

      const eligibility = buildAccountEligibility(ClaudeDriver, {
        instanceId: ProviderInstanceId.make(`claude-${methodId}`),
        instance: {
          displayName: `Claude ${methodId}`,
          enabled: true,
          config: {
            ...ClaudeDriver.defaultConfig(),
            binaryPath: "/usr/local/bin/claude",
            homePath: "/home/alice/.claude-work",
            launchArgs: "--chrome --api-key=sk-ant-leak",
          },
        },
        authMethodId: methodId,
        installed: true,
      });
      expect(decodeAccountEligibilityStrict(eligibility)).toEqual(eligibility);
      expect(eligibility.driver).toBe("claudeAgent");
      expect(eligibility.canExportCredential).toBe(false);
      expect(eligibility.supportedExecutionModes).toEqual(["host"]);
      expect(eligibility.supportedExecutionModes).not.toContain("local_host_auth");
    }
  });

  it("projects safe Claude settings, filters launchArgs/paths/secrets, and triggers endpoint review for custom ANTHROPIC_BASE_URL", () => {
    const routerSecret = "sk-ant-router-secret-999";
    const oauthToken = "sk-ant-oat01-do-not-export";

    const routerInstance = {
      displayName: "Claude Router",
      enabled: true,
      environment: [
        { name: "ANTHROPIC_API_KEY", value: routerSecret, sensitive: true },
        { name: "CLAUDE_CODE_OAUTH_TOKEN", value: oauthToken, sensitive: true },
        {
          name: "ANTHROPIC_BASE_URL",
          value: "https://router.example.com/v1?token=leak",
          sensitive: false,
        },
        { name: "UNRELATED_SECRET", value: "should-be-dropped", sensitive: true },
      ],
      config: {
        ...ClaudeDriver.defaultConfig(),
        binaryPath: "/opt/bin/claude",
        homePath: "/home/alice/.claude-router",
        launchArgs: "--settings /home/alice/router.json --api-key=sk-ant-inline",
        autoCompactWindow: "300000",
        idleCompaction: "always",
        customModels: [{ slug: "claude-sonnet-4-6", displayName: "Sonnet 4.6" }],
      },
    };

    const projection = projectSafeInstanceSettings(ClaudeDriver, routerInstance, {
      methodId: "apiKey",
      defaultModel: "claude-sonnet-4-6",
      modelOptions: [
        { id: "effort", value: "high" },
        { id: "ultracode", value: true },
        { id: "unknownSecretOption", value: "leak" },
      ],
    });
    expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
    expect(projection.settings.endpoint).toEqual({
      origin: "https://router.example.com",
      kind: "router",
    });
    expect(projection.settings.portableOptions).toEqual({
      autoCompactWindow: "300000",
      idleCompaction: "always",
    });
    expect(projection.settings.customModels).toEqual(["claude-sonnet-4-6"]);
    expect(projection.settings.modelOptions).toEqual([
      { id: "effort", value: "high" },
      { id: "ultracode", value: true },
    ]);
    expect(projection.droppedConfigKeys).toEqual(
      expect.arrayContaining(["binaryPath", "homePath", "launchArgs"]),
    );
    expect(projection.droppedEnvironmentVariables).toEqual(
      expect.arrayContaining([
        "ANTHROPIC_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "UNRELATED_SECRET",
      ]),
    );
    const serialized = JSON.stringify(projection.settings);
    expect(serialized).not.toContain(routerSecret);
    expect(serialized).not.toContain(oauthToken);
    expect(serialized).not.toContain("/opt/bin/claude");
    expect(serialized).not.toContain("/home/alice");
    expect(serialized).not.toContain("token=leak");
    expect(serialized).not.toContain("unknownSecretOption");

    const eligibility = buildAccountEligibility(ClaudeDriver, {
      instanceId: ProviderInstanceId.make("claude-router"),
      instance: routerInstance,
      authMethodId: "apiKey",
      installed: true,
    });
    expect(decodeAccountEligibilityStrict(eligibility)).toEqual(eligibility);
    expect(eligibility.canExportCredential).toBe(true);
    expect(eligibility.disposition).toBe("independent_reusable");
    expect(eligibility.hasEndpointReviewItem).toBe(true);
    expect(eligibility.reasons.some((reason) => reason.code === "endpoint_review_required")).toBe(
      true,
    );

    // First-party Anthropic URL does not trigger endpoint review.
    const firstPartyEligibility = buildAccountEligibility(ClaudeDriver, {
      instanceId: ProviderInstanceId.make("claude-first-party"),
      instance: {
        ...routerInstance,
        environment: [
          { name: "ANTHROPIC_API_KEY", value: routerSecret, sensitive: true },
          { name: "ANTHROPIC_BASE_URL", value: "https://api.anthropic.com", sensitive: false },
        ],
      },
      authMethodId: "apiKey",
      installed: true,
    });
    expect(decodeAccountEligibilityStrict(firstPartyEligibility)).toEqual(firstPartyEligibility);
    expect(firstPartyEligibility.hasEndpointReviewItem).toBe(false);
  });

  it.effect(
    "round-trips explicit Claude API key via CredentialPortability while rejecting CLI logins and ambient env",
    () =>
      Effect.gen(function* () {
        const service = yield* CredentialPortability;
        const sourceId = ProviderInstanceId.make("claude-api-src");
        const destId = ProviderInstanceId.make("claude-api-dest");
        const explicitKey = "sk-ant-explicit-instance-key-1234";
        const explicitAuthToken = "sk-ant-router-auth-token-5678";

        vi.stubEnv("ANTHROPIC_API_KEY", "sk-ant-ambient-process-env-should-never-export");
        vi.stubEnv("ANTHROPIC_AUTH_TOKEN", "sk-ant-ambient-auth-token-should-never-export");

        try {
          // CLI login methods refuse credential export even when instance env contains an API key.
          for (const cliMethod of ["claudeai", "console", "sso"] as const) {
            const exit = yield* Effect.exit(
              service.extractInstanceCredentials({
                driver: ClaudeDriver,
                instanceId: sourceId,
                methodId: cliMethod,
                includeCredential: true,
                instance: {
                  environment: [{ name: "ANTHROPIC_API_KEY", value: explicitKey, sensitive: true }],
                  config: ClaudeDriver.defaultConfig(),
                },
              }),
            );
            assert.isTrue(Exit.isFailure(exit));
            if (Exit.isFailure(exit)) {
              const failure = exit.cause.reasons[0];
              assert.isTrue(failure !== undefined && failure._tag === "Fail");
              if (failure && failure._tag === "Fail") {
                assert.strictEqual(failure.error.reason, "unsupported_mode");
              }
            }
          }

          // Ambient process.env is never copied when instance environment is empty.
          const emptyExtracted = yield* service.extractInstanceCredentials({
            driver: ClaudeDriver,
            instanceId: sourceId,
            methodId: "apiKey",
            includeCredential: true,
            instance: {
              environment: [],
              config: ClaudeDriver.defaultConfig(),
            },
          });
          assert.isUndefined(emptyExtracted.credential);

          // Redacted placeholders are never exported.
          const redactedExtracted = yield* service.extractInstanceCredentials({
            driver: ClaudeDriver,
            instanceId: sourceId,
            methodId: "apiKey",
            includeCredential: true,
            instance: {
              environment: [
                {
                  name: "ANTHROPIC_API_KEY",
                  value: SECRET_REDACTED,
                  sensitive: true,
                  valueRedacted: true,
                },
              ],
              config: ClaudeDriver.defaultConfig(),
            },
          });
          assert.isUndefined(redactedExtracted.credential);

          // Explicit instance-scoped API key + auth token round-trip cleanly.
          const sourceInstance = {
            displayName: "Claude API Work",
            enabled: true,
            environment: [
              { name: "ANTHROPIC_API_KEY", value: explicitKey, sensitive: true },
              { name: "ANTHROPIC_AUTH_TOKEN", value: explicitAuthToken, sensitive: true },
              { name: "CLAUDE_CODE_OAUTH_TOKEN", value: "oauth-ignored", sensitive: true },
            ],
            config: ClaudeDriver.defaultConfig(),
          };
          const extracted = yield* service.extractInstanceCredentials({
            driver: ClaudeDriver,
            instanceId: sourceId,
            methodId: "apiKey",
            includeCredential: true,
            instance: sourceInstance,
          });
          assert.deepStrictEqual(extracted.credential, {
            kind: "reusable_secret",
            fields: {
              ANTHROPIC_API_KEY: explicitKey,
              ANTHROPIC_AUTH_TOKEN: explicitAuthToken,
            },
          });

          const projection = projectSafeInstanceSettings(ClaudeDriver, sourceInstance, {
            methodId: "apiKey",
          });
          expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
          expect(JSON.stringify(projection.settings)).not.toContain(explicitKey);
          expect(JSON.stringify(projection.settings)).not.toContain(explicitAuthToken);

          const applied = yield* service.applyRestoredCredential({
            driver: ClaudeDriver,
            instanceId: destId,
            methodId: "apiKey",
            credential: extracted.credential!,
            instance: {
              enabled: true,
              environment: [],
              config: ClaudeDriver.defaultConfig(),
            },
          });
          assert.deepStrictEqual(applied.environment, [
            {
              name: ProviderInstanceEnvironmentVariableName.make("ANTHROPIC_API_KEY"),
              value: explicitKey,
              sensitive: true,
            },
            {
              name: ProviderInstanceEnvironmentVariableName.make("ANTHROPIC_AUTH_TOKEN"),
              value: explicitAuthToken,
              sensitive: true,
            },
          ]);

          // Vault reference is preserved as descriptor only when opted in.
          const vaultRef = {
            provider: SecretProviderId.make("onepassword"),
            reference: SecretReferencePath.make("op://Vault/Claude/ANTHROPIC_API_KEY"),
          };
          const vaultExtracted = yield* service.extractInstanceCredentials({
            driver: ClaudeDriver,
            instanceId: sourceId,
            methodId: "apiKey",
            includeCredential: true,
            includeSecretReferences: true,
            instance: {
              environment: [{ name: "ANTHROPIC_API_KEY", value: vaultRef, sensitive: true }],
              config: ClaudeDriver.defaultConfig(),
            },
          });
          assert.isUndefined(vaultExtracted.credential);
          assert.deepStrictEqual(vaultExtracted.secretReferences, [
            { reference: vaultRef, envVarName: "ANTHROPIC_API_KEY" },
          ]);
        } finally {
          vi.unstubAllEnvs();
        }
      }).pipe(Effect.provide(testLayer)),
  );
});

describe("Grok Build (CursorDriver) portability", () => {
  it("preserves driverKind === 'cursor', keeps browser login non-exportable, and strips host paths and secrets", () => {
    expect(CursorDriver.driverKind).toBe(ProviderDriverKind.make("cursor"));

    const resolved = resolveDriverPortability(CursorDriver);
    expect(resolved.declared).toBe(true);
    expect(resolved.credentialExportable).toBe(false);
    expect(resolved.singleOwnerTransferSupported).toBe(false);
    expect(resolved.executionModes).toEqual(["host"]);

    const browserMethod = resolveMethodPortability(CursorDriver, "browser");
    expect(browserMethod.declared).toBe(true);
    expect(browserMethod.credentialOwner).toBe("t3");
    expect(browserMethod.credentialExportable).toBe(false);
    expect(browserMethod.singleOwnerTransferSupported).toBe(false);
    expect(browserMethod.disposition).toBe("external_sign_in_required");
    expect(browserMethod.executionModes).toEqual(["host"]);
    expect(browserMethod.reasons.some((reason) => reason.code === "provider_external_login")).toBe(
      true,
    );
    expect(browserMethod.fallbackAlternatives.map((alt) => alt.kind)).toEqual(
      expect.arrayContaining(["sign_in", "link_account", "config_only_import"]),
    );

    const apiKeyMethod = resolveMethodPortability(CursorDriver, "api-key");
    expect(apiKeyMethod.declared).toBe(true);
    expect(apiKeyMethod.credentialOwner).toBe("t3");
    expect(apiKeyMethod.credentialExportable).toBe(true);
    expect(apiKeyMethod.singleOwnerTransferSupported).toBe(false);
    expect(apiKeyMethod.disposition).toBe("independent_reusable");
    expect(apiKeyMethod.executionModes).toEqual(["host"]);

    const syntheticKey = "cur-synthetic-api-key-12345";
    const instance = {
      displayName: "Grok Build Custom",
      enabled: true,
      environment: [
        { name: "CURSOR_API_KEY", value: syntheticKey, sensitive: true },
        { name: "HOME", value: "/home/alice", sensitive: false },
      ],
      config: {
        ...CursorDriver.defaultConfig(),
        binaryPath: "/usr/local/bin/cursor-agent",
        apiEndpoint: "https://cursor-proxy.example/v1?secret=nope",
        customModels: [{ slug: "grok-4", displayName: "Grok 4" }],
      },
    };

    const projection = projectSafeInstanceSettings(CursorDriver, instance, {
      methodId: "api-key",
      defaultModel: "grok-4",
      modelOptions: [
        { id: "effort", value: "high" },
        { id: "contextWindow", value: "200k" },
        { id: "fastMode", value: true },
      ],
    });
    expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
    expect(projection.settings.endpoint).toEqual({
      origin: "https://cursor-proxy.example",
      kind: "custom_base_url",
    });
    expect(projection.settings.customModels).toEqual(["grok-4"]);
    expect(projection.settings.modelOptions).toEqual([
      { id: "effort", value: "high" },
      { id: "contextWindow", value: "200k" },
      { id: "fastMode", value: true },
    ]);
    expect(projection.droppedConfigKeys).toEqual(
      expect.arrayContaining(["binaryPath", "apiEndpoint"]),
    );
    expect(projection.droppedEnvironmentVariables).toEqual(
      expect.arrayContaining(["CURSOR_API_KEY", "HOME"]),
    );
    const serialized = JSON.stringify(projection.settings);
    expect(serialized).not.toContain(syntheticKey);
    expect(serialized).not.toContain("/usr/local/bin/cursor-agent");
    expect(serialized).not.toContain("/home/alice");
    expect(serialized).not.toContain("secret=nope");

    const apiKeyEligibility = buildAccountEligibility(CursorDriver, {
      instanceId: ProviderInstanceId.make("cursor-api"),
      instance,
      authMethodId: "api-key",
      installed: true,
    });
    expect(decodeAccountEligibilityStrict(apiKeyEligibility)).toEqual(apiKeyEligibility);
    expect(apiKeyEligibility.driver).toBe("cursor");
    expect(apiKeyEligibility.canExportCredential).toBe(true);
    expect(apiKeyEligibility.hasEndpointReviewItem).toBe(true);
    expect(apiKeyEligibility.supportedExecutionModes).toEqual(["host"]);

    const browserEligibility = buildAccountEligibility(CursorDriver, {
      instanceId: ProviderInstanceId.make("cursor-browser"),
      instance: {
        displayName: "Grok Build Browser",
        enabled: true,
        config: {
          ...CursorDriver.defaultConfig(),
          apiEndpoint: "https://api2.cursor.sh",
        },
      },
      authMethodId: "browser",
      installed: true,
    });
    expect(decodeAccountEligibilityStrict(browserEligibility)).toEqual(browserEligibility);
    expect(browserEligibility.driver).toBe("cursor");
    expect(browserEligibility.canExportCredential).toBe(false);
    expect(browserEligibility.hasEndpointReviewItem).toBe(false);
    expect(browserEligibility.supportedExecutionModes).toEqual(["host"]);
  });

  it.effect(
    "round-trips explicit CURSOR_API_KEY while blocking browser session export and ambient env",
    () =>
      Effect.gen(function* () {
        const service = yield* CredentialPortability;
        const sourceId = ProviderInstanceId.make("cursor-src");
        const destId = ProviderInstanceId.make("cursor-dest");
        const browserId = ProviderInstanceId.make("cursor-browser-session");
        const explicitKey = "cur-explicit-key-abcdef";

        vi.stubEnv("CURSOR_API_KEY", "cur-ambient-process-env-should-never-export");

        try {
          // Even when a browser credential blob is stored in ServerSecretStore, browser method refuses export.
          const browserBinding = yield* service.openInstanceBinding(
            CursorDriver.driverKind,
            browserId,
          );
          yield* browserBinding.set(
            new TextEncoder().encode(
              JSON.stringify({
                version: 1,
                backendUrl: "https://api2.cursor.sh",
                apiKey: "cur-browser-session-secret",
                createdAtMs: 0,
              }),
            ),
          );

          const browserExit = yield* Effect.exit(
            service.extractInstanceCredentials({
              driver: CursorDriver,
              instanceId: browserId,
              methodId: "browser",
              includeCredential: true,
              instance: {
                environment: [],
                config: CursorDriver.defaultConfig(),
              },
            }),
          );
          assert.isTrue(Exit.isFailure(browserExit));
          if (Exit.isFailure(browserExit)) {
            const failure = browserExit.cause.reasons[0];
            assert.isTrue(failure !== undefined && failure._tag === "Fail");
            if (failure && failure._tag === "Fail") {
              assert.strictEqual(failure.error.reason, "unsupported_mode");
            }
          }

          // Ambient process.env is never copied when instance environment is empty.
          const emptyExtracted = yield* service.extractInstanceCredentials({
            driver: CursorDriver,
            instanceId: sourceId,
            methodId: "api-key",
            includeCredential: true,
            instance: {
              environment: [],
              config: CursorDriver.defaultConfig(),
            },
          });
          assert.isUndefined(emptyExtracted.credential);

          // Redacted placeholders are never copied.
          const redactedExtracted = yield* service.extractInstanceCredentials({
            driver: CursorDriver,
            instanceId: sourceId,
            methodId: "api-key",
            includeCredential: true,
            instance: {
              environment: [
                {
                  name: "CURSOR_API_KEY",
                  value: SECRET_REDACTED,
                  sensitive: true,
                  valueRedacted: true,
                },
              ],
              config: CursorDriver.defaultConfig(),
            },
          });
          assert.isUndefined(redactedExtracted.credential);

          // Explicit instance-scoped CURSOR_API_KEY round-trips cleanly.
          const sourceInstance = {
            displayName: "Grok Build Key",
            enabled: true,
            environment: [{ name: "CURSOR_API_KEY", value: explicitKey, sensitive: true }],
            config: CursorDriver.defaultConfig(),
          };
          const extracted = yield* service.extractInstanceCredentials({
            driver: CursorDriver,
            instanceId: sourceId,
            methodId: "api-key",
            includeCredential: true,
            instance: sourceInstance,
          });
          assert.deepStrictEqual(extracted.credential, {
            kind: "reusable_secret",
            fields: { CURSOR_API_KEY: explicitKey },
          });

          const applied = yield* service.applyRestoredCredential({
            driver: CursorDriver,
            instanceId: destId,
            methodId: "api-key",
            credential: extracted.credential!,
            instance: {
              enabled: true,
              environment: [],
              config: CursorDriver.defaultConfig(),
            },
          });
          assert.deepStrictEqual(applied.environment, [
            {
              name: ProviderInstanceEnvironmentVariableName.make("CURSOR_API_KEY"),
              value: explicitKey,
              sensitive: true,
            },
          ]);

          const restoredEligibility = buildAccountEligibility(CursorDriver, {
            instanceId: destId,
            instance: {
              displayName: "Grok Build Key",
              enabled: true,
              environment: applied.environment,
              config: CursorDriver.defaultConfig(),
            },
            authMethodId: "api-key",
            installed: true,
          });
          expect(decodeAccountEligibilityStrict(restoredEligibility)).toEqual(restoredEligibility);
          expect(restoredEligibility.driver).toBe("cursor");
          expect(restoredEligibility.canExportCredential).toBe(true);
          expect(JSON.stringify(restoredEligibility)).not.toContain(explicitKey);
        } finally {
          vi.unstubAllEnvs();
        }
      }).pipe(Effect.provide(testLayer)),
  );
});
