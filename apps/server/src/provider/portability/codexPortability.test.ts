import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, expect, it, vi } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";

import { EnvironmentId, IsoDateTime } from "@t3tools/contracts/baseSchemas";
import {
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import {
  PortabilityAccountEligibility,
  PortabilityArchiveLocalId,
  PortabilityArchivePayload,
  PortabilityError,
  PortabilitySafeSettings,
  PortabilitySourceImpactDisclosure,
  T3_ACCOUNTS_FORMAT_VERSION,
  T3_ACCOUNTS_KDF_KEY_BYTES,
  T3_ACCOUNTS_KDF_MIN_N,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import type { CodexSettings } from "@t3tools/contracts/settings";
import {
  buildAccountEligibility,
  projectSafeInstanceSettings,
  resolveDriverPortability,
  resolveMethodPortability,
  type PortabilityDriverDescriptor,
} from "@t3tools/provider-core/server/portability";

import * as ServerAuthSecretStore from "../../auth/ServerSecretStore.ts";
import * as ServerConfig from "../../config.ts";
import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import { CodexDriver, CodexPortability } from "../Drivers/CodexDriver.ts";
import * as ProviderCredentialStore from "../ProviderCredentialStore.ts";
import {
  PortabilityArchiveCodec,
  layer as archiveCodecLayer,
  type PortabilityKdfProfile,
} from "./archiveCodec.ts";
import {
  CredentialPortability,
  layer as credentialPortabilityLayer,
} from "./credentialPortability.ts";

const decodeSafeSettingsStrict = decodePortabilityPublicStrict(PortabilitySafeSettings);
const decodeAccountEligibilityStrict = decodePortabilityPublicStrict(PortabilityAccountEligibility);
const decodeSourceImpactStrict = decodePortabilityPublicStrict(PortabilitySourceImpactDisclosure);
const decodePayloadSync = Schema.decodeSync(PortabilityArchivePayload);
const isPortabilityError = Schema.is(PortabilityError);

const codexDescriptor: PortabilityDriverDescriptor<CodexSettings> = {
  driverKind: CodexDriver.driverKind,
  metadata: CodexDriver.metadata,
  configSchema: CodexDriver.configSchema,
  portability: CodexPortability,
};

const FAST_TEST_KDF: PortabilityKdfProfile = {
  algorithm: "scrypt",
  costN: T3_ACCOUNTS_KDF_MIN_N,
  blockSizeR: 8,
  parallelizationP: 1,
  keyLengthBytes: T3_ACCOUNTS_KDF_KEY_BYTES,
};

const TEST_PASSWORD = Redacted.make("codex-portability-archive-passphrase-1");

const baseInfraLayer = ServerAuthSecretStore.layer.pipe(
  Layer.provideMerge(
    ServerConfig.layerTest(process.cwd(), { prefix: "t3-codex-portability-test-" }),
  ),
  Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
);

const testLayer = Layer.mergeAll(
  credentialPortabilityLayer.pipe(Layer.provideMerge(baseInfraLayer)),
  archiveCodecLayer,
);

describe("CodexDriver portability", () => {
  it("declares distinct methods and strips host paths, launch args, and secrets from safe settings", () => {
    const resolved = resolveDriverPortability(CodexDriver);
    expect(resolved.declared).toBe(true);
    expect(resolved.disposition).toBe("config_only");
    expect(resolved.credentialExportable).toBe(false);
    expect(resolved.singleOwnerTransferSupported).toBe(false);
    expect(resolved.executionModes).toEqual(["host"]);
    expect(resolved.allowedConfigKeys).toEqual(["setupMode", "customModels"]);
    expect(resolved.allowedOptionKeys).toEqual([
      "reasoningEffort",
      "serviceTier",
      "cyberAccessProgram",
    ]);
    expect(resolved.allowedExportEnvVarNames).toEqual([]);
    expect(resolved.methods.map((method) => method.methodId)).toEqual([
      "apiKey",
      "cli-login",
      "chatgpt",
      "chatgpt-change-account",
    ]);

    const vaultRef = {
      provider: SecretProviderId.make("onepassword"),
      reference: SecretReferencePath.make("op://Vault/Codex/OPENAI_API_KEY"),
    };

    const projection = projectSafeInstanceSettings(
      CodexDriver,
      {
        displayName: "Codex Work",
        accentColor: "#0ea5e9",
        enabled: true,
        usageAccess: "allowed",
        environment: [
          { name: "OPENAI_API_KEY", value: "sk-explicit-secret-not-in-settings", sensitive: true },
          { name: "OPENAI_BACKUP_REF", value: vaultRef, sensitive: true },
          { name: "HOME", value: "/home/alice", sensitive: false },
        ],
        config: {
          ...CodexDriver.defaultConfig(),
          setupMode: "existing",
          binaryPath: "/usr/local/bin/codex",
          homePath: "/home/alice/.codex",
          shadowHomePath: "/home/alice/.codex-shadow",
          launchArgs: "--model-provider custom --api-key=sk-launch-secret",
          customModels: [{ slug: "gpt-5.4", displayName: "GPT-5.4" }],
        },
      },
      {
        methodId: "apiKey",
        defaultModel: "gpt-5.4",
        modelOptions: [
          { id: "reasoningEffort", value: "high" },
          { id: "serviceTier", value: "flex" },
          { id: "unsafeExtra", value: "drop-me" },
        ],
      },
    );

    expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
    expect(projection.settings.customModels).toEqual(["gpt-5.4"]);
    expect(projection.settings.portableOptions).toEqual({ setupMode: "existing" });
    expect(projection.settings.modelOptions).toEqual([
      { id: "reasoningEffort", value: "high" },
      { id: "serviceTier", value: "flex" },
    ]);
    expect(projection.droppedConfigKeys).toEqual(
      expect.arrayContaining(["binaryPath", "homePath", "shadowHomePath", "launchArgs"]),
    );
    expect(projection.externalReferences).toEqual([
      { reference: vaultRef, envVarName: "OPENAI_BACKUP_REF" },
    ]);
    const serialized = JSON.stringify(projection.settings);
    expect(serialized).not.toContain("sk-explicit-secret-not-in-settings");
    expect(serialized).not.toContain("sk-launch-secret");
    expect(serialized).not.toContain("/usr/local/bin/codex");
    expect(serialized).not.toContain("/home/alice");
  });

  it.effect(
    "evaluates explicit API key eligibility separately from ambient env, CLI login, and T3 ChatGPT profiles",
    () =>
      Effect.gen(function* () {
        expect(CodexDriver.portability).toBe(CodexPortability);
        const apiKeyMethod = resolveMethodPortability(codexDescriptor, "apiKey");
        expect(apiKeyMethod.declared).toBe(true);
        expect(apiKeyMethod.credentialOwner).toBe("t3");
        expect(apiKeyMethod.credentialExportable).toBe(true);
        expect(apiKeyMethod.singleOwnerTransferSupported).toBe(false);
        expect(apiKeyMethod.executionModes).toEqual(["host"]);
        expect(apiKeyMethod.disposition).toBe("independent_reusable");

        const cliMethod = resolveMethodPortability(codexDescriptor, "cli-login");
        expect(cliMethod.declared).toBe(true);
        expect(cliMethod.credentialOwner).toBe("provider");
        expect(cliMethod.credentialExportable).toBe(false);
        expect(cliMethod.singleOwnerTransferSupported).toBe(false);
        expect(cliMethod.executionModes).toEqual(["host"]);
        expect(cliMethod.disposition).toBe("external_sign_in_required");
        expect(cliMethod.reasons.some((reason) => reason.code === "provider_external_login")).toBe(
          true,
        );
        expect(cliMethod.fallbackAlternatives.map((alt) => alt.kind)).toEqual(
          expect.arrayContaining(["sign_in", "link_account", "config_only_import"]),
        );

        const chatGptMethod = resolveMethodPortability(codexDescriptor, "chatgpt");
        expect(chatGptMethod.declared).toBe(true);
        expect(chatGptMethod.credentialOwner).toBe("t3");
        expect(chatGptMethod.credentialExportable).toBe(false);
        expect(chatGptMethod.singleOwnerTransferSupported).toBe(true);
        expect(chatGptMethod.executionModes).toEqual(["host"]);
        expect(chatGptMethod.disposition).toBe("single_owner_handoff");

        const changeAccountMethod = resolveMethodPortability(
          codexDescriptor,
          "chatgpt-change-account",
        );
        expect(changeAccountMethod.singleOwnerTransferSupported).toBe(true);
        expect(changeAccountMethod.credentialExportable).toBe(false);
        expect(changeAccountMethod.disposition).toBe("single_owner_handoff");

        const instanceId = ProviderInstanceId.make("codex-api-explicit");
        const explicitEnv = [
          {
            name: ProviderInstanceEnvironmentVariableName.make("OPENAI_API_KEY"),
            value: "sk-explicit-instance-1",
            sensitive: true,
          },
        ];

        // Explicit instance-scoped API key validates passively as valid & exportable.
        const validPassive = yield* apiKeyMethod.hooks.validatePassive!({
          instanceId,
          driverKind: CodexDriver.driverKind,
          methodId: "apiKey",
          config: CodexDriver.defaultConfig(),
          environment: explicitEnv,
        });
        expect(validPassive.status).toBe("valid");

        const explicitEligibility = buildAccountEligibility(CodexDriver, {
          instanceId,
          instance: {
            enabled: true,
            environment: explicitEnv,
            config: CodexDriver.defaultConfig(),
          },
          authMethodId: "apiKey",
          validation: validPassive,
          installed: true,
        });
        expect(decodeAccountEligibilityStrict(explicitEligibility)).toEqual(explicitEligibility);
        expect(explicitEligibility.canExportCredential).toBe(true);
        expect(explicitEligibility.disposition).toBe("independent_reusable");

        // Ambient process.env does NOT count as explicit instance-scoped API key.
        vi.stubEnv("OPENAI_API_KEY", "sk-ambient-host-secret");
        try {
          const ambientPassive = yield* apiKeyMethod.hooks.validatePassive!({
            instanceId,
            driverKind: CodexDriver.driverKind,
            methodId: "apiKey",
            config: CodexDriver.defaultConfig(),
            environment: [],
          });
          expect(ambientPassive.status).toBe("missing");
          expect(
            ambientPassive.reasons?.some((reason) => reason.code === "ambient_credential_excluded"),
          ).toBe(true);

          const ambientRead = yield* apiKeyMethod.hooks.readEligibleCredential!({
            instanceId,
            driverKind: CodexDriver.driverKind,
            methodId: "apiKey",
            config: CodexDriver.defaultConfig(),
            environment: [],
          });
          expect(ambientRead).toBeNull();

          const ambientEligibility = buildAccountEligibility(CodexDriver, {
            instanceId,
            instance: { enabled: true, environment: [], config: CodexDriver.defaultConfig() },
            authMethodId: "apiKey",
            validation: ambientPassive,
            installed: true,
          });
          expect(decodeAccountEligibilityStrict(ambientEligibility)).toEqual(ambientEligibility);
          expect(ambientEligibility.canExportCredential).toBe(false);
        } finally {
          vi.unstubAllEnvs();
        }

        // Vault reference stays unverified without resolving its secret value.
        const vaultEnv = [
          {
            name: ProviderInstanceEnvironmentVariableName.make("OPENAI_API_KEY"),
            value: {
              provider: SecretProviderId.make("onepassword"),
              reference: SecretReferencePath.make("op://Vault/Codex/OPENAI_API_KEY"),
            },
            sensitive: true,
          },
        ];
        const vaultPassive = yield* apiKeyMethod.hooks.validatePassive!({
          instanceId,
          driverKind: CodexDriver.driverKind,
          methodId: "apiKey",
          config: CodexDriver.defaultConfig(),
          environment: vaultEnv,
        });
        expect(vaultPassive.status).toBe("unverified");
        const vaultEligibility = buildAccountEligibility(CodexDriver, {
          instanceId,
          instance: { enabled: true, environment: vaultEnv, config: CodexDriver.defaultConfig() },
          authMethodId: "apiKey",
          validation: vaultPassive,
          installed: true,
        });
        expect(vaultEligibility.canExportCredential).toBe(false);
        expect(vaultEligibility.canExportSecretReference).toBe(true);
        expect(vaultEligibility.hasVaultReference).toBe(true);

        // CLI account & T3 ChatGPT profile eligibility.
        const cliEligibility = buildAccountEligibility(CodexDriver, {
          instanceId: ProviderInstanceId.make("codex-cli"),
          instance: { enabled: true, config: CodexDriver.defaultConfig() },
          authMethodId: "cli-login",
          installed: true,
        });
        expect(decodeAccountEligibilityStrict(cliEligibility)).toEqual(cliEligibility);
        expect(cliEligibility.canExportCredential).toBe(false);
        expect(cliEligibility.disposition).toBe("external_sign_in_required");
        expect(cliEligibility.supportedExecutionModes).toEqual(["host"]);

        const managedConfig = { ...CodexDriver.defaultConfig(), setupMode: "managed" as const };
        const chatGptEligibility = buildAccountEligibility(CodexDriver, {
          instanceId: ProviderInstanceId.make("codex-managed"),
          instance: { enabled: true, config: managedConfig },
          authMethodId: "chatgpt",
          installed: true,
        });
        expect(decodeAccountEligibilityStrict(chatGptEligibility)).toEqual(chatGptEligibility);
        expect(chatGptEligibility.canExportCredential).toBe(false);
        expect(chatGptEligibility.disposition).toBe("single_owner_handoff");
        expect(chatGptEligibility.supportedExecutionModes).toEqual(["host"]);
        expect(
          chatGptEligibility.methods.find((method) => method.methodId === "chatgpt")
            ?.requiresSingleOwnerHandoff,
        ).toBe(true);

        // prepareSingleOwnerTransfer succeeds for managed ChatGPT profile and rejects non-managed CLI instances.
        const sourceEnvironmentId = EnvironmentId.make("env-source-1");
        const destinationEnvironmentId = EnvironmentId.make("env-dest-1");
        const disclosure = yield* chatGptMethod.hooks.prepareSingleOwnerTransfer!({
          sourceEnvironmentId,
          destinationEnvironmentId,
          sourceInstanceId: ProviderInstanceId.make("codex-managed"),
          methodId: "chatgpt",
          config: managedConfig,
        });
        expect(decodeSourceImpactStrict(disclosure)).toEqual(disclosure);
        expect(disclosure.impactKind).toBe("source_unchanged_fresh_signin");
        expect(disclosure.requiresSourceReauthAfterTransfer).toBe(false);

        const cliTransferExit = yield* Effect.exit(
          chatGptMethod.hooks.prepareSingleOwnerTransfer!({
            sourceEnvironmentId,
            destinationEnvironmentId,
            sourceInstanceId: ProviderInstanceId.make("codex-cli"),
            methodId: "chatgpt",
            config: CodexDriver.defaultConfig(),
          }),
        );
        assert.isTrue(Exit.isFailure(cliTransferExit));
        if (Exit.isFailure(cliTransferExit)) {
          const failure = cliTransferExit.cause.reasons[0];
          assert.isTrue(failure !== undefined && failure._tag === "Fail");
          if (failure && failure._tag === "Fail") {
            assert.isTrue(isPortabilityError(failure.error));
            if (isPortabilityError(failure.error)) {
              assert.strictEqual(failure.error.reason, "unsupported_mode");
            }
          }
        }
      }),
  );

  it.effect(
    "never includes an exclusive T3 ChatGPT session or Codex CLI login in a reusable archive while round-tripping explicit API keys",
    () =>
      Effect.gen(function* () {
        const portability = yield* CredentialPortability;
        const codec = yield* PortabilityArchiveCodec;

        const managedId = ProviderInstanceId.make("codex-managed-exclusive");
        const cliId = ProviderInstanceId.make("codex-cli-login");
        const apiId = ProviderInstanceId.make("codex-api-key");

        // Seed an exclusive T3 ChatGPT session in ServerSecretStore under codex-chatgpt.
        const chatGptStore = yield* ProviderCredentialStore.make("codex-chatgpt", managedId);
        const exclusiveAccess = "exclusive-chatgpt-access-token-secret";
        const exclusiveRefresh = "exclusive-chatgpt-refresh-token-secret";
        yield* chatGptStore.set(
          new TextEncoder().encode(
            JSON.stringify({
              activeClientId: "oaiapp_exclusive",
              sessions: [
                {
                  clientId: "oaiapp_exclusive",
                  accessToken: exclusiveAccess,
                  refreshToken: exclusiveRefresh,
                  expiresAt: 4_102_444_800_000,
                  earliestRefreshAt: null,
                  scopes: ["chatgpt.tokens.use.direct"],
                  subject: "user-exclusive",
                  email: "exclusive@example.test",
                },
              ],
            }),
          ),
        );

        const managedInstance = {
          displayName: "Codex ChatGPT Managed",
          enabled: true,
          config: {
            ...CodexDriver.defaultConfig(),
            setupMode: "managed" as const,
            homePath: "/home/alice/.codex",
          },
        };
        const cliInstance = {
          displayName: "Codex CLI",
          enabled: true,
          config: {
            ...CodexDriver.defaultConfig(),
            setupMode: "existing" as const,
            homePath: "/home/alice/.codex",
          },
        };
        const explicitApiKey = "sk-codex-explicit-reusable-98765";
        const apiInstance = {
          displayName: "Codex API Key",
          enabled: true,
          environment: [
            {
              name: ProviderInstanceEnvironmentVariableName.make("OPENAI_API_KEY"),
              value: explicitApiKey,
              sensitive: true,
            },
          ],
          config: {
            ...CodexDriver.defaultConfig(),
            setupMode: "existing" as const,
            binaryPath: "/usr/local/bin/codex",
          },
        };

        // Attempting credential export on T3 ChatGPT profile or CLI login must fail with unsupported_mode.
        for (const [id, instance, methodId] of [
          [managedId, managedInstance, "chatgpt"],
          [managedId, managedInstance, "chatgpt-change-account"],
          [cliId, cliInstance, "cli-login"],
        ] as const) {
          const exit = yield* Effect.exit(
            portability.extractInstanceCredentials({
              driver: codexDescriptor,
              instanceId: id,
              instance,
              methodId,
              includeCredential: true,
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

        // Ambient process.env + CLI auth.json cannot sneak into apiKey extraction.
        vi.stubEnv("OPENAI_API_KEY", "sk-ambient-must-never-export");
        try {
          const ambientApiExtract = yield* portability.extractInstanceCredentials({
            driver: codexDescriptor,
            instanceId: cliId,
            instance: cliInstance,
            methodId: "apiKey",
            includeCredential: true,
          });
          expect(ambientApiExtract.credential).toBeUndefined();
        } finally {
          vi.unstubAllEnvs();
        }

        // Build reusable archive entries: config-only for managed ChatGPT & CLI, reusable_secret for explicit API key.
        const managedExtracted = yield* portability.extractInstanceCredentials({
          driver: codexDescriptor,
          instanceId: managedId,
          instance: managedInstance,
          methodId: "chatgpt",
          includeCredential: false,
          includeSecretReferences: true,
        });
        const cliExtracted = yield* portability.extractInstanceCredentials({
          driver: codexDescriptor,
          instanceId: cliId,
          instance: cliInstance,
          methodId: "cli-login",
          includeCredential: false,
          includeSecretReferences: true,
        });
        const apiExtracted = yield* portability.extractInstanceCredentials({
          driver: codexDescriptor,
          instanceId: apiId,
          instance: apiInstance,
          methodId: "apiKey",
          includeCredential: true,
          includeSecretReferences: true,
        });

        expect(managedExtracted.credential).toBeUndefined();
        expect(cliExtracted.credential).toBeUndefined();
        expect(apiExtracted.credential).toEqual({
          kind: "reusable_secret",
          fields: { OPENAI_API_KEY: explicitApiKey },
        });

        const payload = decodePayloadSync({
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T12:00:00.000Z"),
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("codex-chatgpt-entry"),
              driver: CodexDriver.driverKind,
              sourceInstanceIdHint: managedId,
              authMethodId: "chatgpt",
              credentialOwner: "t3",
              settings: projectSafeInstanceSettings(CodexDriver, managedInstance, {
                methodId: "chatgpt",
              }).settings,
              credential: { kind: "config_only" },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("codex-cli-entry"),
              driver: CodexDriver.driverKind,
              sourceInstanceIdHint: cliId,
              authMethodId: "cli-login",
              credentialOwner: "provider",
              settings: projectSafeInstanceSettings(CodexDriver, cliInstance, {
                methodId: "cli-login",
              }).settings,
              credential: { kind: "config_only" },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("codex-api-entry"),
              driver: CodexDriver.driverKind,
              sourceInstanceIdHint: apiId,
              authMethodId: "apiKey",
              credentialOwner: "t3",
              settings: projectSafeInstanceSettings(CodexDriver, apiInstance, {
                methodId: "apiKey",
              }).settings,
              ...(apiExtracted.credential !== undefined
                ? { credential: apiExtracted.credential }
                : {}),
            },
          ],
        });

        const encrypted = yield* codec.encrypt({
          payload,
          password: TEST_PASSWORD,
          options: { kdfProfile: FAST_TEST_KDF },
        });
        const encryptedText = new TextDecoder().decode(encrypted.archiveBytes);
        expect(encryptedText).not.toContain(exclusiveAccess);
        expect(encryptedText).not.toContain(exclusiveRefresh);
        expect(encryptedText).not.toContain(explicitApiKey);

        const decrypted = yield* codec.decrypt({
          archiveBytes: encrypted.archiveBytes,
          password: TEST_PASSWORD,
        });
        const decryptedText = JSON.stringify(decrypted.payload);
        expect(decryptedText).not.toContain(exclusiveAccess);
        expect(decryptedText).not.toContain(exclusiveRefresh);
        expect(decryptedText).not.toContain("sk-ambient-must-never-export");

        expect(decrypted.payload.entries[0]?.credential).toEqual({ kind: "config_only" });
        expect(decrypted.payload.entries[1]?.credential).toEqual({ kind: "config_only" });
        expect(decrypted.payload.entries[2]?.credential).toEqual({
          kind: "reusable_secret",
          fields: { OPENAI_API_KEY: explicitApiKey },
        });

        // Restoring the explicit API key applies to an instance without touching ambient env or managed mode.
        const restored = yield* portability.applyRestoredCredential({
          driver: codexDescriptor,
          instanceId: ProviderInstanceId.make("codex-api-restored"),
          instance: { enabled: true, config: CodexDriver.defaultConfig() },
          methodId: "apiKey",
          credential: decrypted.payload.entries[2]!.credential!,
        });
        expect(restored).toEqual({
          environment: [
            {
              name: "OPENAI_API_KEY",
              value: explicitApiKey,
              sensitive: true,
            },
          ],
        });

        // Redacted placeholders or managed-mode apply must fail cleanly.
        const managedApplyExit = yield* Effect.exit(
          portability.applyRestoredCredential({
            driver: codexDescriptor,
            instanceId: managedId,
            instance: managedInstance,
            methodId: "apiKey",
            credential: decrypted.payload.entries[2]!.credential!,
          }),
        );
        assert.isTrue(Exit.isFailure(managedApplyExit));

        const redactedApplyExit = yield* Effect.exit(
          portability.applyRestoredCredential({
            driver: codexDescriptor,
            instanceId: apiId,
            instance: apiInstance,
            methodId: "apiKey",
            credential: {
              kind: "reusable_secret",
              fields: { OPENAI_API_KEY: SECRET_REDACTED },
            },
          }),
        );
        assert.isTrue(Exit.isFailure(redactedApplyExit));
      }).pipe(Effect.provide(testLayer)),
  );
});
