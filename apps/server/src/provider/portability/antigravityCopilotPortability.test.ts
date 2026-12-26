import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, expect, it, vi } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import { IsoDateTime } from "@t3tools/contracts/baseSchemas";
import {
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import {
  PortabilityAccountEligibility,
  PortabilityArchiveLocalId,
  PortabilityArchivePayload,
  PortabilitySafeSettings,
  T3_ACCOUNTS_FORMAT_VERSION,
  T3_ACCOUNTS_KDF_KEY_BYTES,
  T3_ACCOUNTS_KDF_MIN_N,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import { AntigravitySettings } from "@t3tools/contracts/settings";
import {
  buildAccountEligibility,
  projectSafeInstanceSettings,
  resolveDriverPortability,
  resolveMethodPortability,
} from "@t3tools/provider-core/server/portability";
import { CopilotDriver } from "@t3tools/provider-copilot/server";
import { CopilotSettings } from "@t3tools/provider-copilot/settings";

import * as ServerConfig from "../../config.ts";
import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import { AntigravityDriver } from "../Drivers/AntigravityDriver.ts";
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
const decodeAntigravitySettings = Schema.decodeSync(AntigravitySettings);
const decodeCopilotSettings = Schema.decodeSync(CopilotSettings);
const decodePayloadSync = Schema.decodeSync(PortabilityArchivePayload);

const FAST_TEST_KDF_PROFILE: PortabilityKdfProfile = {
  algorithm: "scrypt",
  costN: T3_ACCOUNTS_KDF_MIN_N,
  blockSizeR: 8,
  parallelizationP: 1,
  keyLengthBytes: T3_ACCOUNTS_KDF_KEY_BYTES,
};

const TEST_PASSWORD = Redacted.make("antigravity-copilot-portability-test");

function snapshotRepoAuthProcessEnv() {
  return {
    COPILOT_GITHUB_TOKEN: process.env.COPILOT_GITHUB_TOKEN,
    GH_TOKEN: process.env.GH_TOKEN,
    GITHUB_TOKEN: process.env.GITHUB_TOKEN,
    GIT_ASKPASS: process.env.GIT_ASKPASS,
    GIT_CONFIG_GLOBAL: process.env.GIT_CONFIG_GLOBAL,
  };
}

const baseServicesLayer = Layer.mergeAll(NodeServices.layer, NodeCrypto.layer);
const testLayer = Layer.mergeAll(credentialPortabilityLayer, archiveCodecLayer).pipe(
  Layer.provideMerge(
    ServerSecretStore.layer.pipe(
      Layer.provide(
        ServerConfig.layerTest(process.cwd(), { prefix: "t3-ag-copilot-portability-test-" }),
      ),
      Layer.provideMerge(baseServicesLayer),
    ),
  ),
);

function assertUnsupportedCredentialExport(
  exit: Exit.Exit<unknown, { readonly reason: string }>,
): void {
  assert.isTrue(Exit.isFailure(exit));
  if (Exit.isFailure(exit)) {
    const failure = exit.cause.reasons[0];
    assert.isTrue(failure !== undefined && failure._tag === "Fail");
    if (failure && failure._tag === "Fail") {
      assert.strictEqual(failure.error.reason, "unsupported_mode");
    }
  }
}

describe("Antigravity portability", () => {
  it("declares host-only execution and separates explicit keys from Google, Enterprise, and ADC logins", () => {
    const driver = resolveDriverPortability(AntigravityDriver);
    expect(driver.declared).toBe(true);
    expect(driver.credentialExportable).toBe(false);
    expect(driver.singleOwnerTransferSupported).toBe(false);
    expect(driver.executionModes).toEqual(["host"]);
    expect(driver.allowedConfigKeys).toEqual([
      "authMethod",
      "gcpProject",
      "gcpLocation",
      "customModels",
    ]);
    expect(driver.allowedConfigKeys).not.toContain("binaryPath");
    expect(driver.allowedConfigKeys).not.toContain("apiKey");

    for (const externalMethodId of ["oauth-personal", "oauth-business"] as const) {
      const method = resolveMethodPortability(AntigravityDriver, externalMethodId);
      expect(method.declared).toBe(true);
      expect(method.credentialOwner).toBe("provider");
      expect(method.credentialExportable).toBe(false);
      expect(method.singleOwnerTransferSupported).toBe(false);
      expect(method.executionModes).toEqual(["host"]);
      expect(method.disposition).toBe("external_sign_in_required");
      expect(method.reasons.some((r) => r.code === "provider_external_login")).toBe(true);
      expect(method.reasons.some((r) => r.code === "ambient_credential_excluded")).toBe(true);
      expect(method.fallbackAlternatives.map((a) => a.kind)).toEqual([
        "sign_in",
        "link_account",
        "config_only_import",
      ]);
      expect(method.hooks.readEligibleCredential).toBeUndefined();
      expect(method.hooks.applyRestoredCredential).toBeUndefined();
    }

    for (const keyMethodId of ["gemini-api-key", "agent-platform"] as const) {
      const method = resolveMethodPortability(AntigravityDriver, keyMethodId);
      expect(method.declared).toBe(true);
      expect(method.credentialOwner).toBe("t3");
      expect(method.credentialExportable).toBe(true);
      expect(method.singleOwnerTransferSupported).toBe(false);
      expect(method.executionModes).toEqual(["host"]);
      expect(method.disposition).toBe("independent_reusable");
      expect(method.hooks.validatePassive).toBeDefined();
      expect(method.hooks.readEligibleCredential).toBeDefined();
      expect(method.hooks.applyRestoredCredential).toBeDefined();
    }
  });

  it.effect(
    "preserves rebindable Vertex/Enterprise project settings while stripping binaryPath, home paths, and ADC paths",
    () =>
      Effect.gen(function* () {
        const enterpriseMethod = resolveMethodPortability(AntigravityDriver, "oauth-business");
        const instance = {
          displayName: "Gemini Enterprise Work",
          enabled: true,
          config: {
            ...decodeAntigravitySettings({
              authMethod: "oauth-business",
              gcpProject: "acme-ai-prod",
              gcpLocation: "us-central1",
              binaryPath: "/Users/alice/.local/bin/agy",
              customModels: [{ slug: "gemini-2.5-pro", name: "Gemini 2.5 Pro" }],
            }),
            homePath: "/Users/alice/.gemini",
          },
          environment: [
            {
              name: "GOOGLE_APPLICATION_CREDENTIALS",
              value: "/Users/alice/.config/gcloud/application_default_credentials.json",
              sensitive: false,
            },
            { name: "GEMINI_HOME", value: "/Users/alice/.gemini", sensitive: false },
          ],
        };

        const projection = projectSafeInstanceSettings(AntigravityDriver, instance, {
          methodId: "oauth-business",
          defaultModel: "gemini-2.5-pro",
          modelOptions: [
            { id: "thought_level", value: "high" },
            { id: "unsafeOption", value: "dropped" },
          ],
        });

        expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
        expect(projection.settings).toEqual({
          displayName: "Gemini Enterprise Work",
          enabled: true,
          defaultModel: "gemini-2.5-pro",
          modelOptions: [{ id: "thought_level", value: "high" }],
          customModels: ["gemini-2.5-pro"],
          portableOptions: {
            authMethod: "oauth-business",
            gcpProject: "acme-ai-prod",
            gcpLocation: "us-central1",
          },
        });
        expect(projection.droppedConfigKeys).toContain("binaryPath");
        expect(projection.droppedConfigKeys).toContain("homePath");
        expect(projection.droppedEnvironmentVariables).toEqual([
          "GOOGLE_APPLICATION_CREDENTIALS",
          "GEMINI_HOME",
        ]);
        const serialized = JSON.stringify(projection.settings);
        expect(serialized).not.toContain("/Users/alice");
        expect(serialized).not.toContain("application_default_credentials.json");

        const validation = yield* enterpriseMethod.hooks.validatePassive!({
          instanceId: ProviderInstanceId.make("agy-enterprise"),
          driverKind: AntigravityDriver.driverKind,
          methodId: "oauth-business",
          config: instance.config,
          environment: instance.environment,
        });
        const eligibility = buildAccountEligibility(AntigravityDriver, {
          instanceId: ProviderInstanceId.make("agy-enterprise"),
          instance,
          authMethodId: "oauth-business",
          validation,
          installed: true,
        });
        expect(decodeAccountEligibilityStrict(eligibility)).toEqual(eligibility);
        expect(eligibility.canExportCredential).toBe(false);
        expect(eligibility.canExportConfig).toBe(true);
        expect(eligibility.supportedExecutionModes).toEqual(["host"]);
      }),
  );

  it.effect(
    "round-trips explicit Gemini and Vertex AI API keys and isolates them from Google, Enterprise, ADC, and ambient process.env",
    () =>
      Effect.gen(function* () {
        const service = yield* CredentialPortability;
        const codec = yield* PortabilityArchiveCodec;

        const geminiInstanceId = ProviderInstanceId.make("agy-gemini-key");
        const geminiConfig = decodeAntigravitySettings({
          authMethod: "gemini-api-key",
          apiKey: "AIza-synthetic-gemini-instance-key",
          binaryPath: "/opt/agy/bin/agy",
        });

        const geminiMethod = resolveMethodPortability(AntigravityDriver, "gemini-api-key");
        const geminiValidation = yield* geminiMethod.hooks.validatePassive!({
          instanceId: geminiInstanceId,
          driverKind: AntigravityDriver.driverKind,
          methodId: "gemini-api-key",
          config: geminiConfig,
        });
        expect(geminiValidation.status).toBe("valid");

        const geminiEligibility = buildAccountEligibility(AntigravityDriver, {
          instanceId: geminiInstanceId,
          instance: { displayName: "Gemini Key", enabled: true, config: geminiConfig },
          authMethodId: "gemini-api-key",
          validation: geminiValidation,
          installed: true,
        });
        expect(decodeAccountEligibilityStrict(geminiEligibility)).toEqual(geminiEligibility);
        expect(geminiEligibility.canExportCredential).toBe(true);
        expect(geminiEligibility.disposition).toBe("independent_reusable");

        const extractedGemini = yield* service.extractInstanceCredentials({
          driver: AntigravityDriver,
          instanceId: geminiInstanceId,
          methodId: "gemini-api-key",
          includeCredential: true,
          instance: { enabled: true, config: geminiConfig },
        });
        expect(extractedGemini.credential).toEqual({
          kind: "reusable_secret",
          fields: { apiKey: "AIza-synthetic-gemini-instance-key" },
        });

        const vertexInstanceId = ProviderInstanceId.make("agy-vertex-key");
        const vertexConfig = decodeAntigravitySettings({
          authMethod: "agent-platform",
          apiKey: "AIza-synthetic-vertex-express-key",
          gcpProject: "vertex-proj-1",
          gcpLocation: "europe-west4",
        });
        const extractedVertex = yield* service.extractInstanceCredentials({
          driver: AntigravityDriver,
          instanceId: vertexInstanceId,
          methodId: "agent-platform",
          includeCredential: true,
          instance: { enabled: true, config: vertexConfig },
        });
        expect(extractedVertex.credential).toEqual({
          kind: "reusable_secret",
          fields: { apiKey: "AIza-synthetic-vertex-express-key" },
        });

        // Round-trip through encrypted .t3accounts archive codec.
        const payload = decodePayloadSync({
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("agy-gemini-1"),
              driver: AntigravityDriver.driverKind,
              sourceInstanceIdHint: geminiInstanceId,
              authMethodId: "gemini-api-key",
              credentialOwner: "t3",
              settings: projectSafeInstanceSettings(
                AntigravityDriver,
                { displayName: "Gemini Key", enabled: true, config: geminiConfig },
                { methodId: "gemini-api-key" },
              ).settings,
              credential: extractedGemini.credential!,
            },
          ],
        });
        const encrypted = yield* codec.encrypt({
          payload,
          password: TEST_PASSWORD,
          options: { kdfProfile: FAST_TEST_KDF_PROFILE },
        });
        const decrypted = yield* codec.decrypt({
          archiveBytes: encrypted.archiveBytes,
          password: TEST_PASSWORD,
        });
        const restored = yield* service.applyRestoredCredential({
          driver: AntigravityDriver,
          instanceId: ProviderInstanceId.make("agy-gemini-restored"),
          instance: {
            enabled: true,
            config: decodeAntigravitySettings({ authMethod: "gemini-api-key" }),
          },
          methodId: "gemini-api-key",
          credential: decrypted.payload.entries[0]!.credential!,
        });
        expect(restored.config).toEqual({ apiKey: "AIza-synthetic-gemini-instance-key" });

        // Agent Platform without explicit API key (ADC + project/region) must not export any credential.
        const adcConfig = decodeAntigravitySettings({
          authMethod: "agent-platform",
          gcpProject: "adc-only-project",
          gcpLocation: "us-central1",
        });
        const adcInstance = {
          enabled: true,
          config: adcConfig,
          environment: [
            {
              name: "GOOGLE_APPLICATION_CREDENTIALS",
              value: "/home/alice/.config/gcloud/adc.json",
              sensitive: false,
            },
          ],
        };
        const vertexMethod = resolveMethodPortability(AntigravityDriver, "agent-platform");
        const adcValidation = yield* vertexMethod.hooks.validatePassive!({
          instanceId: ProviderInstanceId.make("agy-adc"),
          driverKind: AntigravityDriver.driverKind,
          methodId: "agent-platform",
          config: adcConfig,
          environment: adcInstance.environment,
        });
        expect(adcValidation.status).toBe("unverified");
        expect(adcValidation.reasons?.some((r) => r.code === "ambient_credential_excluded")).toBe(
          true,
        );
        const adcEligibility = buildAccountEligibility(AntigravityDriver, {
          instanceId: ProviderInstanceId.make("agy-adc"),
          instance: adcInstance,
          authMethodId: "agent-platform",
          validation: adcValidation,
        });
        expect(decodeAccountEligibilityStrict(adcEligibility)).toEqual(adcEligibility);
        expect(adcEligibility.canExportCredential).toBe(false);

        vi.stubEnv("GEMINI_API_KEY", "ambient-process-gemini-key");
        vi.stubEnv("GOOGLE_API_KEY", "ambient-process-google-key");
        vi.stubEnv("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/ambient-adc.json");
        try {
          const adcExtracted = yield* service.extractInstanceCredentials({
            driver: AntigravityDriver,
            instanceId: ProviderInstanceId.make("agy-adc"),
            methodId: "agent-platform",
            includeCredential: true,
            instance: adcInstance,
          });
          expect(adcExtracted.credential).toBeUndefined();

          const ambientGeminiExtracted = yield* service.extractInstanceCredentials({
            driver: AntigravityDriver,
            instanceId: ProviderInstanceId.make("agy-no-key"),
            methodId: "gemini-api-key",
            includeCredential: true,
            instance: {
              enabled: true,
              config: decodeAntigravitySettings({
                authMethod: "gemini-api-key",
                apiKey: SECRET_REDACTED,
              }),
            },
          });
          expect(ambientGeminiExtracted.credential).toBeUndefined();
        } finally {
          vi.unstubAllEnvs();
        }

        // Google & Enterprise OAuth methods reject credential extraction even if config.apiKey is set.
        for (const externalMethodId of ["oauth-personal", "oauth-business"] as const) {
          const exit = yield* Effect.exit(
            service.extractInstanceCredentials({
              driver: AntigravityDriver,
              instanceId: ProviderInstanceId.make(`agy-${externalMethodId}`),
              methodId: externalMethodId,
              includeCredential: true,
              instance: {
                enabled: true,
                config: decodeAntigravitySettings({
                  authMethod: externalMethodId,
                  apiKey: "should-never-export-for-oauth",
                  gcpProject: "proj",
                  gcpLocation: "us-central1",
                }),
              },
            }),
          );
          assertUnsupportedCredentialExport(exit);
        }
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect("preserves Antigravity SecretReference without resolving secrets on export", () =>
    Effect.gen(function* () {
      const service = yield* CredentialPortability;
      const vaultRef = {
        provider: SecretProviderId.make("1password"),
        reference: SecretReferencePath.make("op://Vault/Antigravity/gemini-key"),
      };
      const config = decodeAntigravitySettings({
        authMethod: "gemini-api-key",
        apiKey: vaultRef,
      });

      const extracted = yield* service.extractInstanceCredentials({
        driver: AntigravityDriver,
        instanceId: ProviderInstanceId.make("agy-vault"),
        methodId: "gemini-api-key",
        includeCredential: true,
        includeSecretReferences: true,
        instance: { enabled: true, config },
      });
      expect(extracted.credential).toBeUndefined();
      expect(extracted.secretReferences).toEqual([{ reference: vaultRef, targetField: "apiKey" }]);
    }).pipe(Effect.provide(testLayer)),
  );
});

describe("GitHub Copilot portability", () => {
  it("declares host-only execution and distinguishes explicit instance tokens from Copilot and gh CLI logins", () => {
    const driver = resolveDriverPortability(CopilotDriver);
    expect(driver.declared).toBe(true);
    expect(driver.credentialExportable).toBe(false);
    expect(driver.singleOwnerTransferSupported).toBe(false);
    expect(driver.executionModes).toEqual(["host"]);
    expect(driver.allowedConfigKeys).toEqual(["customModels"]);
    expect(driver.allowedOptionKeys).toEqual([
      "reasoningEffort",
      "contextWindow",
      "autoTier",
      "agent",
    ]);
    expect(driver.allowedExportEnvVarNames).toEqual([]);

    const tokenMethod = resolveMethodPortability(CopilotDriver, "instance-token");
    expect(tokenMethod.declared).toBe(true);
    expect(tokenMethod.credentialOwner).toBe("t3");
    expect(tokenMethod.credentialExportable).toBe(true);
    expect(tokenMethod.singleOwnerTransferSupported).toBe(false);
    expect(tokenMethod.executionModes).toEqual(["host"]);
    expect(tokenMethod.disposition).toBe("independent_reusable");
    expect(tokenMethod.hooks.validatePassive).toBeDefined();
    expect(tokenMethod.hooks.readEligibleCredential).toBeDefined();
    expect(tokenMethod.hooks.applyRestoredCredential).toBeDefined();

    for (const externalMethodId of ["github", "enterprise", "gh-cli"] as const) {
      const method = resolveMethodPortability(CopilotDriver, externalMethodId);
      expect(method.declared).toBe(true);
      expect(method.credentialOwner).toBe("provider");
      expect(method.credentialExportable).toBe(false);
      expect(method.singleOwnerTransferSupported).toBe(false);
      expect(method.executionModes).toEqual(["host"]);
      expect(method.disposition).toBe("external_sign_in_required");
      expect(method.reasons.some((r) => r.code === "provider_external_login")).toBe(true);
      expect(method.reasons.some((r) => r.code === "ambient_credential_excluded")).toBe(true);
      expect(
        method.reasons.some((r) => /repository authentication|git credentials/i.test(r.message)),
      ).toBe(true);
      expect(method.fallbackAlternatives.map((a) => a.kind)).toEqual([
        "sign_in",
        "link_account",
        "config_only_import",
      ]);
      expect(method.hooks.readEligibleCredential).toBeUndefined();
      expect(method.hooks.applyRestoredCredential).toBeUndefined();
    }
  });

  it.effect(
    "round-trips explicit instance tokens separately from Copilot/gh logins and never spawns git or gh or touches repo auth",
    () =>
      Effect.gen(function* () {
        const service = yield* CredentialPortability;
        const codec = yield* PortabilityArchiveCodec;

        const spawnSpy = vi.fn(() => Effect.die("unexpected child process spawn (git/gh/copilot)"));
        const spySpawnerLayer = Layer.succeed(
          ChildProcessSpawner.ChildProcessSpawner,
          ChildProcessSpawner.make(spawnSpy),
        );

        const initialProcessEnvSnapshot = snapshotRepoAuthProcessEnv();

        const instanceId = ProviderInstanceId.make("copilot-token-instance");
        const instance = {
          displayName: "Copilot Token Instance",
          enabled: true,
          config: decodeCopilotSettings({
            binaryPath: "/usr/local/bin/copilot",
            customModels: [{ slug: "custom/gpt-5", name: "Custom GPT-5" }],
          }),
          environment: [
            {
              name: ProviderInstanceEnvironmentVariableName.make("COPILOT_GITHUB_TOKEN"),
              value: "github_pat_synthetic_instance_token_12345",
              sensitive: true,
            },
          ],
        };

        // Safe settings projection never leaks the instance token or binaryPath.
        const projection = projectSafeInstanceSettings(CopilotDriver, instance, {
          methodId: "instance-token",
          defaultModel: "custom/gpt-5",
          modelOptions: [
            { id: "reasoningEffort", value: "high" },
            { id: "contextWindow", value: "long_context" },
            { id: "unsafeFlag", value: "dropped" },
          ],
        });
        expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
        expect(projection.settings).toEqual({
          displayName: "Copilot Token Instance",
          enabled: true,
          defaultModel: "custom/gpt-5",
          modelOptions: [
            { id: "reasoningEffort", value: "high" },
            { id: "contextWindow", value: "long_context" },
          ],
          customModels: ["custom/gpt-5"],
        });
        expect(projection.droppedConfigKeys).toContain("binaryPath");
        expect(projection.droppedEnvironmentVariables).toContain("COPILOT_GITHUB_TOKEN");
        expect(JSON.stringify(projection.settings)).not.toContain(
          "github_pat_synthetic_instance_token_12345",
        );

        const tokenMethod = resolveMethodPortability(CopilotDriver, "instance-token");
        const validation = yield* tokenMethod.hooks.validatePassive!({
          instanceId,
          driverKind: CopilotDriver.driverKind,
          methodId: "instance-token",
          config: instance.config,
          environment: instance.environment,
        }).pipe(Effect.provide(spySpawnerLayer));
        expect(validation.status).toBe("valid");

        const eligibility = buildAccountEligibility(CopilotDriver, {
          instanceId,
          instance,
          authMethodId: "instance-token",
          validation,
          installed: true,
        });
        expect(decodeAccountEligibilityStrict(eligibility)).toEqual(eligibility);
        expect(eligibility.canExportCredential).toBe(true);
        expect(eligibility.disposition).toBe("independent_reusable");
        expect(eligibility.supportedExecutionModes).toEqual(["host"]);

        const extracted = yield* service
          .extractInstanceCredentials({
            driver: CopilotDriver,
            instanceId,
            methodId: "instance-token",
            includeCredential: true,
            instance,
          })
          .pipe(Effect.provide(spySpawnerLayer));
        expect(extracted.credential).toEqual({
          kind: "reusable_secret",
          fields: { COPILOT_GITHUB_TOKEN: "github_pat_synthetic_instance_token_12345" },
        });

        const payload = decodePayloadSync({
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("copilot-token-1"),
              driver: CopilotDriver.driverKind,
              sourceInstanceIdHint: instanceId,
              authMethodId: "instance-token",
              credentialOwner: "t3",
              settings: projection.settings,
              credential: extracted.credential!,
            },
          ],
        });
        const encrypted = yield* codec.encrypt({
          payload,
          password: TEST_PASSWORD,
          options: { kdfProfile: FAST_TEST_KDF_PROFILE },
        });
        const decrypted = yield* codec.decrypt({
          archiveBytes: encrypted.archiveBytes,
          password: TEST_PASSWORD,
        });
        const restored = yield* service
          .applyRestoredCredential({
            driver: CopilotDriver,
            instanceId: ProviderInstanceId.make("copilot-restored"),
            instance: { enabled: true, config: decodeCopilotSettings({}) },
            methodId: "instance-token",
            credential: decrypted.payload.entries[0]!.credential!,
          })
          .pipe(Effect.provide(spySpawnerLayer));
        expect(restored.environment).toEqual([
          {
            name: ProviderInstanceEnvironmentVariableName.make("COPILOT_GITHUB_TOKEN"),
            value: "github_pat_synthetic_instance_token_12345",
            sensitive: true,
          },
        ]);

        // Ambient host tokens (such as shared gh CLI GH_TOKEN or git repository env) are never exported.
        vi.stubEnv("COPILOT_GITHUB_TOKEN", "ambient-host-copilot-token");
        vi.stubEnv("GH_TOKEN", "ambient-repo-gh-cli-token");
        vi.stubEnv("GITHUB_TOKEN", "ambient-github-token");
        try {
          const ambientMissingValidation = yield* tokenMethod.hooks.validatePassive!({
            instanceId: ProviderInstanceId.make("copilot-no-instance-token"),
            driverKind: CopilotDriver.driverKind,
            methodId: "instance-token",
            config: decodeCopilotSettings({}),
            environment: [],
          }).pipe(Effect.provide(spySpawnerLayer));
          expect(ambientMissingValidation.status).toBe("missing");

          const ambientExtracted = yield* service
            .extractInstanceCredentials({
              driver: CopilotDriver,
              instanceId: ProviderInstanceId.make("copilot-no-instance-token"),
              methodId: "instance-token",
              includeCredential: true,
              instance: { enabled: true, config: decodeCopilotSettings({}), environment: [] },
            })
            .pipe(Effect.provide(spySpawnerLayer));
          expect(ambientExtracted.credential).toBeUndefined();

          const redactedExtracted = yield* service
            .extractInstanceCredentials({
              driver: CopilotDriver,
              instanceId: ProviderInstanceId.make("copilot-redacted"),
              methodId: "instance-token",
              includeCredential: true,
              instance: {
                enabled: true,
                config: decodeCopilotSettings({}),
                environment: [
                  {
                    name: ProviderInstanceEnvironmentVariableName.make("COPILOT_GITHUB_TOKEN"),
                    value: SECRET_REDACTED,
                    sensitive: true,
                    valueRedacted: true,
                  },
                ],
              },
            })
            .pipe(Effect.provide(spySpawnerLayer));
          expect(redactedExtracted.credential).toBeUndefined();

          // Copilot device/browser login and shared gh CLI login cannot export credentials even if an env token exists.
          for (const externalMethodId of ["github", "enterprise", "gh-cli"] as const) {
            const externalMethod = resolveMethodPortability(CopilotDriver, externalMethodId);
            const extValidation = yield* externalMethod.hooks.validatePassive!({
              instanceId: ProviderInstanceId.make(`copilot-${externalMethodId}`),
              driverKind: CopilotDriver.driverKind,
              methodId: externalMethodId,
              config: decodeCopilotSettings({}),
              environment: instance.environment,
            }).pipe(Effect.provide(spySpawnerLayer));
            expect(extValidation.status).toBe("unverified");

            const extEligibility = buildAccountEligibility(CopilotDriver, {
              instanceId: ProviderInstanceId.make(`copilot-${externalMethodId}`),
              instance,
              authMethodId: externalMethodId,
              validation: extValidation,
              installed: true,
            });
            expect(decodeAccountEligibilityStrict(extEligibility)).toEqual(extEligibility);
            expect(extEligibility.canExportCredential).toBe(false);

            const exit = yield* Effect.exit(
              service
                .extractInstanceCredentials({
                  driver: CopilotDriver,
                  instanceId: ProviderInstanceId.make(`copilot-${externalMethodId}`),
                  methodId: externalMethodId,
                  includeCredential: true,
                  instance,
                })
                .pipe(Effect.provide(spySpawnerLayer)),
            );
            assertUnsupportedCredentialExport(exit);
          }

          // Verify host repository / gh env remained completely untouched during all calls.
          expect(snapshotRepoAuthProcessEnv()).toEqual({
            COPILOT_GITHUB_TOKEN: "ambient-host-copilot-token",
            GH_TOKEN: "ambient-repo-gh-cli-token",
            GITHUB_TOKEN: "ambient-github-token",
            GIT_ASKPASS: initialProcessEnvSnapshot.GIT_ASKPASS,
            GIT_CONFIG_GLOBAL: initialProcessEnvSnapshot.GIT_CONFIG_GLOBAL,
          });
        } finally {
          vi.unstubAllEnvs();
        }

        expect(spawnSpy).not.toHaveBeenCalled();
        expect(snapshotRepoAuthProcessEnv()).toEqual(initialProcessEnvSnapshot);
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect("preserves SecretReference on Copilot instance-token without resolving it", () =>
    Effect.gen(function* () {
      const service = yield* CredentialPortability;
      const vaultRef = {
        provider: SecretProviderId.make("1password"),
        reference: SecretReferencePath.make("op://Vault/Copilot/token"),
      };
      const instance = {
        enabled: true,
        config: decodeCopilotSettings({}),
        environment: [
          {
            name: ProviderInstanceEnvironmentVariableName.make("COPILOT_GITHUB_TOKEN"),
            value: vaultRef,
            sensitive: true,
          },
        ],
      };

      const extracted = yield* service.extractInstanceCredentials({
        driver: CopilotDriver,
        instanceId: ProviderInstanceId.make("copilot-vault"),
        methodId: "instance-token",
        includeCredential: true,
        includeSecretReferences: true,
        instance,
      });
      expect(extracted.credential).toBeUndefined();
      expect(extracted.secretReferences).toEqual([
        { reference: vaultRef, envVarName: "COPILOT_GITHUB_TOKEN" },
      ]);
    }).pipe(Effect.provide(testLayer)),
  );
});
