import { describe, expect, it } from "@effect/vitest";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PortabilityAccountEligibility,
  PortabilitySafeSettings,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId } from "@t3tools/contracts/secretReference";
import { makeProviderSettingsSchema, secretSetting } from "@t3tools/contracts/settings";
import { SettingsSecretValue } from "@t3tools/contracts/settingsSecretValue";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

import type { ProviderAuthController } from "./auth.ts";
import type { ProviderDriver } from "./driver.ts";
import {
  DEFAULT_DRIVER_PORTABILITY,
  buildAccountEligibility,
  projectSafeInstanceSettings,
  resolveDriverPortability,
  resolveMethodPortability,
} from "./portability.ts";

const decodeSafeSettingsStrict = decodePortabilityPublicStrict(PortabilitySafeSettings);
const decodeAccountEligibilityStrict = decodePortabilityPublicStrict(PortabilityAccountEligibility);

const FixtureSettings = makeProviderSettingsSchema({
  enabled: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(true))),
  binaryPath: Schema.String.pipe(Schema.withDecodingDefault(Effect.succeed(""))),
  commandPath: Schema.String.pipe(Schema.withDecodingDefault(Effect.succeed(""))),
  homePath: Schema.String.pipe(Schema.withDecodingDefault(Effect.succeed(""))),
  shadowHomePath: Schema.String.pipe(Schema.withDecodingDefault(Effect.succeed(""))),
  launchArgs: Schema.String.pipe(Schema.withDecodingDefault(Effect.succeed(""))),
  apiKey: SettingsSecretValue.pipe(secretSetting, Schema.withDecodingDefault(Effect.succeed(""))),
  region: Schema.String.pipe(Schema.withDecodingDefault(Effect.succeed("us-east-1"))),
  modelTier: Schema.String.pipe(Schema.withDecodingDefault(Effect.succeed("standard"))),
  endpointUrl: Schema.String.pipe(Schema.withDecodingDefault(Effect.succeed(""))),
  customModels: Schema.Array(Schema.String).pipe(Schema.withDecodingDefault(Effect.succeed([]))),
});
type FixtureSettings = typeof FixtureSettings.Type;
const decodeFixtureSettings = Schema.decodeSync(FixtureSettings);

function makeFixtureDriver(
  portability?: ProviderDriver<FixtureSettings>["portability"],
): ProviderDriver<FixtureSettings> {
  return {
    driverKind: ProviderDriverKind.make("fixtureDriver"),
    metadata: {
      displayName: "Fixture Driver",
    },
    configSchema: FixtureSettings,
    defaultConfig: () => decodeFixtureSettings({}),
    create: () => Effect.die("not used in portability unit tests"),
    ...(portability ? { portability } : {}),
  };
}

describe("portability", () => {
  it("resolves newly registered drivers with no portability declaration to conservative config-only defaults", () => {
    const undeclaredDriver = makeFixtureDriver();
    const resolved = resolveDriverPortability(undeclaredDriver);

    expect(resolved).toEqual(DEFAULT_DRIVER_PORTABILITY);
    expect(resolved.declared).toBe(false);
    expect(resolved.disposition).toBe("config_only");
    expect(resolved.credentialExportable).toBe(false);
    expect(resolved.singleOwnerTransferSupported).toBe(false);
    expect(resolved.executionModes).toEqual(["host"]);
    expect(resolved.allowedConfigKeys).toEqual([]);
    expect(resolved.allowedOptionKeys).toEqual([]);
    expect(resolved.allowedExportEnvVarNames).toEqual([]);

    const method = resolveMethodPortability(undeclaredDriver, "oauth");
    expect(method.declared).toBe(false);
    expect(method.credentialExportable).toBe(false);
    expect(method.singleOwnerTransferSupported).toBe(false);
    expect(method.executionModes).toEqual(["host"]);
    expect(method.executionModes).not.toContain("local_host_auth");
    expect(method.hooks.readEligibleCredential).toBeUndefined();
    expect(method.hooks.applyRestoredCredential).toBeUndefined();
    expect(method.hooks.prepareSingleOwnerTransfer).toBeUndefined();
    expect(method.hooks.executeLocalHostAuth).toBeUndefined();

    const projection = projectSafeInstanceSettings(undeclaredDriver, {
      displayName: "Work Account",
      accentColor: "#336699",
      enabled: true,
      usageAccess: "denied",
      config: {
        binaryPath: "/usr/local/bin/fixture-cli",
        commandPath: "/opt/fixture/bin",
        homePath: "/home/alice/.fixture",
        shadowHomePath: "/home/alice/.fixture-shadow",
        launchArgs: "--api-key=sk-secret /home/alice/secret",
        apiKey: "sk-undeclared-secret",
        region: "eu-west-1",
        customModels: ["model-a"],
        unknownExtra: "should-be-dropped",
      },
      environment: [
        { name: "FIXTURE_API_KEY", value: "sk-env-secret", sensitive: true },
        { name: "HOME", value: "/home/alice", sensitive: false },
        { name: "CUSTOM_PLAIN", value: "hello", sensitive: false },
      ],
    });

    expect(projection.settings).toEqual({
      displayName: "Work Account",
      accentColor: "#336699",
      enabled: true,
      usageAccess: "denied",
    });
    expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
    expect(projection.allowedEnvironmentVariables).toEqual({});
    expect(projection.declaredEndpoints).toEqual([]);
    expect(projection.externalReferenceNames).toEqual([]);
    expect(projection.droppedEnvironmentVariables).toEqual([
      "FIXTURE_API_KEY",
      "HOME",
      "CUSTOM_PLAIN",
    ]);

    const eligibility = buildAccountEligibility(undeclaredDriver, {
      instanceId: ProviderInstanceId.make("fixture-1"),
      instance: {
        displayName: "Work Account",
        enabled: true,
        config: { apiKey: "sk-undeclared-secret" },
      },
      authMethodId: "oauth",
    });

    expect(decodeAccountEligibilityStrict(eligibility)).toEqual(eligibility);
    expect(eligibility.disposition).toBe("config_only");
    expect(eligibility.canExportConfig).toBe(true);
    expect(eligibility.canExportCredential).toBe(false);
    expect(eligibility.supportedExecutionModes).toEqual(["host"]);
    expect(eligibility.methods).toHaveLength(1);
    expect(eligibility.methods[0]?.canExportCredential).toBe(false);
    expect(eligibility.methods[0]?.requiresSingleOwnerHandoff).toBe(false);
    expect(eligibility.methods[0]?.supportedExecutionModes).toEqual(["host"]);
  });

  it("enforces conservative fallback on undeclared methods for partially declared drivers", () => {
    const partialDriver = makeFixtureDriver({
      allowedConfigKeys: ["region", "customModels"],
      allowedOptionKeys: ["reasoningEffort"],
      methods: [
        {
          methodId: "api-key",
          label: "API Key",
          credentialOwner: "t3",
          credentialExportable: true,
          executionModes: ["host", "local_host_auth"],
          readEligibleCredential: () =>
            Effect.succeed({ kind: "reusable_secret", fields: { apiKey: "sk-test" } }),
          executeLocalHostAuth: () => Effect.succeed({ accepted: true }),
        },
        {
          methodId: "browser-oauth",
          label: "Browser Sign-In",
          credentialOwner: "external",
          // credentialExportable and executionModes omitted -> must stay false / ["host"]
        },
      ],
    });

    const apiKeyMethod = resolveMethodPortability(partialDriver, "api-key");
    expect(apiKeyMethod.declared).toBe(true);
    expect(apiKeyMethod.credentialExportable).toBe(true);
    expect(apiKeyMethod.executionModes).toEqual(["host", "local_host_auth"]);
    expect(apiKeyMethod.hooks.readEligibleCredential).toBeDefined();
    expect(apiKeyMethod.hooks.executeLocalHostAuth).toBeDefined();

    const browserMethod = resolveMethodPortability(partialDriver, "browser-oauth");
    expect(browserMethod.declared).toBe(true);
    expect(browserMethod.credentialOwner).toBe("external");
    expect(browserMethod.contractCredentialOwner).toBe("provider");
    expect(browserMethod.credentialExportable).toBe(false);
    expect(browserMethod.singleOwnerTransferSupported).toBe(false);
    expect(browserMethod.executionModes).toEqual(["host"]);
    expect(browserMethod.disposition).toBe("external_sign_in_required");

    const undeclaredMethod = resolveMethodPortability(partialDriver, "device-code");
    expect(undeclaredMethod.declared).toBe(false);
    expect(undeclaredMethod.credentialExportable).toBe(false);
    expect(undeclaredMethod.singleOwnerTransferSupported).toBe(false);
    expect(undeclaredMethod.executionModes).toEqual(["host"]);
    expect(undeclaredMethod.executionModes).not.toContain("local_host_auth");
    expect(undeclaredMethod.disposition).toBe("config_only");
    expect(undeclaredMethod.hooks.readEligibleCredential).toBeUndefined();
    expect(undeclaredMethod.hooks.executeLocalHostAuth).toBeUndefined();

    const eligibilityUndeclared = buildAccountEligibility(partialDriver, {
      instanceId: ProviderInstanceId.make("fixture-partial"),
      instance: { displayName: "Partial", enabled: true, config: {} },
      authMethodId: "device-code",
      knownMethodIds: ["api-key", "browser-oauth", "device-code"],
    });

    expect(decodeAccountEligibilityStrict(eligibilityUndeclared)).toEqual(eligibilityUndeclared);
    expect(eligibilityUndeclared.canExportCredential).toBe(false);
    expect(eligibilityUndeclared.supportedExecutionModes).toEqual(["host"]);
    expect(eligibilityUndeclared.methods.map((m) => m.methodId)).toEqual([
      "api-key",
      "browser-oauth",
      "device-code",
    ]);
    expect(eligibilityUndeclared.methods.find((m) => m.methodId === "device-code")).toMatchObject({
      canExportCredential: false,
      requiresSingleOwnerHandoff: false,
      supportedExecutionModes: ["host"],
    });

    // Validation failures / uninstalled state must suppress credential export even for reusable methods.
    const expiredEligibility = buildAccountEligibility(partialDriver, {
      instanceId: ProviderInstanceId.make("fixture-expired"),
      instance: { displayName: "Expired", enabled: true, config: {} },
      authMethodId: "api-key",
      validation: { status: "expired" },
    });
    expect(expiredEligibility.disposition).toBe("expired");
    expect(expiredEligibility.canExportCredential).toBe(false);

    const uninstalledEligibility = buildAccountEligibility(partialDriver, {
      instanceId: ProviderInstanceId.make("fixture-uninstalled"),
      instance: { displayName: "Missing", enabled: true, config: {} },
      authMethodId: "api-key",
      installed: false,
    });
    expect(uninstalledEligibility.disposition).toBe("uninstalled_driver");
    expect(uninstalledEligibility.canExportCredential).toBe(false);
  });

  it("projects allowlist-only safe settings and records vault references without resolving secrets", () => {
    const driver = makeFixtureDriver({
      // Intentionally include forbidden/secret keys in allowlist to verify defense-in-depth stripping.
      allowedConfigKeys: [
        "region",
        "modelTier",
        "customModels",
        "launchArgs",
        "binaryPath",
        "homePath",
        "apiKey",
      ],
      allowedOptionKeys: ["reasoningEffort"],
      allowedExportEnvVarNames: ["FIXTURE_REGION", "FIXTURE_API_KEY"],
      declaredEndpoints: ({ config }) =>
        config.endpointUrl
          ? [
              { origin: config.endpointUrl, kind: "external_server" },
              { origin: "https://user:pass@secret.example.com", kind: "external_server" },
              { origin: "javascript:alert(1)", kind: "external_server" },
            ]
          : [],
    });

    const vaultRefConfig = {
      provider: SecretProviderId.make("1password"),
      reference: "op://Engineering/Fixture/api-key",
    };
    const vaultRefEnv = {
      provider: SecretProviderId.make("1password"),
      reference: "op://Engineering/Fixture/env-key",
    };

    const projection = projectSafeInstanceSettings(
      driver,
      {
        displayName: "Staging",
        enabled: true,
        usageAccess: "allowed",
        config: {
          region: "us-west-2",
          modelTier: "pro",
          customModels: ["custom-1", { slug: "custom-2" }],
          binaryPath: "/usr/local/bin/fixture",
          commandPath: "/opt/bin/fixture",
          homePath: "/home/alice/.fixture",
          shadowHomePath: "/home/alice/.shadow",
          launchArgs: "--api-key=sk-unsafe /home/alice/key",
          apiKey: vaultRefConfig,
          endpointUrl: "https://proxy.example.com:8443/v1?token=leak",
          unknownOption: "dropped",
          token: "sk-raw-token",
        },
        environment: [
          { name: "FIXTURE_REGION", value: "us-west-2", sensitive: false },
          { name: "FIXTURE_API_KEY", value: "sk-secret-env", sensitive: true },
          { name: "VAULT_TOKEN", value: vaultRefEnv, sensitive: true },
          { name: "AMBIENT_HOME", value: "/home/alice", sensitive: false },
        ],
      },
      {
        defaultModel: "fixture-model-1",
        modelOptions: [
          { id: "reasoningEffort", value: "high" },
          { id: "unsafeFlag", value: true },
        ],
      },
    );

    expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
    expect(projection.settings).toEqual({
      displayName: "Staging",
      enabled: true,
      usageAccess: "allowed",
      defaultModel: "fixture-model-1",
      modelOptions: [{ id: "reasoningEffort", value: "high" }],
      customModels: ["custom-1", "custom-2"],
      endpoint: {
        origin: "https://proxy.example.com:8443",
        kind: "external_server",
      },
      portableOptions: {
        region: "us-west-2",
        modelTier: "pro",
      },
    });

    const serialized = JSON.stringify(projection.settings);
    expect(serialized).not.toContain("/usr/local/bin/fixture");
    expect(serialized).not.toContain("/home/alice");
    expect(serialized).not.toContain("sk-unsafe");
    expect(serialized).not.toContain("sk-raw-token");
    expect(serialized).not.toContain("sk-secret-env");
    expect(serialized).not.toContain("op://");
    expect(serialized).not.toContain("user:pass");
    expect(serialized).not.toContain("secret.example.com");
    expect(serialized).not.toContain("token=leak");
    expect(serialized).not.toContain("unknownOption");

    expect(projection.externalReferenceNames).toEqual(["apiKey", "VAULT_TOKEN"]);
    expect(projection.externalReferences).toEqual([
      { reference: vaultRefConfig, targetField: "apiKey" },
      { reference: vaultRefEnv, envVarName: "VAULT_TOKEN" },
    ]);
    expect(projection.declaredEndpoints).toEqual([
      { origin: "https://proxy.example.com:8443", kind: "external_server" },
    ]);
    expect(projection.allowedEnvironmentVariables).toEqual({
      FIXTURE_REGION: "us-west-2",
    });
    expect(projection.droppedEnvironmentVariables).toEqual(["FIXTURE_API_KEY", "AMBIENT_HOME"]);
  });

  it("supports optional inspectPortability on ProviderAuthController without breaking existing controllers", () => {
    const controllerWithoutHook: ProviderAuthController = {
      start: () => Effect.die("unused"),
      complete: () => Effect.die("unused"),
      cancel: () => Effect.die("unused"),
      logout: () => Effect.die("unused"),
      subscribe: () => {
        throw new Error("unused");
      },
    };
    expect(controllerWithoutHook.inspectPortability).toBeUndefined();

    const controllerWithHook: ProviderAuthController = {
      ...controllerWithoutHook,
      inspectPortability: () =>
        Effect.succeed({
          methodId: "api-key",
          credentialOwner: "t3",
          validation: { status: "valid", identityHint: { accountEmail: "ada@example.com" } },
          credentialExportable: true,
        }),
    };
    expect(controllerWithHook.inspectPortability).toBeDefined();
  });
});
