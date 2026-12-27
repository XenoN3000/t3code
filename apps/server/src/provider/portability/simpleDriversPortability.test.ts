import { describe, expect, it } from "@effect/vitest";
import { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PortabilityAccountEligibility,
  PortabilitySafeSettings,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId } from "@t3tools/contracts/secretReference";
import { AcpRegistryDriver } from "@t3tools/provider-acp-registry/server/driver";
import {
  buildAccountEligibility,
  projectSafeInstanceSettings,
  resolveDriverPortability,
  resolveMethodPortability,
} from "@t3tools/provider-core/server/portability";
import { FxDriver } from "@t3tools/provider-fx/server";
import { KiroDriver } from "@t3tools/provider-kiro/server";
import { makeMuseEnvironment } from "../../../../../packages/provider-muse/src/server/capabilities.ts";
import { MuseDriver } from "@t3tools/provider-muse/server/driver";
import { OpenCodeDriver } from "@t3tools/provider-opencode/server/driver";
import { PiDriver } from "@t3tools/provider-pi/server/driver";

const decodeSafeSettingsStrict = decodePortabilityPublicStrict(PortabilitySafeSettings);
const decodeAccountEligibilityStrict = decodePortabilityPublicStrict(PortabilityAccountEligibility);

describe("OpenCode portability", () => {
  it("classifies local vs external server endpoints for review and never claims model auth", () => {
    const resolved = resolveDriverPortability(OpenCodeDriver);
    expect(resolved.declared).toBe(true);
    expect(resolved.credentialExportable).toBe(false);
    expect(resolved.singleOwnerTransferSupported).toBe(false);
    expect(resolved.executionModes).toEqual(["host"]);

    const localInstance = {
      displayName: "OpenCode Local",
      enabled: true,
      config: {
        binaryPath: "/usr/local/bin/opencode",
        serverUrl: "http://127.0.0.1:4096",
        serverPassword: "inline-server-password",
        customModels: [{ slug: "openai/gpt-5", displayName: "GPT-5" }],
      },
    };
    const localProjection = projectSafeInstanceSettings(OpenCodeDriver, localInstance);
    expect(decodeSafeSettingsStrict(localProjection.settings)).toEqual(localProjection.settings);
    expect(localProjection.settings.endpoint).toEqual({
      origin: "http://127.0.0.1:4096",
      kind: "local_service",
    });
    expect(localProjection.settings.customModels).toEqual(["openai/gpt-5"]);
    expect(localProjection.droppedConfigKeys).toContain("binaryPath");
    expect(localProjection.droppedConfigKeys).toContain("serverPassword");
    expect(JSON.stringify(localProjection.settings)).not.toContain("inline-server-password");

    const vaultRef = {
      provider: SecretProviderId.make("onepassword"),
      reference: "op://Vault/OpenCode/password",
    };
    const externalInstance = {
      displayName: "OpenCode Remote",
      enabled: true,
      config: {
        binaryPath: "/opt/bin/opencode",
        serverUrl: "https://opencode.example.com:4096",
        serverPassword: vaultRef,
        customModels: [],
      },
    };
    const externalProjection = projectSafeInstanceSettings(OpenCodeDriver, externalInstance);
    expect(externalProjection.settings.endpoint).toEqual({
      origin: "https://opencode.example.com:4096",
      kind: "external_server",
    });
    expect(externalProjection.externalReferences).toEqual([
      { reference: vaultRef, targetField: "serverPassword" },
    ]);

    const eligibility = buildAccountEligibility(OpenCodeDriver, {
      instanceId: ProviderInstanceId.make("opencode-remote"),
      instance: externalInstance,
      installed: true,
    });
    expect(decodeAccountEligibilityStrict(eligibility)).toEqual(eligibility);
    expect(eligibility.canExportCredential).toBe(false);
    expect(eligibility.hasEndpointReviewItem).toBe(true);
    expect(eligibility.hasVaultReference).toBe(true);
    expect(eligibility.reasons.some((reason) => reason.code === "endpoint_review_required")).toBe(
      true,
    );
    expect(eligibility.reasons.some((reason) => reason.code === "provider_external_login")).toBe(
      true,
    );
  });
});

describe("fx portability", () => {
  it("preserves safe config and model options without duplicating shared CLI login", () => {
    const resolved = resolveDriverPortability(FxDriver);
    expect(resolved.declared).toBe(true);
    expect(resolved.disposition).toBe("config_only");
    expect(resolved.credentialExportable).toBe(false);
    expect(resolved.singleOwnerTransferSupported).toBe(false);
    expect(resolved.executionModes).toEqual(["host"]);

    const method = resolveMethodPortability(FxDriver, "cli-login");
    expect(method.declared).toBe(true);
    expect(method.credentialOwner).toBe("provider");
    expect(method.credentialExportable).toBe(false);
    expect(method.singleOwnerTransferSupported).toBe(false);
    expect(method.executionModes).toEqual(["host"]);

    const projection = projectSafeInstanceSettings(
      FxDriver,
      {
        displayName: "fx",
        enabled: true,
        config: {
          binaryPath: "/usr/local/bin/fx",
          customModels: [{ slug: "codex:gpt-5", displayName: "GPT-5" }],
        },
      },
      {
        methodId: "cli-login",
        defaultModel: "codex:gpt-5",
        modelOptions: [{ id: "effort", value: "high" }],
      },
    );
    expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
    expect(projection.settings.defaultModel).toBe("codex:gpt-5");
    expect(projection.settings.customModels).toEqual(["codex:gpt-5"]);
    expect(projection.settings.modelOptions).toEqual([{ id: "effort", value: "high" }]);
    expect(projection.droppedConfigKeys).toContain("binaryPath");

    const eligibility = buildAccountEligibility(FxDriver, {
      instanceId: ProviderInstanceId.make("fx-default"),
      instance: { enabled: true, config: { binaryPath: "/usr/local/bin/fx" } },
      authMethodId: "cli-login",
      installed: true,
    });
    expect(decodeAccountEligibilityStrict(eligibility)).toEqual(eligibility);
    expect(eligibility.canExportCredential).toBe(false);
    expect(eligibility.canExportConfig).toBe(true);
  });
});

describe("Kiro, Pi, and Muse portability", () => {
  it("keeps Kiro CLI login external and never equates installed binary with verified auth", () => {
    const method = resolveMethodPortability(KiroDriver, "cli-login");
    expect(method.declared).toBe(true);
    expect(method.credentialOwner).toBe("provider");
    expect(method.credentialExportable).toBe(false);
    expect(method.singleOwnerTransferSupported).toBe(false);
    expect(method.executionModes).toEqual(["host"]);

    const projection = projectSafeInstanceSettings(KiroDriver, {
      enabled: true,
      config: {
        binaryPath: "/usr/local/bin/kiro-cli",
        customModels: [{ slug: "claude-sonnet-4", displayName: "Sonnet" }],
      },
    });
    expect(projection.settings.customModels).toEqual(["claude-sonnet-4"]);
    expect(projection.droppedConfigKeys).toContain("binaryPath");

    const eligibility = buildAccountEligibility(KiroDriver, {
      instanceId: ProviderInstanceId.make("kiro-1"),
      instance: { enabled: true, config: { binaryPath: "/usr/local/bin/kiro-cli" } },
      authMethodId: "cli-login",
      installed: true,
      validation: { status: "unverified" },
    });
    expect(decodeAccountEligibilityStrict(eligibility)).toEqual(eligibility);
    expect(eligibility.canExportCredential).toBe(false);
    expect(eligibility.reasons.some((reason) => reason.code === "credential_unverified")).toBe(
      true,
    );
    expect(eligibility.fallbackAlternatives.some((alt) => alt.kind === "sign_in")).toBe(true);
  });

  it("keeps Pi CLI login external and filters unsafe launchArgs", () => {
    const method = resolveMethodPortability(PiDriver, "cli-login");
    expect(method.declared).toBe(true);
    expect(method.credentialOwner).toBe("provider");
    expect(method.credentialExportable).toBe(false);
    expect(method.singleOwnerTransferSupported).toBe(false);
    expect(method.executionModes).toEqual(["host"]);

    const safeProjection = projectSafeInstanceSettings(PiDriver, {
      enabled: true,
      config: {
        binaryPath: "/usr/local/bin/pi",
        launchArgs: "--verbose",
        customModels: [{ slug: "pi-custom", displayName: "Pi Custom" }],
      },
    });
    expect(safeProjection.settings.portableOptions).toEqual({ launchArgs: "--verbose" });
    expect(safeProjection.settings.customModels).toEqual(["pi-custom"]);
    expect(safeProjection.droppedConfigKeys).toContain("binaryPath");

    const unsafeProjection = projectSafeInstanceSettings(PiDriver, {
      enabled: true,
      config: {
        binaryPath: "/usr/local/bin/pi",
        launchArgs: "--api-key=sk-secret-123",
      },
    });
    expect(unsafeProjection.settings.portableOptions).toBeUndefined();
    expect(unsafeProjection.droppedConfigKeys).toContain("launchArgs");
  });

  it("keeps Muse CLI login external and isolates explicit instance-scoped META_API_KEY", () => {
    const strippedHostEnv = makeMuseEnvironment({
      PATH: "/usr/bin",
      META_API_KEY: "ambient-host-secret",
    });
    expect(strippedHostEnv.META_API_KEY).toBeUndefined();

    const cliMethod = resolveMethodPortability(MuseDriver, "cli-login");
    expect(cliMethod.declared).toBe(true);
    expect(cliMethod.credentialOwner).toBe("provider");
    expect(cliMethod.credentialExportable).toBe(false);
    expect(cliMethod.singleOwnerTransferSupported).toBe(false);
    expect(cliMethod.executionModes).toEqual(["host"]);

    const envMethod = resolveMethodPortability(MuseDriver, "env-api-key");
    expect(envMethod.declared).toBe(true);
    expect(envMethod.credentialOwner).toBe("env");
    expect(envMethod.credentialExportable).toBe(false);
    expect(envMethod.singleOwnerTransferSupported).toBe(false);

    const vaultRef = {
      provider: SecretProviderId.make("onepassword"),
      reference: "op://Vault/Muse/META_API_KEY",
    };
    const projection = projectSafeInstanceSettings(
      MuseDriver,
      {
        enabled: true,
        environment: [
          { name: "META_API_KEY", value: vaultRef, sensitive: true },
          { name: "UNRELATED_SECRET", value: "literal-secret", sensitive: true },
        ],
        config: {
          binaryPath: "/usr/local/bin/muse",
          customModels: [{ slug: "muse-1", displayName: "Muse 1" }],
        },
      },
      { methodId: "env-api-key" },
    );
    expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
    expect(projection.settings.customModels).toEqual(["muse-1"]);
    expect(projection.droppedConfigKeys).toContain("binaryPath");
    expect(projection.externalReferences).toEqual([
      { reference: vaultRef, envVarName: "META_API_KEY" },
    ]);
    expect(projection.droppedEnvironmentVariables).toContain("UNRELATED_SECRET");
    expect(JSON.stringify(projection.settings)).not.toContain("literal-secret");
  });
});

describe("ACP Registry and manual ACP portability", () => {
  it("preserves safe registry/local preferences, strips commandPath, and never reads vendor stores", () => {
    const method = resolveMethodPortability(AcpRegistryDriver, "acp-auth");
    expect(method.declared).toBe(true);
    expect(method.credentialOwner).toBe("provider");
    expect(method.credentialExportable).toBe(false);
    expect(method.singleOwnerTransferSupported).toBe(false);
    expect(method.executionModes).toEqual(["host"]);

    const registryProjection = projectSafeInstanceSettings(AcpRegistryDriver, {
      displayName: "Devin ACP",
      enabled: true,
      config: {
        source: "registry",
        agentId: "devin",
        commandPath: "/opt/acp/devin",
        commandArgs: ["--stdio"],
        authMethodId: "oauth",
        distribution: "npx",
        customModels: [{ slug: "devin-pro", displayName: "Devin Pro" }],
      },
    });
    expect(decodeSafeSettingsStrict(registryProjection.settings)).toEqual(
      registryProjection.settings,
    );
    expect(registryProjection.settings.portableOptions).toEqual({
      source: "registry",
      agentId: "devin",
      authMethodId: "oauth",
      distribution: "npx",
    });
    expect(registryProjection.settings.customModels).toEqual(["devin-pro"]);
    expect(registryProjection.droppedConfigKeys).toContain("commandPath");
    expect(registryProjection.droppedConfigKeys).toContain("commandArgs");

    const localProjection = projectSafeInstanceSettings(AcpRegistryDriver, {
      displayName: "Manual ACP",
      enabled: true,
      config: {
        source: "local",
        agentId: "",
        commandPath: "/usr/local/bin/custom-acp",
        commandArgs: ["--acp"],
        authMethodId: "terminal-login",
        distribution: "binary",
        customModels: [],
      },
    });
    expect(localProjection.settings.portableOptions).toEqual({
      source: "local",
      agentId: "",
      authMethodId: "terminal-login",
      distribution: "binary",
    });
    expect(localProjection.droppedConfigKeys).toContain("commandPath");
    expect(localProjection.droppedConfigKeys).toContain("commandArgs");

    const eligibility = buildAccountEligibility(AcpRegistryDriver, {
      instanceId: ProviderInstanceId.make("acp-1"),
      instance: {
        enabled: true,
        config: { source: "local", commandPath: "/usr/local/bin/custom-acp" },
      },
      authMethodId: "acp-auth",
      installed: true,
    });
    expect(decodeAccountEligibilityStrict(eligibility)).toEqual(eligibility);
    expect(eligibility.canExportCredential).toBe(false);
    expect(eligibility.supportedExecutionModes).toEqual(["host"]);
  });
});
