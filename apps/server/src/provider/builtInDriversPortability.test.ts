import { describe, expect, it } from "@effect/vitest";
import { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PortabilityAccountEligibility,
  PortabilitySafeSettings,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId } from "@t3tools/contracts/secretReference";
import {
  buildAccountEligibility,
  projectSafeInstanceSettings,
  resolveDriverPortability,
  resolveMethodPortability,
} from "@t3tools/provider-core/server/portability";

import { BUILT_IN_DRIVERS } from "./builtInDrivers.ts";

const decodeSafeSettingsStrict = decodePortabilityPublicStrict(PortabilitySafeSettings);
const decodeAccountEligibilityStrict = decodePortabilityPublicStrict(PortabilityAccountEligibility);

const SYNTHETIC_SECRET_LITERALS = [
  "sk-synthetic-api-key-12345",
  "synthetic-server-password-999",
  "ghp_synthetic_token_abcdef",
  "synthetic-meta-api-key",
  "synthetic-cursor-secret",
  "op://SyntheticVault/Account/credential",
] as const;

const SYNTHETIC_HOST_VALUES = [
  "/usr/local/bin/synthetic-driver-bin",
  "/opt/synthetic/cmd",
  "/home/synthetic/.provider-home",
  "/home/synthetic/.provider-shadow",
  "--api-key=sk-synthetic-launch-secret",
  "/home/synthetic/ambient-home",
  "synthetic-unknown-value",
] as const;

describe("BUILT_IN_DRIVERS portability invariants", () => {
  it("covers all 11 built-in drivers", () => {
    expect(BUILT_IN_DRIVERS).toHaveLength(11);
  });

  it.each(BUILT_IN_DRIVERS.map((driver) => [driver.driverKind, driver] as const))(
    "%s blocks undeclared credential export, local_host_auth, and synthetic secret/path leaks",
    (driverKind, driver) => {
      const driverPortability = resolveDriverPortability(driver);
      expect(driverPortability.credentialExportable).toBe(false);
      expect(driverPortability.singleOwnerTransferSupported).toBe(false);
      expect(driverPortability.executionModes).toEqual(["host"]);
      expect(driverPortability.executionModes).not.toContain("local_host_auth");

      const undeclaredMethod = resolveMethodPortability(driver, "undeclared-synthetic-method");
      expect(undeclaredMethod.declared).toBe(false);
      expect(undeclaredMethod.credentialExportable).toBe(false);
      expect(undeclaredMethod.singleOwnerTransferSupported).toBe(false);
      expect(undeclaredMethod.executionModes).toEqual(["host"]);
      expect(undeclaredMethod.executionModes).not.toContain("local_host_auth");
      expect(undeclaredMethod.hooks.readEligibleCredential).toBeUndefined();
      expect(undeclaredMethod.hooks.applyRestoredCredential).toBeUndefined();
      expect(undeclaredMethod.hooks.prepareSingleOwnerTransfer).toBeUndefined();
      expect(undeclaredMethod.hooks.executeLocalHostAuth).toBeUndefined();

      const vaultRefEnv = {
        provider: SecretProviderId.make("onepassword"),
        reference: SYNTHETIC_SECRET_LITERALS[5],
      };

      const defaultConfig = driver.defaultConfig();
      const baseConfig =
        defaultConfig !== null && typeof defaultConfig === "object" && !Array.isArray(defaultConfig)
          ? (defaultConfig as Record<string, unknown>)
          : {};

      const syntheticInstance = {
        displayName: `Synthetic ${driverKind}`,
        accentColor: "#224466",
        enabled: true,
        usageAccess: "allowed" as const,
        environment: [
          { name: "OPENAI_API_KEY", value: SYNTHETIC_SECRET_LITERALS[0], sensitive: true },
          { name: "ANTHROPIC_API_KEY", value: SYNTHETIC_SECRET_LITERALS[0], sensitive: true },
          { name: "GH_TOKEN", value: SYNTHETIC_SECRET_LITERALS[2], sensitive: true },
          { name: "META_API_KEY", value: SYNTHETIC_SECRET_LITERALS[3], sensitive: true },
          { name: "CURSOR_API_KEY", value: SYNTHETIC_SECRET_LITERALS[4], sensitive: true },
          { name: "VAULT_REF_KEY", value: vaultRefEnv, sensitive: true },
          { name: "HOME", value: SYNTHETIC_HOST_VALUES[5], sensitive: false },
        ],
        config: {
          ...baseConfig,
          binaryPath: SYNTHETIC_HOST_VALUES[0],
          commandPath: SYNTHETIC_HOST_VALUES[1],
          homePath: SYNTHETIC_HOST_VALUES[2],
          shadowHomePath: SYNTHETIC_HOST_VALUES[3],
          launchArgs: SYNTHETIC_HOST_VALUES[4],
          apiKey: SYNTHETIC_SECRET_LITERALS[0],
          serverPassword: SYNTHETIC_SECRET_LITERALS[1],
          token: SYNTHETIC_SECRET_LITERALS[2],
          syntheticUnknownKey: SYNTHETIC_HOST_VALUES[6],
        },
      };

      const projection = projectSafeInstanceSettings(driver, syntheticInstance, {
        methodId: "undeclared-synthetic-method",
      });

      expect(decodeSafeSettingsStrict(projection.settings)).toEqual(projection.settings);
      expect(projection.settings.displayName).toBe(`Synthetic ${driverKind}`);
      expect(projection.settings.accentColor).toBe("#224466");
      expect(projection.settings.enabled).toBe(true);
      expect(projection.settings.usageAccess).toBe("allowed");

      const serialized = JSON.stringify(projection.settings);
      for (const secretValue of SYNTHETIC_SECRET_LITERALS) {
        expect(serialized).not.toContain(secretValue);
      }
      for (const hostValue of SYNTHETIC_HOST_VALUES) {
        expect(serialized).not.toContain(hostValue);
      }

      expect(projection.externalReferenceNames).toContain("VAULT_REF_KEY");
      expect(projection.externalReferences).toEqual([
        { reference: vaultRefEnv, envVarName: "VAULT_REF_KEY" },
      ]);

      const eligibility = buildAccountEligibility(driver, {
        instanceId: ProviderInstanceId.make(`synthetic-${driverKind}`),
        instance: syntheticInstance,
        authMethodId: "undeclared-synthetic-method",
      });

      expect(decodeAccountEligibilityStrict(eligibility)).toEqual(eligibility);
      expect(eligibility.canExportCredential).toBe(false);
      expect(eligibility.supportedExecutionModes).toEqual(["host"]);
      expect(eligibility.hasVaultReference).toBe(true);
    },
  );
});
