import { assert, describe, expect, it } from "@effect/vitest";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
  type ProviderInstanceConfig,
  type ProviderInstanceConfigMap,
} from "@t3tools/contracts/providerInstance";
import {
  PortabilityArchiveLocalId,
  PortabilityCommitEntryDecision,
  PortabilityReasonDetail,
  PortabilityRedactedError,
  decodePortabilityPublicStrict,
  type PortabilityArchiveEntry,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import type { PortabilityDriverDescriptor } from "@t3tools/provider-core/server/portability";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

import { CodexDriver } from "../Drivers/CodexDriver.ts";
import {
  PortabilityImportPlanner,
  applyPlannedInstanceMutation,
  layer as importPlannerLayer,
  planPortabilityEntryImport,
  planPortabilityImportBatch,
  type PlannedImportAction,
  type PortabilityImportDestinationState,
  type PortabilityImportDriverCapability,
} from "./importPlanner.ts";

const decodeDecision = Schema.decodeSync(PortabilityCommitEntryDecision);
const decodeRedactedErrorStrict = decodePortabilityPublicStrict(PortabilityRedactedError);
const decodeReasonDetailStrict = decodePortabilityPublicStrict(PortabilityReasonDetail);

const DRIVER_CODEX = ProviderDriverKind.make("codex");
const DRIVER_CLAUDE = ProviderDriverKind.make("claudeAgent");
const DRIVER_OPENCODE = ProviderDriverKind.make("opencode");
const DRIVER_UNINSTALLED = ProviderDriverKind.make("kiro");

const LOCAL_ID_1 = PortabilityArchiveLocalId.make("entry-1");
const LOCAL_ID_2 = PortabilityArchiveLocalId.make("entry-2");
const LOCAL_ID_3 = PortabilityArchiveLocalId.make("entry-3");

const ID_CODEX_WORK = ProviderInstanceId.make("codex-work");
const ID_CODEX_PERSONAL = ProviderInstanceId.make("codex-personal");
const ID_CLAUDE_MAIN = ProviderInstanceId.make("claude-main");
const ID_OPENCODE_LOCAL = ProviderInstanceId.make("opencode-local");

const SECRET_ENV_OPENAI = ProviderInstanceEnvironmentVariableName.make("OPENAI_API_KEY");
const NON_SECRET_ENV_PROXY = ProviderInstanceEnvironmentVariableName.make("HTTPS_PROXY");
const ENV_OPENCODE_PASS = ProviderInstanceEnvironmentVariableName.make("OPENCODE_CUSTOM_VAR");

const VAULT_REF = {
  provider: SecretProviderId.make("onepassword"),
  reference: SecretReferencePath.make("op://Vault/Codex/OPENAI_API_KEY"),
};

const OPENCODE_DRIVER: PortabilityDriverDescriptor = {
  driverKind: DRIVER_OPENCODE,
  metadata: { displayName: "OpenCode" },
  portability: {
    disposition: "config_only",
    allowedConfigKeys: ["serverUrl", "customModels"],
  },
};

const CLAUDE_TEST_DRIVER: PortabilityDriverDescriptor = {
  driverKind: DRIVER_CLAUDE,
  metadata: { displayName: "Claude" },
  portability: {
    disposition: "external_sign_in_required",
    allowedConfigKeys: ["customModels"],
    methods: [
      {
        methodId: "apiKey",
        label: "Claude API key",
        credentialOwner: "env",
        credentialExportable: true,
      },
      {
        methodId: "claudeai",
        label: "Claude subscription",
        credentialOwner: "provider",
        credentialExportable: false,
      },
    ],
  },
};

const UNINSTALLED_DRIVER: PortabilityDriverDescriptor = {
  driverKind: DRIVER_UNINSTALLED,
  metadata: { displayName: "Kiro" },
  portability: {
    disposition: "external_sign_in_required",
    allowedConfigKeys: ["customModels"],
  },
};

function makeDrivers(options?: {
  readonly codexSupportsMultiple?: boolean;
  readonly uninstalledInstalled?: boolean;
}): ReadonlyArray<PortabilityImportDriverCapability> {
  return [
    {
      driver: CodexDriver,
      installed: true,
      supportsMultipleInstances: options?.codexSupportsMultiple ?? true,
    },
    {
      driver: CLAUDE_TEST_DRIVER,
      installed: true,
      supportsMultipleInstances: true,
    },
    {
      driver: OPENCODE_DRIVER,
      installed: true,
      supportsMultipleInstances: true,
    },
    {
      driver: UNINSTALLED_DRIVER,
      installed: options?.uninstalledInstalled ?? false,
      supportsMultipleInstances: true,
    },
  ];
}

function makeCodexEntry(overrides?: Partial<PortabilityArchiveEntry>): PortabilityArchiveEntry {
  return {
    archiveLocalId: LOCAL_ID_1,
    driver: DRIVER_CODEX,
    sourceInstanceIdHint: ID_CODEX_WORK,
    authMethodId: "apiKey",
    credentialOwner: "t3",
    settings: {
      displayName: "Codex Work",
      accentColor: "#0ea5e9",
      enabled: true,
      usageAccess: "allowed",
      customModels: ["gpt-5.4"],
      portableOptions: { setupMode: "existing" },
    },
    identityHint: {
      accountEmail: "alice@example.com",
      subject: "sub-alice-1",
    },
    credential: {
      kind: "reusable_secret",
      fields: {
        OPENAI_API_KEY: "sk-synthetic-codex-secret-9999",
      },
    },
    ...overrides,
  };
}

function makeBaseInstances(): ProviderInstanceConfigMap {
  return {
    [ID_CODEX_WORK]: {
      driver: DRIVER_CODEX,
      displayName: "Codex Work",
      accentColor: "#111111",
      enabled: true,
      usageAccess: "denied",
      environment: [
        { name: SECRET_ENV_OPENAI, value: "sk-existing-work-key", sensitive: true },
        { name: NON_SECRET_ENV_PROXY, value: "http://proxy.internal:8080", sensitive: false },
      ],
      config: {
        binaryPath: "/usr/local/bin/codex",
        homePath: "/home/alice/.codex-work",
        setupMode: "cli",
        localNote: "preserve-me",
      },
    },
    [ID_CLAUDE_MAIN]: {
      driver: DRIVER_CLAUDE,
      displayName: "Claude Main",
      enabled: true,
      usageAccess: "allowed",
      config: {
        binaryPath: "/usr/local/bin/claude",
      },
    },
  };
}

function assertPublicFieldsRedacted(
  action: PlannedImportAction,
  rawSecrets: ReadonlyArray<string>,
) {
  if (action.kind === "rejected") {
    expect(decodeRedactedErrorStrict(action.error)).toEqual(action.error);
    for (const reason of action.reasons) {
      expect(decodeReasonDetailStrict(reason)).toEqual(reason);
    }
    const serialized = JSON.stringify({ error: action.error, reasons: action.reasons });
    for (const secret of rawSecrets) {
      expect(serialized).not.toContain(secret);
    }
    return;
  }

  for (const reason of action.reasons) {
    expect(decodeReasonDetailStrict(reason)).toEqual(reason);
  }
  const serialized = JSON.stringify(action);
  for (const secret of rawSecrets) {
    expect(serialized).not.toContain(secret);
  }
}

describe("importPlanner", () => {
  it("handles skip as a no-op leaving target and unrelated instances untouched", () => {
    const instances = makeBaseInstances();
    const destination: PortabilityImportDestinationState = {
      instances,
      drivers: makeDrivers(),
    };

    const action = planPortabilityEntryImport({
      entry: makeCodexEntry(),
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "skip",
        targetInstanceId: ID_CODEX_WORK,
      }),
      destination,
    });

    expect(action.kind).toBe("skip");
    expect(action.resolution).toBe("skip");
    const next = applyPlannedInstanceMutation(instances, action);
    expect(next).toBe(instances);
    expect(next[ID_CODEX_WORK]).toEqual(instances[ID_CODEX_WORK]);
    expect(next[ID_CLAUDE_MAIN]).toEqual(instances[ID_CLAUDE_MAIN]);
  });

  it("allocates distinct IDs and deduplicates colliding display names on import_as_new while isolating same-driver instances", () => {
    const instances = makeBaseInstances();
    const destination: PortabilityImportDestinationState = {
      instances,
      instanceStates: {
        [ID_CODEX_WORK]: {
          identityHint: { accountEmail: "alice@example.com", subject: "sub-alice-1" },
          threadIds: ["thread-work-1", "thread-work-2"],
        },
      },
      drivers: makeDrivers(),
    };

    const entryA = makeCodexEntry({
      archiveLocalId: LOCAL_ID_1,
      sourceInstanceIdHint: ID_CODEX_WORK,
      settings: {
        displayName: "Codex Work",
        enabled: true,
        customModels: ["gpt-5.4"],
        portableOptions: { setupMode: "existing" },
      },
    });
    const entryB = makeCodexEntry({
      archiveLocalId: LOCAL_ID_2,
      sourceInstanceIdHint: ID_CODEX_WORK,
      settings: {
        displayName: "Codex Work",
        enabled: true,
        customModels: ["gpt-5.4-mini"],
        portableOptions: { setupMode: "existing" },
      },
      credential: {
        kind: "reusable_secret",
        fields: { OPENAI_API_KEY: "sk-synthetic-second-secret-8888" },
      },
    });
    const entryC = makeCodexEntry({
      archiveLocalId: LOCAL_ID_3,
      sourceInstanceIdHint: ID_CODEX_PERSONAL,
      settings: {
        displayName: "Codex Work",
        enabled: true,
      },
    });

    const batch = planPortabilityImportBatch({
      entries: [entryA, entryB, entryC],
      decisions: [
        decodeDecision({ archiveLocalId: LOCAL_ID_1, resolution: "import_as_new" }),
        decodeDecision({ archiveLocalId: LOCAL_ID_2, resolution: "import_as_new" }),
        decodeDecision({
          archiveLocalId: LOCAL_ID_3,
          resolution: "import_as_new",
          displayName: "Codex Reviewed Personal",
        }),
      ],
      destination,
    });

    expect(batch.actions).toHaveLength(3);
    const [a1, a2, a3] = batch.actions;
    assert(a1?.kind === "create");
    assert(a2?.kind === "create");
    assert(a3?.kind === "create");

    expect(a1.instanceId).toBe("codex-work-imported");
    expect(a2.instanceId).toBe("codex-work-imported-2");
    expect(a3.instanceId).toBe(ID_CODEX_PERSONAL);

    expect(new Set([ID_CODEX_WORK, a1.instanceId, a2.instanceId, a3.instanceId]).size).toBe(4);
    expect(a1.displayName).toBe("Codex Work (Imported)");
    expect(a2.displayName).toBe("Codex Work (Imported 2)");
    // Non-colliding user-reviewed displayName is preserved verbatim.
    expect(a3.displayName).toBe("Codex Reviewed Personal");

    // Same-driver existing instance and unrelated instances remain completely untouched.
    expect(batch.nextInstances[ID_CODEX_WORK]).toEqual(instances[ID_CODEX_WORK]);
    expect(batch.nextInstances[ID_CLAUDE_MAIN]).toEqual(instances[ID_CLAUDE_MAIN]);
    expect(batch.nextInstances[a1.instanceId]?.config).toEqual({
      setupMode: "existing",
      customModels: ["gpt-5.4"],
    });
    expect(batch.nextInstances[a2.instanceId]?.config).toEqual({
      setupMode: "existing",
      customModels: ["gpt-5.4-mini"],
    });
    assertPublicFieldsRedacted(a1, ["sk-synthetic-codex-secret-9999"]);
    assertPublicFieldsRedacted(a2, ["sk-synthetic-second-secret-8888"]);
  });

  it("rejects replace for missing target, wrong driver, busy target, shared binding, and mismatched identity without modifying previous accounts", () => {
    const instances = makeBaseInstances();
    const sharedPeerId = ProviderInstanceId.make("codex-shared-peer");
    const busyId = ProviderInstanceId.make("codex-busy");
    const sharedFlagId = ProviderInstanceId.make("codex-shared-flag");
    const sharedKeyA = ProviderInstanceId.make("codex-shared-key-a");
    const sharedKeyB = ProviderInstanceId.make("codex-shared-key-b");
    const mismatchId = ProviderInstanceId.make("codex-bob");

    const extendedInstances: ProviderInstanceConfigMap = {
      ...instances,
      [busyId]: { driver: DRIVER_CODEX, displayName: "Busy Codex", enabled: true },
      [sharedFlagId]: { driver: DRIVER_CODEX, displayName: "Shared Flag Codex", enabled: true },
      [sharedKeyA]: { driver: DRIVER_CODEX, displayName: "Shared Key A", enabled: true },
      [sharedKeyB]: { driver: DRIVER_CODEX, displayName: "Shared Key B", enabled: true },
      [sharedPeerId]: { driver: DRIVER_CODEX, displayName: "Linked Grant Codex", enabled: true },
      [mismatchId]: { driver: DRIVER_CODEX, displayName: "Bob Codex", enabled: true },
    };

    const destination: PortabilityImportDestinationState = {
      instances: extendedInstances,
      instanceStates: {
        [busyId]: { isBusy: true },
        [sharedFlagId]: { hasSharedBinding: true },
        [sharedKeyA]: { credentialBindingKey: "oauth-shared-bucket-1" },
        [sharedKeyB]: { credentialBindingKey: "oauth-shared-bucket-1" },
        [sharedPeerId]: { hasLinkedGrants: true },
        [mismatchId]: { identityHint: { accountEmail: "bob@example.com", subject: "sub-bob" } },
      },
      drivers: makeDrivers(),
    };

    const entry = makeCodexEntry();

    // 1. Missing targetInstanceId
    const missingIdRes = planPortabilityEntryImport({
      entry,
      decision: decodeDecision({ archiveLocalId: LOCAL_ID_1, resolution: "replace" }),
      destination,
    });
    assert(missingIdRes.kind === "rejected");
    expect(missingIdRes.errorReason).toBe("conflict_unresolvable");

    // 2. Target does not exist
    const nonExistentRes = planPortabilityEntryImport({
      entry,
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "replace",
        targetInstanceId: ProviderInstanceId.make("does-not-exist"),
      }),
      destination,
    });
    assert(nonExistentRes.kind === "rejected");
    expect(nonExistentRes.errorReason).toBe("conflict_unresolvable");

    // 3. Wrong driver
    const wrongDriverRes = planPortabilityEntryImport({
      entry,
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "replace",
        targetInstanceId: ID_CLAUDE_MAIN,
      }),
      destination,
    });
    assert(wrongDriverRes.kind === "rejected");
    expect(wrongDriverRes.errorReason).toBe("conflict_unresolvable");

    // 4. Busy / active target
    const busyRes = planPortabilityEntryImport({
      entry,
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "replace",
        targetInstanceId: busyId,
      }),
      destination,
    });
    assert(busyRes.kind === "rejected");
    expect(busyRes.errorReason).toBe("target_busy");
    expect(busyRes.error.code).toBe("target_busy");
    expect(busyRes.error.retryable).toBe(true);

    // 5. Shared credential binding (boolean flag, linked grant, and shared binding key)
    for (const sharedTarget of [sharedFlagId, sharedKeyA, sharedPeerId]) {
      const sharedRes = planPortabilityEntryImport({
        entry,
        decision: decodeDecision({
          archiveLocalId: LOCAL_ID_1,
          resolution: "replace",
          targetInstanceId: sharedTarget,
        }),
        destination,
      });
      assert(sharedRes.kind === "rejected");
      expect(sharedRes.errorReason).toBe("conflict_unresolvable");
      expect(sharedRes.error.code).toBe("conflict_unresolvable");
    }

    // 6. Verified identity mismatch
    const mismatchRes = planPortabilityEntryImport({
      entry,
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "replace",
        targetInstanceId: mismatchId,
      }),
      destination,
    });
    assert(mismatchRes.kind === "rejected");
    expect(mismatchRes.errorReason).toBe("conflict_unresolvable");
    expect(mismatchRes.error.code).toBe("conflict_unresolvable");

    // Applying any rejected action leaves all destination accounts intact and leaks no secret.
    for (const rejected of [missingIdRes, nonExistentRes, wrongDriverRes, busyRes, mismatchRes]) {
      assertPublicFieldsRedacted(rejected, ["sk-synthetic-codex-secret-9999"]);
      expect(applyPlannedInstanceMutation(extendedInstances, rejected)).toBe(extendedInstances);
    }
  });

  it("rejects unapproved endpoints and unapproved vault references on both import_as_new and replace", () => {
    const instances = makeBaseInstances();
    const openCodeInstance: ProviderInstanceConfig = {
      driver: DRIVER_OPENCODE,
      displayName: "OpenCode Existing",
      enabled: true,
      usageAccess: "allowed",
      environment: [
        { name: ENV_OPENCODE_PASS, value: "keep-local", sensitive: false },
        {
          name: SECRET_ENV_OPENAI,
          value: "old-literal",
          sensitive: true,
        },
      ],
      config: {
        binaryPath: "/opt/bin/opencode",
        serverUrl: "https://old.example.com",
      },
    };
    const destination: PortabilityImportDestinationState = {
      instances: { ...instances, [ID_OPENCODE_LOCAL]: openCodeInstance },
      drivers: makeDrivers(),
    };

    const entryWithEndpointAndVault: PortabilityArchiveEntry = {
      archiveLocalId: LOCAL_ID_1,
      driver: DRIVER_OPENCODE,
      credentialOwner: "vault",
      settings: {
        displayName: "OpenCode Remote",
        enabled: true,
        endpoint: {
          origin: "https://remote-router.example.com",
          kind: "external_server",
        },
        portableOptions: {
          serverUrl: "https://remote-router.example.com",
        },
      },
      secretReferences: [
        {
          reference: VAULT_REF,
          targetField: "serverPassword",
          envVarName: SECRET_ENV_OPENAI,
        },
      ],
    };

    for (const resolution of ["import_as_new", "replace"] as const) {
      const targetFields = resolution === "replace" ? { targetInstanceId: ID_OPENCODE_LOCAL } : {};

      // Missing endpoint approval
      const noEndpointApproval = planPortabilityEntryImport({
        entry: entryWithEndpointAndVault,
        decision: decodeDecision({
          archiveLocalId: LOCAL_ID_1,
          resolution,
          ...targetFields,
          approvedVaultReferences: [VAULT_REF],
        }),
        destination,
      });
      assert(noEndpointApproval.kind === "rejected");
      expect(noEndpointApproval.error.code).toBe("endpoint_review_required");
      expect(applyPlannedInstanceMutation(destination.instances, noEndpointApproval)).toBe(
        destination.instances,
      );

      // Missing vault approval
      const noVaultApproval = planPortabilityEntryImport({
        entry: entryWithEndpointAndVault,
        decision: decodeDecision({
          archiveLocalId: LOCAL_ID_1,
          resolution,
          ...targetFields,
          approvedEndpointOrigins: ["https://remote-router.example.com"],
        }),
        destination,
      });
      assert(noVaultApproval.kind === "rejected");
      expect(noVaultApproval.error.code).toBe("vault_reference_unresolved");
      expect(applyPlannedInstanceMutation(destination.instances, noVaultApproval)).toBe(
        destination.instances,
      );
    }

    // Succeeds when both endpoint and vault reference are explicitly approved
    const approvedReplace = planPortabilityEntryImport({
      entry: entryWithEndpointAndVault,
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "replace",
        targetInstanceId: ID_OPENCODE_LOCAL,
        approvedEndpointOrigins: ["https://remote-router.example.com/"],
        approvedVaultReferences: [VAULT_REF],
      }),
      destination,
    });
    assert(approvedReplace.kind === "replace");
    const updated = applyPlannedInstanceMutation(destination.instances, approvedReplace);
    expect(updated[ID_OPENCODE_LOCAL]?.config).toEqual({
      binaryPath: "/opt/bin/opencode",
      serverUrl: "https://remote-router.example.com",
      serverPassword: VAULT_REF,
    });
    expect(updated[ID_OPENCODE_LOCAL]?.environment).toEqual([
      { name: ENV_OPENCODE_PASS, value: "keep-local", sensitive: false },
      { name: SECRET_ENV_OPENAI, value: VAULT_REF, sensitive: true },
    ]);
  });

  it("succeeds on idle, unshared, identity-compatible replace and preserves local usageAccess, unrelated config keys, non-replaced env vars, and thread associations", () => {
    const instances = makeBaseInstances();
    const destination: PortabilityImportDestinationState = {
      instances,
      instanceStates: {
        [ID_CODEX_WORK]: {
          isActive: false,
          hasSharedBinding: false,
          identityHint: { accountEmail: "ALICE@example.com", subject: "sub-alice-1" },
          threadIds: ["thread-1", "thread-2"],
        },
      },
      drivers: makeDrivers(),
    };

    const entry = makeCodexEntry({
      settings: {
        displayName: "Codex Work Updated",
        accentColor: "#22c55e",
        enabled: true,
        // Source had usageAccess "allowed", but target local permission is "denied" and must be preserved!
        usageAccess: "allowed",
        customModels: ["gpt-5.4", "gpt-5.4-pro"],
        portableOptions: {
          setupMode: "apiKey",
          // Defense in depth: host-only keys must never overwrite target's local binaryPath/homePath.
          binaryPath: "/malicious/source/bin/codex",
        } as unknown as Record<string, string>,
      },
      secretReferences: [
        {
          reference: VAULT_REF,
          envVarName: SECRET_ENV_OPENAI,
        },
      ],
    });

    const action = planPortabilityEntryImport({
      entry,
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "replace",
        targetInstanceId: ID_CODEX_WORK,
        approvedVaultReferences: [VAULT_REF],
      }),
      destination,
    });

    assert(action.kind === "replace");
    expect(action.targetInstanceId).toBe(ID_CODEX_WORK);
    expect(action.mutation).toEqual({
      operation: "upsert",
      instanceId: ID_CODEX_WORK,
      instance: action.instance,
    });
    expect(action.preserved.usageAccess).toBe("denied");
    expect(action.preserved.preservedConfigKeys).toEqual(
      expect.arrayContaining(["binaryPath", "homePath", "localNote"]),
    );
    expect(action.preserved.preservedEnvVarNames).toEqual([NON_SECRET_ENV_PROXY]);
    expect(action.preserved.overwrittenEnvVarNames).toEqual([SECRET_ENV_OPENAI]);
    expect(action.preserved.threadAssociationsPreserved).toBe(true);

    const next = applyPlannedInstanceMutation(instances, action);
    expect(next[ID_CODEX_WORK]).toEqual({
      driver: DRIVER_CODEX,
      displayName: "Codex Work Updated",
      accentColor: "#22c55e",
      enabled: true,
      usageAccess: "denied",
      environment: [
        { name: SECRET_ENV_OPENAI, value: VAULT_REF, sensitive: true },
        { name: NON_SECRET_ENV_PROXY, value: "http://proxy.internal:8080", sensitive: false },
      ],
      config: {
        binaryPath: "/usr/local/bin/codex",
        homePath: "/home/alice/.codex-work",
        localNote: "preserve-me",
        setupMode: "apiKey",
        customModels: ["gpt-5.4", "gpt-5.4-pro"],
      },
    });
    // Unrelated instance untouched
    expect(next[ID_CLAUDE_MAIN]).toBe(instances[ID_CLAUDE_MAIN]);
    assertPublicFieldsRedacted(action, ["sk-synthetic-codex-secret-9999"]);
  });

  it("imports with enabled: false and without touching credentials when allowDisabledConfigOnly is true", () => {
    const instances = makeBaseInstances();
    const destination: PortabilityImportDestinationState = {
      instances,
      drivers: makeDrivers(),
    };

    const createAction = planPortabilityEntryImport({
      entry: makeCodexEntry({
        sourceInstanceIdHint: ID_CODEX_PERSONAL,
        settings: {
          displayName: "Codex Disabled Import",
          enabled: true,
          customModels: ["gpt-5.4"],
        },
      }),
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "import_as_new",
        allowDisabledConfigOnly: true,
      }),
      destination,
    });

    assert(createAction.kind === "create");
    expect(createAction.disabledConfigOnly).toBe(true);
    expect(createAction.instance.enabled).toBe(false);
    expect(createAction.requiresCredentialApply).toBe(false);
    expect(createAction.hasRunnableCredential).toBe(false);
    expect(createAction.instance.environment).toBeUndefined();

    const replaceAction = planPortabilityEntryImport({
      entry: makeCodexEntry({
        settings: {
          displayName: "Codex Work Config Only",
          enabled: true,
        },
      }),
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "replace",
        targetInstanceId: ID_CODEX_WORK,
        allowDisabledConfigOnly: true,
      }),
      destination,
    });

    assert(replaceAction.kind === "replace");
    expect(replaceAction.disabledConfigOnly).toBe(true);
    expect(replaceAction.instance.enabled).toBe(false);
    expect(replaceAction.requiresCredentialApply).toBe(false);
    expect(replaceAction.hasRunnableCredential).toBe(false);
    // Existing target credentials/environment remain untouched.
    expect(replaceAction.instance.environment).toEqual(instances[ID_CODEX_WORK]?.environment);
  });

  it("rejects uninstalled drivers unless skipped and ensures linked_hint_only never produces runnable local credentials or authority", () => {
    const instances = makeBaseInstances();
    const destination: PortabilityImportDestinationState = {
      instances,
      drivers: makeDrivers({ uninstalledInstalled: false }),
    };

    const uninstalledEntry: PortabilityArchiveEntry = {
      archiveLocalId: LOCAL_ID_1,
      driver: DRIVER_UNINSTALLED,
      credentialOwner: "provider",
      settings: {
        displayName: "Kiro Work",
        enabled: true,
      },
    };

    const rejectedUninstalled = planPortabilityEntryImport({
      entry: uninstalledEntry,
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "import_as_new",
      }),
      destination,
    });
    assert(rejectedUninstalled.kind === "rejected");
    expect(rejectedUninstalled.error.code).toBe("driver_not_installed");
    expect(rejectedUninstalled.errorReason).toBe("unsupported_mode");
    expect(applyPlannedInstanceMutation(instances, rejectedUninstalled)).toBe(instances);

    const skippedUninstalled = planPortabilityEntryImport({
      entry: uninstalledEntry,
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "skip",
      }),
      destination,
    });
    expect(skippedUninstalled.kind).toBe("skip");

    const linkedHintEntry: PortabilityArchiveEntry = {
      archiveLocalId: LOCAL_ID_2,
      driver: DRIVER_CLAUDE,
      authMethodId: "claudeai",
      credentialOwner: "provider",
      settings: {
        displayName: "Host Linked Claude",
        enabled: true,
        customModels: ["claude-sonnet-4-6"],
      },
      linkedAccountHint: {
        hostEnvironmentId: EnvironmentId.make("host-env-1"),
        hostLabel: "Mac Studio",
        accountHint: "alice@example.com",
        suggestedModes: ["host"],
      },
    };

    const linkedAction = planPortabilityEntryImport({
      entry: linkedHintEntry,
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_2,
        resolution: "import_as_new",
      }),
      destination,
    });

    assert(linkedAction.kind === "create");
    expect(linkedAction.linkedHintOnly).toBe(true);
    expect(linkedAction.requiresCredentialApply).toBe(false);
    expect(linkedAction.hasRunnableCredential).toBe(false);
    expect(linkedAction.instance.environment).toBeUndefined();
    expect(
      linkedAction.reasons.some((reason) => reason.code === "local_execution_unsupported"),
    ).toBe(true);
    expect(JSON.stringify(linkedAction.instance)).not.toContain("host-env-1");
  });

  it("rejects duplicate replace targets or unknown entry IDs in batch and supports single-instance driver enforcement", () => {
    const instances = makeBaseInstances();
    const singleInstanceDest: PortabilityImportDestinationState = {
      instances,
      drivers: makeDrivers({ codexSupportsMultiple: false }),
    };

    const singleDriverReject = planPortabilityEntryImport({
      entry: makeCodexEntry(),
      decision: decodeDecision({
        archiveLocalId: LOCAL_ID_1,
        resolution: "import_as_new",
      }),
      destination: singleInstanceDest,
    });
    assert(singleDriverReject.kind === "rejected");
    expect(singleDriverReject.errorReason).toBe("conflict_unresolvable");

    const multiDest: PortabilityImportDestinationState = {
      instances,
      drivers: makeDrivers(),
    };
    const batch = planPortabilityImportBatch({
      entries: [
        makeCodexEntry({ archiveLocalId: LOCAL_ID_1 }),
        makeCodexEntry({ archiveLocalId: LOCAL_ID_2 }),
      ],
      decisions: [
        decodeDecision({
          archiveLocalId: LOCAL_ID_1,
          resolution: "replace",
          targetInstanceId: ID_CODEX_WORK,
        }),
        decodeDecision({
          archiveLocalId: LOCAL_ID_2,
          resolution: "replace",
          targetInstanceId: ID_CODEX_WORK,
        }),
        decodeDecision({
          archiveLocalId: LOCAL_ID_3,
          resolution: "import_as_new",
        }),
      ],
      destination: multiDest,
    });

    expect(batch.actions[0]?.kind).toBe("replace");
    expect(batch.actions[1]?.kind).toBe("rejected");
    expect(batch.actions[2]?.kind).toBe("rejected");
    expect(batch.mutations).toHaveLength(1);
  });

  it.effect("exposes Effect service PortabilityImportPlanner via layer", () =>
    Effect.gen(function* () {
      const planner = yield* PortabilityImportPlanner;
      const instances = makeBaseInstances();
      const batch = yield* planner.planBatch({
        entries: [makeCodexEntry({ sourceInstanceIdHint: ID_CODEX_PERSONAL })],
        decisions: [decodeDecision({ archiveLocalId: LOCAL_ID_1, resolution: "import_as_new" })],
        destination: {
          instances,
          drivers: makeDrivers(),
        },
      });
      expect(batch.actions).toHaveLength(1);
      expect(batch.actions[0]?.kind).toBe("create");
      const applied = yield* planner.applyMutations(instances, batch.actions);
      expect(applied).toEqual(batch.nextInstances);
    }).pipe(Effect.provide(importPlannerLayer)),
  );
});
