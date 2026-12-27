import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import type {
  LinkedAccountGrantId,
  LinkedExecutionMode,
  LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import { describe, expect, it } from "vite-plus/test";

import {
  applyOfflineUnlinkInState,
  getLinkedAccountsSnapshot,
  isProviderPortabilityEnabled,
  reconcileLinkedAccountsState,
} from "./providerPortabilityState";

const ENV_CONSUMER = "env-consumer-1" as EnvironmentId;
const ENV_HOST = "env-host-1" as EnvironmentId;
const GRANT_ID = "grant-1" as LinkedAccountGrantId;

function makeReference(
  status: LinkedProviderAccountReference["status"],
): LinkedProviderAccountReference {
  return {
    grantId: GRANT_ID,
    hostEnvironmentId: ENV_HOST,
    hostLabel: "Work Mac",
    hostInstanceId: "codex-host" as ProviderInstanceId,
    consumerInstanceId: "codex-linked" as ProviderInstanceId,
    driver: "codex" as ProviderDriverKind,
    displayName: "Codex (Work)",
    bindingGeneration: 1,
    allowedExecutionModes: ["host" as LinkedExecutionMode],
    status,
  };
}

describe("providerPortability state", () => {
  it("gates feature flag cleanly when omitted or false", () => {
    expect(isProviderPortabilityEnabled(undefined)).toBe(false);
    expect(isProviderPortabilityEnabled(null)).toBe(false);
    expect(isProviderPortabilityEnabled({})).toBe(false);
    expect(isProviderPortabilityEnabled({ featureFlags: {} })).toBe(false);
    expect(isProviderPortabilityEnabled({ featureFlags: { providerPortability: false } })).toBe(
      false,
    );
    expect(isProviderPortabilityEnabled({ featureFlags: { providerPortability: true } })).toBe(
      true,
    );
  });

  it("enforces offline unlink until host confirms revocation on reconnect", () => {
    reconcileLinkedAccountsState(
      ENV_CONSUMER,
      {
        environmentId: ENV_CONSUMER,
        hostedGrants: [],
        linkedReferences: [makeReference("active")],
      },
      new Set([ENV_HOST]),
    );
    expect(getLinkedAccountsSnapshot(ENV_CONSUMER).linkedReferences[0]?.status).toBe("active");

    applyOfflineUnlinkInState(ENV_CONSUMER, GRANT_ID);
    expect(getLinkedAccountsSnapshot(ENV_CONSUMER).linkedReferences[0]?.status).toBe(
      "pending_host_revocation",
    );

    const pendingSync = reconcileLinkedAccountsState(
      ENV_CONSUMER,
      {
        environmentId: ENV_CONSUMER,
        hostedGrants: [],
        linkedReferences: [makeReference("active")],
      },
      new Set([ENV_HOST]),
    );
    expect(pendingSync.pendingRevocationsToSync).toEqual([GRANT_ID]);
    expect(getLinkedAccountsSnapshot(ENV_CONSUMER).linkedReferences[0]?.status).toBe(
      "pending_host_revocation",
    );

    const cleared = reconcileLinkedAccountsState(
      ENV_CONSUMER,
      {
        environmentId: ENV_CONSUMER,
        hostedGrants: [],
        linkedReferences: [makeReference("revoked")],
      },
      new Set([ENV_HOST]),
    );
    expect(cleared.clearedPendingGrantIds).toEqual([GRANT_ID]);
    expect(getLinkedAccountsSnapshot(ENV_CONSUMER).linkedReferences[0]?.status).toBe("revoked");
  });
});
