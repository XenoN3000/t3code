import { beforeEach, describe, expect, it } from "@effect/vitest";
import { assertWorkflowSnapshotHasNoSecrets } from "@t3tools/client-runtime/provider-portability";
import { AuthSessionId, EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  ArchiveDigest,
  LinkedAccountGrantId,
  PortabilityReviewId,
  type LinkedProviderAccountReference,
  type PortabilityInspectionReview,
} from "@t3tools/contracts/providerPortability";
import type { ServerConfig } from "@t3tools/contracts/server";
import * as Atom from "effect/reactivity/Atom";
import * as AtomRegistry from "effect/reactivity/AtomRegistry";

import {
  applyLinkedAccountsSnapshot,
  dispatchPortabilityWorkflow,
  getSanitizedPortabilitySnapshot,
  installPortabilityLifecycleRecoveryWithDeps,
  isProviderPortabilityEnabled,
  linkedAccountsLocalByEnvAtom,
  markOfflineLinkedAccountUnlink,
  portabilityWorkflowAtom,
  serverDisclosureCacheAtom,
  type PortabilityLifecycleEntryLike,
} from "./providerPortabilityState.ts";

const envA = EnvironmentId.make("env-a");
const envB = EnvironmentId.make("env-b");
const hostEnv = EnvironmentId.make("env-host");
const grantId = LinkedAccountGrantId.make("grant-1");

function makeReview(environmentId: EnvironmentId): PortabilityInspectionReview {
  return {
    reviewId: PortabilityReviewId.make("rev-1"),
    formatVersion: 1,
    binding: {
      sessionId: AuthSessionId.make("sess-1"),
      destinationEnvironmentId: environmentId,
      archiveDigest: ArchiveDigest.make("a".repeat(64)),
      instanceRevisions: {},
    },
    inspectedAt: "2026-12-26T00:00:00.000Z",
    expiresAt: "2026-12-27T00:00:00.000Z",
    entries: [],
    status: "active",
  };
}

const linkedRef: LinkedProviderAccountReference = {
  grantId,
  hostEnvironmentId: hostEnv,
  hostLabel: "Mac Studio",
  hostInstanceId: ProviderInstanceId.make("codex-host"),
  consumerInstanceId: ProviderInstanceId.make("codex-consumer"),
  driver: ProviderDriverKind.make("codex"),
  displayName: "Codex Linked",
  bindingGeneration: 1,
  allowedExecutionModes: ["host"],
  status: "active",
};

describe("state/providerPortability", () => {
  let registry: AtomRegistry.AtomRegistry;

  beforeEach(() => {
    registry = AtomRegistry.make();
  });

  it("checks the providerPortability feature flag softly", () => {
    expect(isProviderPortabilityEnabled(null)).toBe(false);
    expect(isProviderPortabilityEnabled({ featureFlags: {} } as ServerConfig)).toBe(false);
    expect(
      isProviderPortabilityEnabled({
        featureFlags: { providerPortability: true },
      } as unknown as ServerConfig),
    ).toBe(true);
  });

  it("keeps snapshots secret-free and wipes secrets on backgrounding, disconnect, and removal", () => {
    const appStateListeners = new Set<(state: string) => void>();
    const presentationsAtom = Atom.make<ReadonlyMap<EnvironmentId, PortabilityLifecycleEntryLike>>(
      new Map(),
    );
    const reconnected: EnvironmentId[] = [];
    const stop = installPortabilityLifecycleRecoveryWithDeps({
      registry,
      onAppStateChange: (listener) => {
        appStateListeners.add(listener);
        return () => appStateListeners.delete(listener);
      },
      presentationsAtom,
      canReadOrchestration: () => true,
      onReconnect: (envId) => reconnected.push(envId),
    });

    dispatchPortabilityWorkflow(
      {
        scope: "export",
        action: {
          type: "set_password_draft",
          environmentId: envA,
          password: "super-secret-password",
        },
      },
      registry,
    );
    dispatchPortabilityWorkflow(
      {
        scope: "import",
        action: {
          type: "set_archive_draft",
          environmentId: envB,
          fileName: "accounts.t3accounts",
          archiveBytesBase64: "AQIDBA==",
          password: "another-secret-password",
        },
      },
      registry,
    );
    dispatchPortabilityWorkflow(
      {
        scope: "import",
        action: { type: "hydrate_review", environmentId: envB, review: makeReview(envB) },
      },
      registry,
    );

    const snapshot = getSanitizedPortabilitySnapshot(registry);
    assertWorkflowSnapshotHasNoSecrets(snapshot);
    expect(snapshot.exportsByEnvironment[envA]?.hasPasswordDraft).toBe(false);
    expect(snapshot.importsByEnvironment[envB]?.hasSecretDraft).toBe(false);

    // Backgrounding wipes secrets and invalidates active reviews across environments.
    for (const listener of appStateListeners) listener("background");
    const afterBg = registry.get(portabilityWorkflowAtom);
    expect(afterBg.exportsByEnvironment[envA]?.passwordDraft).toBeNull();
    expect(afterBg.importsByEnvironment[envB]?.secretDraft).toBeNull();
    expect(afterBg.importsByEnvironment[envB]?.review?.status).toBe("stale");

    // Re-seed envA & envB, then simulate envA disconnecting while envB stays intact.
    registry.set(serverDisclosureCacheAtom, { "grant-1:host": {} as never });
    const enabledConfig = {
      featureFlags: { providerPortability: true },
    } as unknown as ServerConfig;
    registry.set(
      presentationsAtom,
      new Map([
        [envA, { connection: { phase: "connected" }, serverConfig: enabledConfig }],
        [envB, { connection: { phase: "connected" }, serverConfig: enabledConfig }],
      ]),
    );
    expect(reconnected).toEqual([envA, envB]);

    dispatchPortabilityWorkflow(
      {
        scope: "export",
        action: { type: "set_password_draft", environmentId: envA, password: "env-a-secret" },
      },
      registry,
    );
    dispatchPortabilityWorkflow(
      {
        scope: "export",
        action: { type: "set_password_draft", environmentId: envB, password: "env-b-secret" },
      },
      registry,
    );

    registry.set(
      presentationsAtom,
      new Map([
        [envA, { connection: { phase: "disconnected" }, serverConfig: enabledConfig }],
        [envB, { connection: { phase: "connected" }, serverConfig: enabledConfig }],
      ]),
    );

    expect(
      registry.get(portabilityWorkflowAtom).exportsByEnvironment[envA]?.passwordDraft,
    ).toBeNull();
    expect(
      registry.get(portabilityWorkflowAtom).exportsByEnvironment[envB]?.passwordDraft,
    ).not.toBeNull();
    expect(registry.get(serverDisclosureCacheAtom)).toEqual({});

    // Removing envA removes its workflow entry without affecting envB.
    registry.set(
      presentationsAtom,
      new Map([[envB, { connection: { phase: "connected" }, serverConfig: enabledConfig }]]),
    );
    expect(registry.get(portabilityWorkflowAtom).exportsByEnvironment[envA]).toBeUndefined();
    expect(registry.get(portabilityWorkflowAtom).exportsByEnvironment[envB]).toBeDefined();

    stop();
  });

  it("reconciles offline linked-account unlinks across host offline and reconnect snapshots", () => {
    const first = applyLinkedAccountsSnapshot(
      envA,
      { environmentId: envA, hostedGrants: [], linkedReferences: [linkedRef] },
      new Set([envA]),
      registry,
    );
    expect(first.pendingRevocationsToSync).toEqual([]);
    expect(
      registry.get(linkedAccountsLocalByEnvAtom)[envA]?.referencesByGrantId[grantId]?.status,
    ).toBe("host_offline");

    markOfflineLinkedAccountUnlink(envA, grantId, registry);
    expect(registry.get(linkedAccountsLocalByEnvAtom)[envA]?.pendingHostRevocationGrantIds).toEqual(
      [grantId],
    );

    // While host is still reporting active on reconnect, local unlink stays enforced and queues sync.
    const onReconnect = applyLinkedAccountsSnapshot(
      envA,
      { environmentId: envA, hostedGrants: [], linkedReferences: [linkedRef] },
      new Set([envA, hostEnv]),
      registry,
    );
    expect(onReconnect.pendingRevocationsToSync).toEqual([grantId]);
    expect(
      registry.get(linkedAccountsLocalByEnvAtom)[envA]?.referencesByGrantId[grantId]?.status,
    ).toBe("pending_host_revocation");

    // Once host revokes/removes the grant, the pending revocation flag clears cleanly.
    const afterHostSync = applyLinkedAccountsSnapshot(
      envA,
      { environmentId: envA, hostedGrants: [], linkedReferences: [] },
      new Set([envA, hostEnv]),
      registry,
    );
    expect(afterHostSync.clearedPendingGrantIds).toEqual([grantId]);
    expect(registry.get(linkedAccountsLocalByEnvAtom)[envA]?.pendingHostRevocationGrantIds).toEqual(
      [],
    );
  });
});
