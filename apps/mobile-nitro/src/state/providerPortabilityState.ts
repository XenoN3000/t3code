import {
  applyOfflineLinkedAccountUnlink,
  createLinkedAccountsLocalState,
  createPortabilityWorkflowState,
  portabilityWorkflowReducer,
  reconcileLinkedAccountsOnReconnect,
  sanitizeWorkflowSnapshot,
  type LinkedAccountsLocalState,
  type PortabilityWorkflowAction,
  type ProviderPortabilityWorkflowState,
  type ReconcileLinkedAccountsResult,
  type SanitizedWorkflowSnapshot,
} from "@t3tools/client-runtime/provider-portability";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type {
  LinkedAccountsListResult,
  LinkedExecutionLocationDisclosure,
  LinkedExecutionMode,
  LinkedProviderAccountGrant,
  LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import type { ServerConfig } from "@t3tools/contracts/server";
import * as Atom from "effect/reactivity/Atom";
import type * as AtomRegistry from "effect/reactivity/AtomRegistry";

import { appAtomRegistry } from "./registry.ts";

/**
 * Checks the server's `providerPortability` flag softly so mobile-nitro compiles cleanly while
 * `server-wire` adds the field to `ServerFeatureFlags`.
 */
export function isProviderPortabilityEnabled(
  config: Pick<ServerConfig, "featureFlags"> | null | undefined,
): boolean {
  return (
    (config?.featureFlags as { readonly providerPortability?: boolean } | undefined)
      ?.providerPortability === true
  );
}

// ── Multi-environment workflow state (in-memory only, wiped on interruption) ──

export const portabilityWorkflowAtom = Atom.make<ProviderPortabilityWorkflowState>(
  createPortabilityWorkflowState(),
).pipe(Atom.keepAlive, Atom.withLabel("nitro:provider-portability:workflow"));

export function dispatchPortabilityWorkflow(
  event: PortabilityWorkflowAction,
  registry: AtomRegistry.AtomRegistry = appAtomRegistry,
): ProviderPortabilityWorkflowState {
  const next = portabilityWorkflowReducer(registry.get(portabilityWorkflowAtom), event);
  registry.set(portabilityWorkflowAtom, next);
  return next;
}

export function getSanitizedPortabilitySnapshot(
  registry: AtomRegistry.AtomRegistry = appAtomRegistry,
): SanitizedWorkflowSnapshot {
  return sanitizeWorkflowSnapshot(registry.get(portabilityWorkflowAtom));
}

// ── Linked accounts cache & reconnect reconciliation ──

export const linkedAccountsLocalByEnvAtom = Atom.make<
  Readonly<Record<string, LinkedAccountsLocalState>>
>({}).pipe(Atom.keepAlive, Atom.withLabel("nitro:provider-portability:linked-local"));

export const hostedGrantsByEnvAtom = Atom.make<
  Readonly<Record<string, ReadonlyArray<LinkedProviderAccountGrant>>>
>({}).pipe(Atom.keepAlive, Atom.withLabel("nitro:provider-portability:hosted-grants"));

export const linkedAccountsErrorByEnvAtom = Atom.make<Readonly<Record<string, string | null>>>(
  {},
).pipe(Atom.keepAlive, Atom.withLabel("nitro:provider-portability:linked-error"));

export const selectedExecutionModeAtom = Atom.make<Readonly<Record<string, LinkedExecutionMode>>>(
  {},
).pipe(Atom.keepAlive, Atom.withLabel("nitro:provider-portability:selected-execution-mode"));

export const serverDisclosureCacheAtom = Atom.make<
  Readonly<Record<string, LinkedExecutionLocationDisclosure>>
>({}).pipe(Atom.keepAlive, Atom.withLabel("nitro:provider-portability:server-disclosure"));

export function applyLinkedAccountsSnapshot(
  environmentId: EnvironmentId,
  listed: LinkedAccountsListResult,
  onlineHostIds: ReadonlySet<EnvironmentId>,
  registry: AtomRegistry.AtomRegistry = appAtomRegistry,
): ReconcileLinkedAccountsResult {
  const currentByEnv = registry.get(linkedAccountsLocalByEnvAtom);
  const currentLocal = currentByEnv[environmentId] ?? createLinkedAccountsLocalState(environmentId);
  const reconciled = reconcileLinkedAccountsOnReconnect(currentLocal, {
    listed,
    onlineHostIds,
  });
  registry.set(linkedAccountsLocalByEnvAtom, {
    ...currentByEnv,
    [environmentId]: reconciled.state,
  });
  registry.set(hostedGrantsByEnvAtom, {
    ...registry.get(hostedGrantsByEnvAtom),
    [environmentId]: listed.hostedGrants,
  });
  registry.set(linkedAccountsErrorByEnvAtom, {
    ...registry.get(linkedAccountsErrorByEnvAtom),
    [environmentId]: null,
  });
  return reconciled;
}

export function markOfflineLinkedAccountUnlink(
  environmentId: EnvironmentId,
  grantId: LinkedProviderAccountReference["grantId"],
  registry: AtomRegistry.AtomRegistry = appAtomRegistry,
): LinkedAccountsLocalState {
  const currentByEnv = registry.get(linkedAccountsLocalByEnvAtom);
  const currentLocal = currentByEnv[environmentId] ?? createLinkedAccountsLocalState(environmentId);
  const next = applyOfflineLinkedAccountUnlink(currentLocal, grantId);
  registry.set(linkedAccountsLocalByEnvAtom, {
    ...currentByEnv,
    [environmentId]: next,
  });
  return next;
}

export interface PortabilityLifecycleEntryLike {
  readonly connection: { readonly phase: string };
  readonly serverConfig: Pick<ServerConfig, "featureFlags"> | null | undefined;
}

export function installPortabilityLifecycleRecoveryWithDeps(deps: {
  readonly registry: AtomRegistry.AtomRegistry;
  readonly onAppStateChange: (listener: (state: string) => void) => () => void;
  readonly presentationsAtom: Atom.Atom<ReadonlyMap<EnvironmentId, PortabilityLifecycleEntryLike>>;
  readonly canReadOrchestration: (environmentId: EnvironmentId) => boolean;
  readonly onReconnect: (environmentId: EnvironmentId) => void;
}): () => void {
  const { registry } = deps;
  const stopAppState = deps.onAppStateChange((state) => {
    if (state === "background") {
      dispatchPortabilityWorkflow({ scope: "interrupt", reason: "backgrounded" }, registry);
    }
  });

  const previousPhases = new Map<EnvironmentId, string>();
  const stopPresentations = registry.subscribe(
    deps.presentationsAtom,
    (presentations) => {
      for (const [envId, prevPhase] of previousPhases.entries()) {
        if (!presentations.has(envId)) {
          previousPhases.delete(envId);
          dispatchPortabilityWorkflow(
            { scope: "interrupt", environmentId: envId, reason: "environment_removed" },
            registry,
          );
          const { [envId]: _local, ...restLocal } = registry.get(linkedAccountsLocalByEnvAtom);
          registry.set(linkedAccountsLocalByEnvAtom, restLocal);
          const { [envId]: _grants, ...restGrants } = registry.get(hostedGrantsByEnvAtom);
          registry.set(hostedGrantsByEnvAtom, restGrants);
          registry.set(serverDisclosureCacheAtom, {});
        } else if (
          prevPhase === "connected" &&
          presentations.get(envId)?.connection.phase !== "connected"
        ) {
          dispatchPortabilityWorkflow(
            { scope: "interrupt", environmentId: envId, reason: "disconnected" },
            registry,
          );
          registry.set(serverDisclosureCacheAtom, {});
        }
      }
      for (const [envId, entry] of presentations.entries()) {
        const prevPhase = previousPhases.get(envId);
        const nextPhase = entry.connection.phase;
        previousPhases.set(envId, nextPhase);
        if (
          prevPhase !== "connected" &&
          nextPhase === "connected" &&
          isProviderPortabilityEnabled(entry.serverConfig) &&
          deps.canReadOrchestration(envId)
        ) {
          deps.onReconnect(envId);
        }
      }
    },
    { immediate: true },
  );

  return () => {
    stopAppState();
    stopPresentations();
  };
}
