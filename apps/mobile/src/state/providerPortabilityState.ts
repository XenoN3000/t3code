import {
  applyOfflineLinkedAccountUnlink,
  createLinkedAccountsLocalState,
  reconcileLinkedAccountsOnReconnect,
  type LinkedAccountsLocalState,
  type ReconcileLinkedAccountsResult,
} from "@t3tools/client-runtime/provider-portability";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type {
  LinkedAccountsListResult,
  LinkedProviderAccountGrant,
  LinkedProviderAccountReference,
  PortabilityExportStatusResult,
} from "@t3tools/contracts/providerPortability";
import * as Atom from "effect/reactivity/Atom";

import { appAtomRegistry } from "./atom-registry";

export interface FeatureFlagsLike {
  readonly featureFlags?: unknown;
}

export function isProviderPortabilityEnabled(config: FeatureFlagsLike | null | undefined): boolean {
  return (
    (config?.featureFlags as { readonly providerPortability?: boolean } | undefined)
      ?.providerPortability === true
  );
}

export function asExportStatusResult(value: unknown): PortabilityExportStatusResult | null {
  if (
    typeof value === "object" &&
    value !== null &&
    "operationId" in value &&
    typeof (value as { readonly operationId?: unknown }).operationId === "string"
  ) {
    return value as PortabilityExportStatusResult;
  }
  return null;
}

export interface EnvironmentLinkedAccountsSnapshot {
  readonly local: LinkedAccountsLocalState;
  readonly hostedGrants: ReadonlyArray<LinkedProviderAccountGrant>;
  readonly linkedReferences: ReadonlyArray<LinkedProviderAccountReference>;
}

export const linkedAccountsSnapshotAtomFamily = Atom.family((environmentId: EnvironmentId) =>
  Atom.make<EnvironmentLinkedAccountsSnapshot>({
    local: createLinkedAccountsLocalState(environmentId),
    hostedGrants: [],
    linkedReferences: [],
  }),
);

export function getLinkedAccountsSnapshot(
  environmentId: EnvironmentId,
): EnvironmentLinkedAccountsSnapshot {
  return appAtomRegistry.get(linkedAccountsSnapshotAtomFamily(environmentId));
}

export function applyOfflineUnlinkInState(
  environmentId: EnvironmentId,
  grantId: LinkedProviderAccountReference["grantId"],
): LinkedAccountsLocalState {
  const atom = linkedAccountsSnapshotAtomFamily(environmentId);
  const current = appAtomRegistry.get(atom);
  const nextLocal = applyOfflineLinkedAccountUnlink(current.local, grantId);
  appAtomRegistry.set(atom, {
    ...current,
    local: nextLocal,
    linkedReferences: Object.values(nextLocal.referencesByGrantId),
  });
  return nextLocal;
}

export function reconcileLinkedAccountsState(
  environmentId: EnvironmentId,
  listed: LinkedAccountsListResult,
  onlineHostIds?: ReadonlySet<EnvironmentId>,
): ReconcileLinkedAccountsResult {
  const atom = linkedAccountsSnapshotAtomFamily(environmentId);
  const current = appAtomRegistry.get(atom);
  const result = reconcileLinkedAccountsOnReconnect(current.local, {
    listed,
    onlineHostIds,
  });
  appAtomRegistry.set(atom, {
    local: result.state,
    hostedGrants: listed.hostedGrants,
    linkedReferences: Object.values(result.state.referencesByGrantId),
  });
  return result;
}
