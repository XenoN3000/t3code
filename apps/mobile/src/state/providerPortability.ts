import { useAtomValue } from "@effect/atom-react";
import {
  createPortabilityEnvironmentCommands,
  createPortabilityRpcTransport,
  type ReconcileLinkedAccountsResult,
} from "@t3tools/client-runtime/provider-portability";
import { runAtomCommand } from "@t3tools/client-runtime/state/runtime";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import * as Schema from "effect/Schema";
import * as Atom from "effect/reactivity/Atom";
import { useGT } from "gt-react-native";
import { useCallback, useEffect, useState } from "react";

import { environmentCatalog } from "../connection/catalog";
import { connectionAtomRuntime } from "../connection/runtime";
import { appAtomRegistry } from "./atom-registry";
import {
  isProviderPortabilityEnabled,
  linkedAccountsSnapshotAtomFamily,
  reconcileLinkedAccountsState,
  type EnvironmentLinkedAccountsSnapshot,
} from "./providerPortabilityState";
import { environmentServerConfigsAtom } from "./server";

export {
  applyOfflineUnlinkInState,
  asExportStatusResult,
  getLinkedAccountsSnapshot,
  isProviderPortabilityEnabled,
  reconcileLinkedAccountsState,
  type EnvironmentLinkedAccountsSnapshot,
  type FeatureFlagsLike,
} from "./providerPortabilityState";

export class PortabilityRpcError extends Schema.TaggedError<PortabilityRpcError>()(
  "PortabilityRpcError",
  {
    environmentId: Schema.String,
    method: Schema.String,
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Unknown),
  },
) {}

const isPortabilityRpcError = Schema.is(PortabilityRpcError);

const portabilityTransport = createPortabilityRpcTransport(
  connectionAtomRuntime,
  appAtomRegistry,
  (cause, method, environmentId) =>
    isPortabilityRpcError(cause)
      ? cause
      : new PortabilityRpcError({
          environmentId,
          method,
          message: cause instanceof Error ? cause.message : String(cause),
          cause,
        }),
);

export const portabilityCommands = createPortabilityEnvironmentCommands(
  connectionAtomRuntime,
  portabilityTransport,
);

export async function refreshAndReconcileLinkedAccounts(
  environmentId: EnvironmentId,
  onlineHostIds?: ReadonlySet<EnvironmentId>,
): Promise<ReconcileLinkedAccountsResult | null> {
  const exit = await runAtomCommand(
    appAtomRegistry,
    portabilityCommands.listLinkedAccounts,
    { environmentId, input: {} },
    { reportFailure: false },
  );
  if (exit._tag !== "Success") {
    return null;
  }
  const reconciled = reconcileLinkedAccountsState(environmentId, exit.value, onlineHostIds);
  for (const grantId of reconciled.pendingRevocationsToSync) {
    const unlinkExit = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.unlinkLinkedAccount,
      { environmentId, input: { grantId, offline: false } },
      { reportFailure: false },
    );
    if (unlinkExit._tag === "Success") {
      const latest = await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.listLinkedAccounts,
        { environmentId, input: {} },
        { reportFailure: false },
      );
      if (latest._tag === "Success") {
        return reconcileLinkedAccountsState(environmentId, latest.value, onlineHostIds);
      }
    }
  }
  return reconciled;
}

const NULL_LINKED_SNAPSHOT_ATOM = Atom.make<EnvironmentLinkedAccountsSnapshot | null>(null);

export function useLinkedAccountsSnapshot(
  environmentId: EnvironmentId | null,
): EnvironmentLinkedAccountsSnapshot | null {
  return useAtomValue(
    environmentId === null
      ? NULL_LINKED_SNAPSHOT_ATOM
      : linkedAccountsSnapshotAtomFamily(environmentId),
  );
}

const NULL_CONNECTION_ATOM = Atom.make(null);

export function useLinkedAccountsController(
  environmentId: EnvironmentId | null,
  onlineHostIds?: ReadonlySet<EnvironmentId>,
) {
  const gt = useGT();
  const configs = useAtomValue(environmentServerConfigsAtom);
  const config = environmentId ? configs.get(environmentId) : undefined;
  const enabled = isProviderPortabilityEnabled(config);
  const connection = useAtomValue(
    environmentId === null ? NULL_CONNECTION_ATOM : environmentCatalog.stateAtom(environmentId),
  );
  const connectionGeneration =
    connection !== null &&
    typeof connection === "object" &&
    "phase" in connection &&
    connection.phase === "connected" &&
    "generation" in connection
      ? connection.generation
      : null;

  const snapshot = useLinkedAccountsSnapshot(environmentId);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    if (!environmentId || !enabled) return;
    setLoading(true);
    setError(null);
    try {
      const result = await refreshAndReconcileLinkedAccounts(environmentId, onlineHostIds);
      if (!result) {
        setError(gt`Could not load linked accounts.`);
      }
    } finally {
      setLoading(false);
    }
  }, [enabled, environmentId, gt, onlineHostIds]);

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- reconciles linked accounts with the host when connection generation advances
  useEffect(() => {
    if (!enabled || !environmentId || connectionGeneration === null) return;
    void Promise.resolve().then(() => refresh());
  }, [connectionGeneration, enabled, environmentId, refresh]);

  return {
    enabled,
    snapshot,
    loading,
    error,
    refresh,
  };
}
