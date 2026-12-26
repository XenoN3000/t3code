import { useAtomValue } from "@effect/atom-react";
import { EnvironmentRegistry, EnvironmentSupervisor } from "@t3tools/client-runtime/connection";
import {
  createPortabilityEnvironmentCommands,
  type PortabilityEnvironmentCommandsTransport,
  type PortabilityRpcMethod,
  type ReconcileLinkedAccountsResult,
} from "@t3tools/client-runtime/provider-portability";
import { runAtomCommand } from "@t3tools/client-runtime/state/runtime";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { PROVIDER_PORTABILITY_WS_METHODS } from "@t3tools/contracts/providerPortability";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as SubscriptionRef from "effect/SubscriptionRef";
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

type DynamicRpcMethod = (input: unknown) => Effect.Effect<unknown, PortabilityRpcError>;

const invokePortabilityRpc = Effect.fn("mobile.providerPortability.invokeRpc")(function* <A>(
  method: PortabilityRpcMethod,
  input: unknown,
  environmentId: EnvironmentId,
) {
  const maybeRegistry = yield* Effect.serviceOption(EnvironmentRegistry.EnvironmentRegistry);
  if (Option.isNone(maybeRegistry)) {
    return yield* new PortabilityRpcError({
      environmentId,
      method,
      message: `Environment registry unavailable for ${environmentId} (${method})`,
    });
  }
  return yield* maybeRegistry.value
    .run(
      environmentId,
      Effect.gen(function* () {
        const supervisor = yield* EnvironmentSupervisor.EnvironmentSupervisor;
        const maybeSession = yield* SubscriptionRef.get(supervisor.session);
        if (Option.isNone(maybeSession)) {
          return yield* new PortabilityRpcError({
            environmentId,
            method,
            message: `Environment ${environmentId} is not connected (${method})`,
          });
        }
        // oxlint-disable-next-line t3code/no-rpc-permission-bypass -- guarded by createPortabilityEnvironmentCommands; methods are added to WsRpcProtocolClient by server-wire
        const clientMethods = maybeSession.value.client as unknown as Readonly<
          Record<string, DynamicRpcMethod | undefined>
        >;
        const fn = clientMethods[method];
        if (typeof fn !== "function") {
          return yield* new PortabilityRpcError({
            environmentId,
            method,
            message: `Method ${method} is not supported on environment ${environmentId}`,
          });
        }
        return (yield* fn(input)) as A;
      }),
    )
    .pipe(
      Effect.mapError((cause) =>
        isPortabilityRpcError(cause)
          ? cause
          : new PortabilityRpcError({
              environmentId,
              method,
              message: cause instanceof Error ? cause.message : String(cause),
              cause,
            }),
      ),
    );
});

const portabilityTransport: PortabilityEnvironmentCommandsTransport<PortabilityRpcError> = {
  listEligibility: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.listEligibility, input, environmentId),
  exportArchive: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.exportArchive, input, environmentId),
  inspectArchive: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.inspectArchive, input, environmentId),
  cancelReview: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.cancelReview, input, environmentId),
  commitImport: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.commitImport, input, environmentId),
  prepareHandoff: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff, input, environmentId),
  confirmHandoff: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff, input, environmentId),
  listLinkedAccounts: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts, input, environmentId),
  requestLinkedGrant: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant, input, environmentId),
  decideLinkedGrant: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant, input, environmentId),
  revokeLinkedGrant: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant, input, environmentId),
  unlinkLinkedAccount: (input, environmentId) =>
    invokePortabilityRpc(PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount, input, environmentId),
  discloseExecutionLocation: (input, environmentId) =>
    invokePortabilityRpc(
      PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
      input,
      environmentId,
    ),
};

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
