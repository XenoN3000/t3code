import { useAtomValue } from "@effect/atom-react";
import { RemoteEnvironmentAuthorization } from "@t3tools/client-runtime/authorization";
import { EnvironmentRegistry, EnvironmentSupervisor } from "@t3tools/client-runtime/connection";
import { errorDisplayMessage } from "@t3tools/client-runtime/errors";
import {
  createPortabilityEnvironmentCommands,
  type PortabilityEnvironmentCommandsTransport,
  type PortabilityRpcMethod,
  type ReconcileLinkedAccountsResult,
} from "@t3tools/client-runtime/provider-portability";
import { ManagedRelay } from "@t3tools/client-runtime/relay";
import {
  createEnvironmentCommand,
  runAtomCommand,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import { AuthOrchestrationReadScope } from "@t3tools/contracts/auth";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityExportStatusResult,
  type LinkedProviderAccountGrant,
  type LinkedProviderAccountReference,
  type PortabilityOperationId,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as SubscriptionRef from "effect/SubscriptionRef";
import * as Atom from "effect/reactivity/Atom";
import type * as AtomRegistry from "effect/reactivity/AtomRegistry";
import { msg } from "gt-i18n";

import { connectionAtomRuntime } from "../connection/runtime.ts";
import {
  PortabilityFileError,
  fetchAuthenticatedPortabilityExport,
} from "../features/settings/portabilityFiles.ts";
import { m as mNow } from "../i18n/messages.ts";
import { onAppStateChange } from "../platform/deviceSignals.ts";
import { environmentPresentations } from "./environments.ts";
import {
  applyLinkedAccountsSnapshot,
  dispatchPortabilityWorkflow,
  getSanitizedPortabilitySnapshot,
  hostedGrantsByEnvAtom,
  installPortabilityLifecycleRecoveryWithDeps,
  isProviderPortabilityEnabled,
  linkedAccountsErrorByEnvAtom,
  linkedAccountsLocalByEnvAtom,
  markOfflineLinkedAccountUnlink,
  portabilityWorkflowAtom,
  selectedExecutionModeAtom,
  serverDisclosureCacheAtom,
} from "./providerPortabilityState.ts";
import { appAtomRegistry } from "./registry.ts";
import { readEnvironmentScope, serverEnvironment } from "./server.ts";

export {
  applyLinkedAccountsSnapshot,
  dispatchPortabilityWorkflow,
  getSanitizedPortabilitySnapshot,
  hostedGrantsByEnvAtom,
  isProviderPortabilityEnabled,
  linkedAccountsErrorByEnvAtom,
  linkedAccountsLocalByEnvAtom,
  markOfflineLinkedAccountUnlink,
  portabilityWorkflowAtom,
  selectedExecutionModeAtom,
  serverDisclosureCacheAtom,
};

const decodeExportStatus = decodePortabilityPublicStrict(PortabilityExportStatusResult);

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

const invokePortabilityRpc = Effect.fn("nitro.providerPortability.invokeRpc")(function* <A>(
  method: PortabilityRpcMethod,
  input: unknown,
  environmentId: EnvironmentId,
  decode?: (raw: unknown) => A,
): Effect.fn.Return<A, PortabilityRpcError> {
  const maybeRegistry = yield* Effect.serviceOption(EnvironmentRegistry.EnvironmentRegistry);
  if (Option.isNone(maybeRegistry)) {
    return yield* new PortabilityRpcError({
      environmentId,
      method,
      message: mNow(msg("This environment is not connected.")),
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
            message: mNow(msg("This environment is not connected.")),
          });
        }
        const clientMethods = maybeSession.value.client as unknown as Readonly<
          Record<string, DynamicRpcMethod | undefined>
        >;
        const fn = clientMethods[method];
        if (typeof fn !== "function") {
          return yield* new PortabilityRpcError({
            environmentId,
            method,
            message: mNow(msg("This environment does not support provider account portability.")),
          });
        }
        const raw = yield* fn(input);
        return decode ? decode(raw) : (raw as A);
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
    invokePortabilityRpc(
      PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
      input,
      environmentId,
      decodeExportStatus,
    ),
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

const executeDownloadExportArchive = Effect.fn("nitro.providerPortability.downloadExport")(
  function* (input: {
    readonly operationId: PortabilityOperationId;
  }): Effect.fn.Return<
    Uint8Array,
    PortabilityFileError,
    EnvironmentSupervisor.EnvironmentSupervisor
  > {
    const supervisor = yield* EnvironmentSupervisor.EnvironmentSupervisor;
    const prepared = yield* SubscriptionRef.get(supervisor.prepared);
    if (Option.isNone(prepared)) {
      return yield* new PortabilityFileError({
        message: mNow(msg("The environment is not connected.")),
      });
    }
    const signer = yield* Effect.serviceOption(ManagedRelay.ManagedRelayDpopSigner);
    const remoteAuthorization = yield* Effect.serviceOption(
      RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization,
    );
    return yield* fetchAuthenticatedPortabilityExport({
      prepared: prepared.value,
      operationId: input.operationId,
      signer,
      remoteAuthorization,
    });
  },
);

export const downloadPortabilityExportArchive = createEnvironmentCommand(connectionAtomRuntime, {
  label: "nitro:provider-portability:download-export",
  execute: executeDownloadExportArchive,
});

export function decodePortabilityExportStatus(raw: unknown): PortabilityExportStatusResult {
  return decodeExportStatus(raw);
}

export function useProviderPortabilityEnabled(environmentId: EnvironmentId | null): boolean {
  return useAtomValue(
    serverEnvironment.configValueAtom(environmentId),
    isProviderPortabilityEnabled,
  );
}

const EMPTY_LINKED_REFERENCES: ReadonlyArray<LinkedProviderAccountReference> = [];
const EMPTY_HOSTED_GRANTS: ReadonlyArray<LinkedProviderAccountGrant> = [];

const linkedReferencesForEnvAtom = Atom.family((environmentId: EnvironmentId) =>
  Atom.map(linkedAccountsLocalByEnvAtom, (byEnv): ReadonlyArray<LinkedProviderAccountReference> => {
    const local = byEnv[environmentId];
    return local ? Object.values(local.referencesByGrantId) : EMPTY_LINKED_REFERENCES;
  }),
);

const hostedGrantsForEnvAtom = Atom.family((environmentId: EnvironmentId) =>
  Atom.map(
    hostedGrantsByEnvAtom,
    (byEnv): ReadonlyArray<LinkedProviderAccountGrant> =>
      byEnv[environmentId] ?? EMPTY_HOSTED_GRANTS,
  ),
);

const linkedErrorForEnvAtom = Atom.family((environmentId: EnvironmentId) =>
  Atom.map(linkedAccountsErrorByEnvAtom, (byEnv) => byEnv[environmentId] ?? null),
);

const EMPTY_REFS_ATOM = Atom.make(EMPTY_LINKED_REFERENCES);
const EMPTY_GRANTS_ATOM = Atom.make(EMPTY_HOSTED_GRANTS);
const NO_ERROR_ATOM = Atom.make<string | null>(null);

export function useLinkedAccountsForEnvironment(environmentId: EnvironmentId | null) {
  const enabled = useProviderPortabilityEnabled(environmentId);
  const references = useAtomValue(
    enabled && environmentId !== null ? linkedReferencesForEnvAtom(environmentId) : EMPTY_REFS_ATOM,
  );
  const hostedGrants = useAtomValue(
    enabled && environmentId !== null ? hostedGrantsForEnvAtom(environmentId) : EMPTY_GRANTS_ATOM,
  );
  const error = useAtomValue(
    enabled && environmentId !== null ? linkedErrorForEnvAtom(environmentId) : NO_ERROR_ATOM,
  );
  return { enabled, references, hostedGrants, error };
}

export function readOnlineEnvironmentIds(
  registry: AtomRegistry.AtomRegistry = appAtomRegistry,
): ReadonlySet<EnvironmentId> {
  const presentations = registry.get(environmentPresentations.presentationsAtom);
  const online = new Set<EnvironmentId>();
  for (const [id, entry] of presentations.entries()) {
    if (entry.connection.phase === "connected") {
      online.add(id);
    }
  }
  return online;
}

export async function refreshAndReconcileLinkedAccounts(
  environmentId: EnvironmentId,
  options?: {
    readonly registry?: AtomRegistry.AtomRegistry;
    readonly syncPendingRevocations?: boolean;
  },
): Promise<ReconcileLinkedAccountsResult | null> {
  const registry = options?.registry ?? appAtomRegistry;
  const config = registry.get(serverEnvironment.configValueAtom(environmentId));
  if (!isProviderPortabilityEnabled(config)) {
    return null;
  }
  const result = await runAtomCommand(
    registry,
    portabilityCommands.listLinkedAccounts,
    { environmentId, input: {} },
    { reportFailure: false, reportDefect: false },
  );
  if (result._tag !== "Success") {
    const failure = squashAtomCommandFailure(result);
    registry.set(linkedAccountsErrorByEnvAtom, {
      ...registry.get(linkedAccountsErrorByEnvAtom),
      [environmentId]:
        failure instanceof Error
          ? (errorDisplayMessage(failure, mNow) ?? failure.message)
          : mNow(msg("Could not load linked provider accounts.")),
    });
    return null;
  }
  const reconciled = applyLinkedAccountsSnapshot(
    environmentId,
    result.value,
    readOnlineEnvironmentIds(registry),
    registry,
  );
  if (options?.syncPendingRevocations !== false && reconciled.pendingRevocationsToSync.length > 0) {
    const canUnlink = registry.get(
      portabilityCommands.unlinkLinkedAccount.permissionAtom(environmentId),
    );
    if (canUnlink) {
      let syncedAny = false;
      for (const grantId of reconciled.pendingRevocationsToSync) {
        const unlinkResult = await runAtomCommand(
          registry,
          portabilityCommands.unlinkLinkedAccount,
          { environmentId, input: { grantId, offline: false } },
          { reportFailure: false, reportDefect: false },
        );
        if (unlinkResult._tag === "Success") syncedAny = true;
      }
      if (syncedAny) {
        return refreshAndReconcileLinkedAccounts(environmentId, {
          registry,
          syncPendingRevocations: false,
        });
      }
    }
  }
  return reconciled;
}

export function installPortabilityLifecycleRecovery(
  registry: AtomRegistry.AtomRegistry = appAtomRegistry,
): () => void {
  return installPortabilityLifecycleRecoveryWithDeps({
    registry,
    onAppStateChange,
    presentationsAtom: environmentPresentations.presentationsAtom,
    canReadOrchestration: (envId) => readEnvironmentScope(envId, AuthOrchestrationReadScope),
    onReconnect: (envId) => {
      void refreshAndReconcileLinkedAccounts(envId, { registry });
    },
  });
}
