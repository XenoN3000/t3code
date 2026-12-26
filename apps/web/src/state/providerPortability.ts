import { useAtomValue } from "@effect/atom-react";
import type { EnvironmentId, ProjectId } from "@t3tools/contracts/baseSchemas";
import {
  PortabilityOperationId,
  PROVIDER_PORTABILITY_WS_METHODS,
  T3_ACCOUNTS_FILE_EXTENSION,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  type LinkedAccountGrantDecisionInput,
  type LinkedAccountGrantRequestInput,
  type LinkedAccountRevokeInput,
  type LinkedAccountUnlinkInput,
  type LinkedAccountUnlinkResult,
  type LinkedAccountsListResult,
  type LinkedExecutionLocationDisclosure,
  type LinkedExecutionMode,
  type LinkedProviderAccountGrant,
  type LinkedProviderAccountReference,
  type PortabilityCancelReviewInput,
  type PortabilityCommitInput,
  type PortabilityCommitResult,
  type PortabilityEligibilityListResult,
  type PortabilityExportSecretRequest,
  type PortabilityExportStatusResult,
  type PortabilityHandoffConfirmInput,
  type PortabilityHandoffOutcome,
  type PortabilityHandoffPrepareInput,
  type PortabilityHandoffReview,
  type PortabilityInspectionReview,
} from "@t3tools/contracts/providerPortability";
import type { ServerConfig } from "@t3tools/contracts/server";
import { EnvironmentRegistry } from "@t3tools/client-runtime/connection";
import {
  applyOfflineLinkedAccountUnlink,
  assessLinkedAccountsCompatibility,
  assessPeerPortabilitySupport,
  assessProviderPortabilityCompatibility,
  buildHandoffConfirmInput,
  buildMixedRetryCommitInput,
  buildPortabilityCommitInput,
  buildPortabilityExportRequest,
  canConfirmHandoff,
  createEnvironmentExportSelectionState,
  createEnvironmentHandoffState,
  createEnvironmentImportReviewState,
  createLinkedAccountsLocalState,
  createPortabilityEnvironmentCommands,
  createPortabilityWorkflowState,
  DEFAULT_WARM_UP_COMMIT_OPTIONS,
  deriveExportSelectionSummary,
  evaluatePortabilityCommandGuard,
  exportSelectionReducer,
  extractUnresolvedEntries,
  formatIndependentAccountForPicker,
  formatLinkedAccountForPicker,
  formatLinkedAccountStatus,
  formatLinkedUnlinkOutcome,
  handoffReducer,
  hasPortabilityScopes,
  importReviewReducer,
  PORTABILITY_COMMAND_DESCRIPTORS,
  portabilityCommandRequiredScopes,
  portabilityWorkflowReducer,
  reconcileLinkedAccountsOnReconnect,
  recoverInterruptedWorkflow,
  sanitizeWorkflowSnapshot,
  summarizeExecutionLocation,
  supportsLinkedAccounts,
  supportsLocalHostAuth,
  supportsProviderPortability,
  supportsSingleOwnerHandoff,
  validateReviewForCommit,
  type ExecutionLocationSummary,
  type FormattedProviderAccountEntry,
  type LinkedAccountsLocalState,
  type PortabilityEnvironmentCommandsTransport,
  type PortabilityRpcMethod,
  type PortabilityWorkflowAction,
  type ProviderPortabilityWorkflowState,
} from "@t3tools/client-runtime/provider-portability";
import type { EnvironmentUnaryRpcTag } from "@t3tools/client-runtime/rpc";
import { createEnvironmentRpcCommand } from "@t3tools/client-runtime/state/runtime";
import * as Effect from "effect/Effect";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import type * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as Atom from "effect/reactivity/Atom";
import * as AtomRegistry from "effect/reactivity/AtomRegistry";
import type { M } from "gt-react";

import { connectionAtomRuntime } from "../connection/runtime";
import { randomUUID } from "../lib/utils";
import type { ProviderInstanceEntry } from "../providerInstances";
import { appAtomRegistry } from "../rpc/atomRegistry";
import { useEnvironments } from "./environments";
import { serverEnvironment } from "./server";

export type PortabilityDialogIntent = "export" | "import" | "link";

export interface PortabilityUiIntent {
  readonly dialog: PortabilityDialogIntent;
  readonly environmentId?: EnvironmentId;
  readonly requestedAt: number;
}

export const providerPortabilityUiIntentAtom = Atom.make<PortabilityUiIntent | null>(null).pipe(
  Atom.withLabel("web-provider-portability-ui-intent"),
  Atom.keepAlive,
);

export const providerPortabilityWorkflowAtom = Atom.make<ProviderPortabilityWorkflowState>(
  createPortabilityWorkflowState(),
).pipe(Atom.withLabel("web-provider-portability-workflow"), Atom.keepAlive);

export const linkedAccountsLocalStateAtom = Atom.make<
  Readonly<Record<string, LinkedAccountsLocalState>>
>({}).pipe(Atom.withLabel("web-linked-accounts-local-state"), Atom.keepAlive);

export const linkedReferencesByEnvAtom = Atom.make<
  Readonly<Record<string, ReadonlyArray<LinkedProviderAccountReference>>>
>({}).pipe(Atom.withLabel("web-linked-account-references"), Atom.keepAlive);

const EMPTY_SERVER_CONFIG_ATOM = Atom.make<ServerConfig | null>(null);

export function isProviderPortabilityEnabled(
  config: Pick<ServerConfig, "featureFlags"> | null | undefined,
): boolean {
  return (
    (config?.featureFlags as { readonly providerPortability?: boolean } | undefined)
      ?.providerPortability === true
  );
}

export function useProviderPortabilityEnabled(environmentId: EnvironmentId | null): boolean {
  return useAtomValue(
    environmentId === null
      ? EMPTY_SERVER_CONFIG_ATOM
      : serverEnvironment.configValueAtom(environmentId),
    isProviderPortabilityEnabled,
  );
}

export function useHasProviderPortabilityEnvironment(): boolean {
  const { environments } = useEnvironments();
  return environments.some((environment) => isProviderPortabilityEnabled(environment.serverConfig));
}

export function requestPortabilityDialogIntent(
  dialog: PortabilityDialogIntent,
  environmentId?: EnvironmentId,
): void {
  appAtomRegistry.set(providerPortabilityUiIntentAtom, {
    dialog,
    ...(environmentId === undefined ? {} : { environmentId }),
    requestedAt: Date.now(),
  });
}

export function clearPortabilityDialogIntent(): void {
  appAtomRegistry.set(providerPortabilityUiIntentAtom, null);
}

export function dispatchPortabilityWorkflow(event: PortabilityWorkflowAction): void {
  const current = appAtomRegistry.get(providerPortabilityWorkflowAtom);
  const next = portabilityWorkflowReducer(current, event);
  if (next !== current) {
    appAtomRegistry.set(providerPortabilityWorkflowAtom, next);
  }
}

export function applyLocalOfflineUnlink(
  environmentId: EnvironmentId,
  grantId: LinkedProviderAccountReference["grantId"],
): LinkedAccountsLocalState {
  const all = appAtomRegistry.get(linkedAccountsLocalStateAtom);
  const current = all[environmentId] ?? createLinkedAccountsLocalState(environmentId);
  const next = applyOfflineLinkedAccountUnlink(current, grantId);
  appAtomRegistry.set(linkedAccountsLocalStateAtom, { ...all, [environmentId]: next });
  const refsByEnv = appAtomRegistry.get(linkedReferencesByEnvAtom);
  const currentRefs = refsByEnv[environmentId];
  if (currentRefs) {
    appAtomRegistry.set(linkedReferencesByEnvAtom, {
      ...refsByEnv,
      [environmentId]: currentRefs.map((ref) =>
        ref.grantId === grantId ? { ...ref, status: "pending_host_revocation" as const } : ref,
      ),
    });
  }
  return next;
}

export function reconcileEnvironmentLinkedAccounts(
  environmentId: EnvironmentId,
  listed: LinkedAccountsListResult,
  options?: {
    readonly onlineHostIds?: ReadonlySet<EnvironmentId> | undefined;
    readonly verifiedHostEnvironmentId?: EnvironmentId | undefined;
    readonly hostIdentityMatches?: boolean | undefined;
  },
) {
  const all = appAtomRegistry.get(linkedAccountsLocalStateAtom);
  const current = all[environmentId] ?? createLinkedAccountsLocalState(environmentId);
  const result = reconcileLinkedAccountsOnReconnect(current, {
    listed,
    ...options,
  });
  appAtomRegistry.set(linkedAccountsLocalStateAtom, { ...all, [environmentId]: result.state });
  const refsByEnv = appAtomRegistry.get(linkedReferencesByEnvAtom);
  appAtomRegistry.set(linkedReferencesByEnvAtom, {
    ...refsByEnv,
    [environmentId]: Object.values(result.state.referencesByGrantId),
  });
  return result;
}

export function newPortabilityOperationId(): PortabilityOperationId {
  return PortabilityOperationId.make(`op-${randomUUID()}`);
}

export function hasActivePortabilitySecretDrafts(state: ProviderPortabilityWorkflowState): boolean {
  for (const exp of Object.values(state.exportsByEnvironment)) {
    if (exp.passwordDraft !== null) return true;
  }
  for (const imp of Object.values(state.importsByEnvironment)) {
    if (imp.secretDraft !== null) return true;
  }
  return false;
}

/** Wipes in-memory secret drafts and invalidates active reviews if the window/tab backgrounds. */
export function installProviderPortabilityLifecycle(): () => void {
  if (typeof document === "undefined") {
    return () => {};
  }
  const onVisibilityChange = () => {
    if (document.visibilityState !== "hidden") return;
    const current = appAtomRegistry.get(providerPortabilityWorkflowAtom);
    if (!hasActivePortabilitySecretDrafts(current)) return;
    dispatchPortabilityWorkflow({ scope: "interrupt", reason: "backgrounded" });
  };
  document.addEventListener("visibilitychange", onVisibilityChange);
  return () => {
    document.removeEventListener("visibilitychange", onVisibilityChange);
  };
}

class ProviderPortabilityTransportError extends Schema.TaggedError<ProviderPortabilityTransportError>()(
  "ProviderPortabilityTransportError",
  {
    message: Schema.String,
  },
) {}

function makePortabilityRpcTransportMethod<Input, Output>(method: PortabilityRpcMethod) {
  // Soft cast until server-wire adds PROVIDER_PORTABILITY_WS_METHODS to WsRpcProtocolClient.
  const rpcCommand = createEnvironmentRpcCommand(connectionAtomRuntime, {
    label: PORTABILITY_COMMAND_DESCRIPTORS[method].label,
    tag: method as EnvironmentUnaryRpcTag,
  });
  return (input: Input, environmentId: EnvironmentId): Effect.Effect<Output, Error> =>
    rpcCommand
      .run(appAtomRegistry, {
        environmentId,
        input: input as never,
      })
      .pipe(
        Effect.map((value) => value as unknown as Output),
        Effect.mapError((error) =>
          error instanceof Error
            ? error
            : new ProviderPortabilityTransportError({ message: String(error) }),
        ),
      );
}

const portabilityTransport: PortabilityEnvironmentCommandsTransport<Error> = {
  listEligibility: makePortabilityRpcTransportMethod<
    Record<string, never>,
    PortabilityEligibilityListResult
  >(PROVIDER_PORTABILITY_WS_METHODS.listEligibility),
  exportArchive: makePortabilityRpcTransportMethod<
    PortabilityExportSecretRequest,
    PortabilityExportStatusResult
  >(PROVIDER_PORTABILITY_WS_METHODS.exportArchive),
  inspectArchive: makePortabilityRpcTransportMethod<
    { readonly archiveBytesBase64: string; readonly password: Redacted.Redacted<string> },
    PortabilityInspectionReview
  >(PROVIDER_PORTABILITY_WS_METHODS.inspectArchive),
  cancelReview: makePortabilityRpcTransportMethod<
    PortabilityCancelReviewInput,
    { readonly cancelled?: boolean }
  >(PROVIDER_PORTABILITY_WS_METHODS.cancelReview),
  commitImport: makePortabilityRpcTransportMethod<PortabilityCommitInput, PortabilityCommitResult>(
    PROVIDER_PORTABILITY_WS_METHODS.commitImport,
  ),
  prepareHandoff: makePortabilityRpcTransportMethod<
    PortabilityHandoffPrepareInput,
    PortabilityHandoffReview
  >(PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff),
  confirmHandoff: makePortabilityRpcTransportMethod<
    PortabilityHandoffConfirmInput,
    PortabilityHandoffOutcome
  >(PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff),
  listLinkedAccounts: makePortabilityRpcTransportMethod<
    Record<string, never>,
    LinkedAccountsListResult
  >(PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts),
  requestLinkedGrant: makePortabilityRpcTransportMethod<
    LinkedAccountGrantRequestInput,
    LinkedProviderAccountGrant
  >(PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant),
  decideLinkedGrant: makePortabilityRpcTransportMethod<
    LinkedAccountGrantDecisionInput,
    LinkedProviderAccountGrant
  >(PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant),
  revokeLinkedGrant: makePortabilityRpcTransportMethod<
    LinkedAccountRevokeInput,
    LinkedProviderAccountGrant
  >(PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant),
  unlinkLinkedAccount: makePortabilityRpcTransportMethod<
    LinkedAccountUnlinkInput,
    LinkedAccountUnlinkResult
  >(PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount),
  discloseExecutionLocation: makePortabilityRpcTransportMethod<
    {
      readonly grantId: LinkedProviderAccountReference["grantId"];
      readonly selectedMode: LinkedExecutionMode;
      readonly projectId?: ProjectId | undefined;
    },
    LinkedExecutionLocationDisclosure
  >(PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation),
};

export const portabilityCommands = createPortabilityEnvironmentCommands(
  connectionAtomRuntime,
  portabilityTransport,
);

export function uint8ArrayToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const chunk = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToUint8Array(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

export async function downloadExportedArchiveBytes(
  environmentId: EnvironmentId,
  exportResult: unknown,
): Promise<Uint8Array> {
  if (typeof exportResult === "object" && exportResult !== null) {
    const record = exportResult as {
      readonly archiveBytesBase64?: unknown;
      readonly operationId?: unknown;
      readonly downloadUrl?: unknown;
    };
    if (typeof record.archiveBytesBase64 === "string" && record.archiveBytesBase64.length > 0) {
      const bytes = base64ToUint8Array(record.archiveBytesBase64);
      if (bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
        throw new Error("Exported archive exceeds the 8 MiB maximum size.");
      }
      return bytes;
    }
    const downloadPath =
      typeof record.downloadUrl === "string" && record.downloadUrl.length > 0
        ? record.downloadUrl
        : typeof record.operationId === "string" && record.operationId.length > 0
          ? `/api/provider-portability/exports/${encodeURIComponent(record.operationId)}`
          : null;
    if (downloadPath !== null) {
      const buffer = await Effect.runPromise(
        AtomRegistry.getResult(appAtomRegistry, connectionAtomRuntime).pipe(
          Effect.flatMap((context) =>
            Effect.gen(function* () {
              const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
              return yield* registry.run(
                environmentId,
                Effect.gen(function* () {
                  const httpClient = yield* HttpClient.HttpClient;
                  const response = yield* httpClient.execute(HttpClientRequest.get(downloadPath));
                  if (response.status < 200 || response.status >= 300) {
                    return yield* new ProviderPortabilityTransportError({
                      message: `Failed to download encrypted archive (HTTP ${response.status}).`,
                    });
                  }
                  return yield* response.arrayBuffer;
                }),
              );
            }).pipe(Effect.provide(context)),
          ),
        ),
      );
      const bytes = new Uint8Array(buffer);
      if (bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
        throw new Error("Exported archive exceeds the 8 MiB maximum size.");
      }
      return bytes;
    }
  }
  throw new Error("Export result did not include downloadable archive bytes.");
}

export type SaveArchiveResult =
  | { readonly saved: true; readonly canceled: false; readonly fileName: string }
  | { readonly saved: false; readonly canceled: true };

export function isDesktopArchiveBridgeAvailable(): boolean {
  if (typeof window === "undefined") return false;
  return (
    typeof window.desktopBridge?.saveFile === "function" &&
    typeof window.desktopBridge?.pickProviderAccountsFile === "function"
  );
}

export async function saveArchiveToClient(input: {
  readonly bytes: Uint8Array;
  readonly defaultFileName?: string;
}): Promise<SaveArchiveResult> {
  if (input.bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
    throw new Error("Archive exceeds the 8 MiB maximum supported size.");
  }
  const fileName = ensureT3AccountsExtension(
    input.defaultFileName?.trim() || `provider-accounts${T3_ACCOUNTS_FILE_EXTENSION}`,
  );
  const bridge = typeof window === "undefined" ? undefined : window.desktopBridge;
  if (bridge?.saveFile) {
    const saved = await bridge.saveFile({ defaultFileName: fileName, bytes: input.bytes });
    if (saved === null) {
      return { saved: false, canceled: true };
    }
    return { saved: true, canceled: false, fileName: saved.name };
  }

  const copy = new Uint8Array(input.bytes.byteLength);
  copy.set(input.bytes);
  const blob = new Blob([copy], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
  return { saved: true, canceled: false, fileName };
}

export async function pickArchiveFromDesktop(): Promise<{
  readonly name: string;
  readonly bytes: Uint8Array;
} | null> {
  const bridge = typeof window === "undefined" ? undefined : window.desktopBridge;
  if (!bridge?.pickProviderAccountsFile) {
    return null;
  }
  return bridge.pickProviderAccountsFile();
}

export async function readBrowserArchiveFile(file: File): Promise<{
  readonly name: string;
  readonly bytes: Uint8Array;
}> {
  if (file.size > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
    throw new Error("Archive exceeds the 8 MiB maximum supported size.");
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
    throw new Error("Archive exceeds the 8 MiB maximum supported size.");
  }
  return {
    name: file.name || `provider-accounts${T3_ACCOUNTS_FILE_EXTENSION}`,
    bytes,
  };
}

export function ensureT3AccountsExtension(fileName: string): string {
  return fileName.endsWith(T3_ACCOUNTS_FILE_EXTENSION)
    ? fileName
    : `${fileName}${T3_ACCOUNTS_FILE_EXTENSION}`;
}

export function resolvePickerAccountPresentation(params: {
  readonly entry: ProviderInstanceEntry;
  readonly linkedReferences: ReadonlyArray<LinkedProviderAccountReference>;
  readonly environmentLabel?: string | undefined;
  readonly onlineHostIds?: ReadonlySet<EnvironmentId> | undefined;
  readonly resolve?: M;
}): {
  readonly account: FormattedProviderAccountEntry;
  readonly reference: LinkedProviderAccountReference | null;
} {
  const reference =
    params.linkedReferences.find((ref) => ref.consumerInstanceId === params.entry.instanceId) ??
    null;
  if (reference !== null) {
    const hostOnline =
      params.onlineHostIds === undefined
        ? undefined
        : params.onlineHostIds.has(reference.hostEnvironmentId);
    return {
      account: formatLinkedAccountForPicker(reference, { hostOnline }, params.resolve),
      reference,
    };
  }
  return {
    account: formatIndependentAccountForPicker(
      params.entry.snapshot,
      { environmentLabel: params.environmentLabel },
      params.resolve,
    ),
    reference: null,
  };
}

export function resolvePickerExecutionLocation(params: {
  readonly reference: LinkedProviderAccountReference;
  readonly consumerEnvironmentId: EnvironmentId;
  readonly consumerLabel?: string | undefined;
  readonly selectedMode?: LinkedExecutionMode | undefined;
  readonly disclosure?: LinkedExecutionLocationDisclosure | undefined;
  readonly onlineHostIds?: ReadonlySet<EnvironmentId> | undefined;
  readonly localHostAuthSupported?: boolean | undefined;
  readonly workspacePath?: string | undefined;
  readonly resolve?: M;
}): ExecutionLocationSummary {
  if (params.disclosure && params.disclosure.grantId === params.reference.grantId) {
    return summarizeExecutionLocation(
      {
        disclosure: params.disclosure,
        hostLabel: params.reference.hostLabel,
        executionEnvironmentLabel:
          params.disclosure.selectedMode === "host"
            ? params.reference.hostLabel
            : params.consumerLabel,
      },
      params.resolve,
    );
  }
  const hostOnline =
    params.onlineHostIds === undefined
      ? undefined
      : params.onlineHostIds.has(params.reference.hostEnvironmentId);
  return summarizeExecutionLocation(
    {
      reference: params.reference,
      consumerEnvironmentId: params.consumerEnvironmentId,
      consumerLabel: params.consumerLabel,
      selectedMode: params.selectedMode,
      hostOnline,
      localHostAuthSupported: params.localHostAuthSupported,
      workspacePath: params.workspacePath,
    },
    params.resolve,
  );
}

export {
  applyOfflineLinkedAccountUnlink,
  assessLinkedAccountsCompatibility,
  assessPeerPortabilitySupport,
  assessProviderPortabilityCompatibility,
  buildHandoffConfirmInput,
  buildMixedRetryCommitInput,
  buildPortabilityCommitInput,
  buildPortabilityExportRequest,
  canConfirmHandoff,
  createEnvironmentExportSelectionState,
  createEnvironmentHandoffState,
  createEnvironmentImportReviewState,
  createLinkedAccountsLocalState,
  createPortabilityWorkflowState,
  DEFAULT_WARM_UP_COMMIT_OPTIONS,
  deriveExportSelectionSummary,
  evaluatePortabilityCommandGuard,
  exportSelectionReducer,
  extractUnresolvedEntries,
  formatIndependentAccountForPicker,
  formatLinkedAccountForPicker,
  formatLinkedAccountStatus,
  formatLinkedUnlinkOutcome,
  handoffReducer,
  hasPortabilityScopes,
  importReviewReducer,
  PORTABILITY_COMMAND_DESCRIPTORS,
  portabilityCommandRequiredScopes,
  portabilityWorkflowReducer,
  reconcileLinkedAccountsOnReconnect,
  recoverInterruptedWorkflow,
  sanitizeWorkflowSnapshot,
  summarizeExecutionLocation,
  supportsLinkedAccounts,
  supportsLocalHostAuth,
  supportsProviderPortability,
  supportsSingleOwnerHandoff,
  validateReviewForCommit,
};
