import {
  sessionGrantsScope,
  type AuthEnvironmentScope,
  type SessionGrantInput,
} from "@t3tools/contracts/auth";
import type { AuthSessionId, EnvironmentId, ProjectId } from "@t3tools/contracts/baseSchemas";
import { clientRpcRequiredScopes } from "@t3tools/contracts/clientRpcPermissions";
import type { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  FORBIDDEN_PORTABILITY_SECRET_KEYS,
  PROVIDER_PORTABILITY_WS_METHODS,
  T3_ACCOUNTS_MAX_PASSWORD_LENGTH,
  T3_ACCOUNTS_MIN_PASSWORD_LENGTH,
  assertNoForbiddenSecretFields,
  findForbiddenSecretKeyPath,
  type ArchiveDigest,
  type LinkedAccountGrantDecisionInput,
  type LinkedAccountGrantRequestInput,
  type LinkedAccountGrantStatus,
  type LinkedAccountRevokeInput,
  type LinkedAccountUnlinkInput,
  type LinkedAccountUnlinkResult,
  type LinkedAccountsListResult,
  type LinkedExecutionLocationDisclosure,
  type LinkedExecutionMode,
  type LinkedProviderAccountGrant,
  type LinkedProviderAccountReference,
  type PortabilityAccountEligibility,
  type PortabilityCancelReviewInput,
  type PortabilityCommitEntryDecision,
  type PortabilityCommitInput,
  type PortabilityCommitResult,
  type PortabilityDuplicateResolution,
  type PortabilityEligibilityListResult,
  type PortabilityEntryOutcome,
  type PortabilityEntryOutcomeStatus,
  type PortabilityExportAccountSelection,
  type PortabilityExportRequest,
  type PortabilityExportSecretRequest,
  type PortabilityFallbackAlternative,
  type PortabilityHandoffConfirmInput,
  type PortabilityHandoffOutcome,
  type PortabilityHandoffPrepareInput,
  type PortabilityHandoffReview,
  type PortabilityInspectionReview,
  type PortabilityOperationId,
  type PortabilityReasonDetail,
  type PortabilityRedactedError,
  type PortabilityReviewEntry,
  type PortabilityReviewId,
  type PortabilityWarmUpCommitOptions,
} from "@t3tools/contracts/providerPortability";
import type { SecretReference } from "@t3tools/contracts/secretReference";
import type { ServerProvider } from "@t3tools/contracts/server";
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";
import type * as Atom from "effect/reactivity/Atom";
import type * as AtomRegistry from "effect/reactivity/AtomRegistry";
import { mSource, msg, type M } from "gt-i18n";

import type { EnvironmentRegistry } from "./connection/registry.ts";
import type { EnvironmentRpcInput, EnvironmentRpcSuccess } from "./rpc/client.ts";
import { createCommandPermissions } from "./state/commandPermissions.ts";
import { resolveProviderInstanceDisplayName } from "./state/providerInstanceDisplay.ts";
import {
  createEnvironmentCommand,
  createEnvironmentRpcCommand,
  type AtomCommandConcurrency,
  type AtomCommandScheduler,
} from "./state/runtime.ts";

export type PortabilityRpcMethod =
  (typeof PROVIDER_PORTABILITY_WS_METHODS)[keyof typeof PROVIDER_PORTABILITY_WS_METHODS];

export type PeerMethodSurface =
  | Iterable<string>
  | Readonly<Record<string, unknown>>
  | null
  | undefined;

export type PortabilityCapabilityGroup =
  | "portability"
  | "handoff"
  | "linked_accounts"
  | "local_host_auth";

export const CORE_PROVIDER_PORTABILITY_METHODS = [
  PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
  PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
  PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
  PROVIDER_PORTABILITY_WS_METHODS.cancelReview,
  PROVIDER_PORTABILITY_WS_METHODS.commitImport,
] as const;

export const SINGLE_OWNER_HANDOFF_METHODS = [
  PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
  PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
] as const;

export const CORE_LINKED_ACCOUNT_METHODS = [
  PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts,
  PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
  PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
  PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant,
  PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
  PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
] as const;

const LOCAL_HOST_AUTH_METHODS = [
  ...CORE_LINKED_ACCOUNT_METHODS,
  PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
] as const;

function extractSupportedMethodSet(peerMethods: PeerMethodSurface): ReadonlySet<string> {
  if (peerMethods === null || peerMethods === undefined || typeof peerMethods === "string") {
    return new Set();
  }
  if (Symbol.iterator in Object(peerMethods)) {
    const methods = new Set<string>();
    for (const item of peerMethods as Iterable<string>) {
      if (typeof item === "string" && item.length > 0) methods.add(item);
    }
    return methods;
  }
  const methods = new Set<string>();
  for (const [key, value] of Object.entries(peerMethods)) {
    if (value !== false && value !== null && value !== undefined) {
      methods.add(key);
    }
  }
  return methods;
}

function findMissingMethods(
  peerMethods: PeerMethodSurface,
  required: ReadonlyArray<PortabilityRpcMethod>,
): ReadonlyArray<PortabilityRpcMethod> {
  const supported = extractSupportedMethodSet(peerMethods);
  return required.filter((method) => !supported.has(method));
}

export function supportsProviderPortability(peerMethods: PeerMethodSurface): boolean {
  return findMissingMethods(peerMethods, CORE_PROVIDER_PORTABILITY_METHODS).length === 0;
}

export function supportsSingleOwnerHandoff(peerMethods: PeerMethodSurface): boolean {
  return findMissingMethods(peerMethods, SINGLE_OWNER_HANDOFF_METHODS).length === 0;
}

export function supportsLinkedAccounts(peerMethods: PeerMethodSurface): boolean {
  return findMissingMethods(peerMethods, CORE_LINKED_ACCOUNT_METHODS).length === 0;
}

export function supportsLocalHostAuth(peerMethods: PeerMethodSurface): boolean {
  return findMissingMethods(peerMethods, LOCAL_HOST_AUTH_METHODS).length === 0;
}

export interface PeerCompatibilityAssessment {
  readonly supported: boolean;
  readonly missingMethods: ReadonlyArray<PortabilityRpcMethod>;
  readonly unavailableReason: string | null;
  readonly fallbackMessage: string | null;
  readonly fallbackAlternatives: ReadonlyArray<PortabilityFallbackAlternative>;
}

export function assessProviderPortabilityCompatibility(
  peerMethods: PeerMethodSurface,
  resolve: M = mSource,
): PeerCompatibilityAssessment {
  const missingMethods = findMissingMethods(peerMethods, CORE_PROVIDER_PORTABILITY_METHODS);
  if (missingMethods.length === 0) {
    return {
      supported: true,
      missingMethods: [],
      unavailableReason: null,
      fallbackMessage: null,
      fallbackAlternatives: [],
    };
  }
  const hasAny = missingMethods.length < CORE_PROVIDER_PORTABILITY_METHODS.length;
  return {
    supported: false,
    missingMethods,
    unavailableReason: hasAny
      ? resolve(
          msg(
            "This environment only supports part of provider account portability. Update it before exporting or importing encrypted account bundles.",
          ),
        )
      : resolve(
          msg(
            "This environment runs an older version of T3 Code that does not support encrypted provider account export or import.",
          ),
        ),
    fallbackMessage: resolve(
      msg(
        "Sign in directly on this environment or update it to a version with provider account portability.",
      ),
    ),
    fallbackAlternatives: [
      {
        kind: "sign_in",
        label: resolve(msg("Sign in on this environment")),
        description: resolve(
          msg("Configure or authenticate the provider account directly on the target machine."),
        ),
      },
    ],
  };
}

export function assessLinkedAccountsCompatibility(
  peerMethods: PeerMethodSurface,
  resolve: M = mSource,
): PeerCompatibilityAssessment {
  const missingMethods = findMissingMethods(peerMethods, CORE_LINKED_ACCOUNT_METHODS);
  if (missingMethods.length === 0) {
    return {
      supported: true,
      missingMethods: [],
      unavailableReason: null,
      fallbackMessage: null,
      fallbackAlternatives: [],
    };
  }
  return {
    supported: false,
    missingMethods,
    unavailableReason: resolve(
      msg(
        "This environment runs an older version of T3 Code that does not support linked provider accounts.",
      ),
    ),
    fallbackMessage: resolve(
      msg(
        "Use a local independent account on this environment or update it to link host accounts.",
      ),
    ),
    fallbackAlternatives: [
      {
        kind: "sign_in",
        label: resolve(msg("Sign in locally")),
        description: resolve(
          msg("Create an independent provider account directly on this environment."),
        ),
      },
      {
        kind: "config_only_import",
        label: resolve(msg("Import settings only")),
        description: resolve(
          msg("Copy non-secret provider configuration manually without linking host credentials."),
        ),
      },
    ],
  };
}

export interface PeerPortabilitySupportSummary {
  readonly portability: PeerCompatibilityAssessment;
  readonly linkedAccounts: PeerCompatibilityAssessment;
  readonly singleOwnerHandoffSupported: boolean;
  readonly localHostAuthSupported: boolean;
}

export function assessPeerPortabilitySupport(
  peerMethods: PeerMethodSurface,
  resolve: M = mSource,
): PeerPortabilitySupportSummary {
  return {
    portability: assessProviderPortabilityCompatibility(peerMethods, resolve),
    linkedAccounts: assessLinkedAccountsCompatibility(peerMethods, resolve),
    singleOwnerHandoffSupported: supportsSingleOwnerHandoff(peerMethods),
    localHostAuthSupported: supportsLocalHostAuth(peerMethods),
  };
}

// ── Guarded Command Descriptors, Scope Guards & Secret Hygiene ──

export interface PortabilityCommandDescriptor<
  TMethod extends PortabilityRpcMethod = PortabilityRpcMethod,
> {
  readonly method: TMethod;
  readonly label: string;
  readonly operationKind: "query" | "mutation";
  readonly capabilityGroup: PortabilityCapabilityGroup;
  readonly isSecretBearing: boolean;
  readonly requiresInteractiveUser: boolean;
  readonly persistableResult: boolean;
  readonly requiredScopes: (input?: unknown) => readonly AuthEnvironmentScope[];
  readonly redactTelemetry: (input?: unknown) => Readonly<Record<string, unknown>>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function summarizeInputForTelemetry(
  method: PortabilityRpcMethod,
  input: unknown,
): Readonly<Record<string, unknown>> {
  if (!isPlainRecord(input)) return { method };
  const summary: Record<string, unknown> = { method };
  if (typeof input.operationId === "string") summary.operationId = input.operationId;
  if (typeof input.reviewId === "string") summary.reviewId = input.reviewId;
  if (typeof input.transferId === "string") summary.transferId = input.transferId;
  if (typeof input.grantId === "string") summary.grantId = input.grantId;
  if (typeof input.selectedMode === "string") summary.selectedMode = input.selectedMode;
  if (typeof input.decision === "string") summary.decision = input.decision;
  if (typeof input.offline === "boolean") summary.offline = input.offline;
  if (typeof input.approved === "boolean") summary.approved = input.approved;
  if (Array.isArray(input.selections)) {
    summary.selectionCount = input.selections.length;
    summary.includesCredentials = input.selections.some(
      (item) => isPlainRecord(item) && item.includeCredential === true,
    );
    summary.includesSecretReferences = input.selections.some(
      (item) => isPlainRecord(item) && item.includeSecretReferences === true,
    );
  }
  if (Array.isArray(input.decisions)) {
    summary.decisionCount = input.decisions.length;
  }
  if (typeof input.archiveBytesBase64 === "string") {
    summary.hasArchiveBytes = input.archiveBytesBase64.length > 0;
  }
  if (input.password !== undefined) {
    summary.hasPassword = true;
  }
  return summary;
}

function buildPortabilityCommandDescriptor<TMethod extends PortabilityRpcMethod>(
  method: TMethod,
  options: {
    readonly label: string;
    readonly operationKind: "query" | "mutation";
    readonly capabilityGroup: PortabilityCapabilityGroup;
    readonly isSecretBearing?: boolean;
    readonly requiresInteractiveUser: boolean;
    readonly persistableResult?: boolean;
  },
): PortabilityCommandDescriptor<TMethod> {
  return {
    method,
    label: options.label,
    operationKind: options.operationKind,
    capabilityGroup: options.capabilityGroup,
    isSecretBearing: options.isSecretBearing ?? false,
    requiresInteractiveUser: options.requiresInteractiveUser,
    persistableResult: options.persistableResult ?? false,
    requiredScopes: (input?: unknown) => clientRpcRequiredScopes(method, input),
    redactTelemetry: (input?: unknown) => summarizeInputForTelemetry(method, input),
  };
}

export const PORTABILITY_COMMAND_DESCRIPTORS: {
  readonly [K in PortabilityRpcMethod]: PortabilityCommandDescriptor<K>;
} = {
  [PROVIDER_PORTABILITY_WS_METHODS.listEligibility]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
    {
      label: "environment-data:provider-portability:list-eligibility",
      operationKind: "query",
      capabilityGroup: "portability",
      requiresInteractiveUser: false,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.exportArchive]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
    {
      label: "environment-data:provider-portability:export-archive",
      operationKind: "mutation",
      capabilityGroup: "portability",
      isSecretBearing: true,
      requiresInteractiveUser: true,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.inspectArchive]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
    {
      label: "environment-data:provider-portability:inspect-archive",
      operationKind: "mutation",
      capabilityGroup: "portability",
      isSecretBearing: true,
      requiresInteractiveUser: true,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.cancelReview]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.cancelReview,
    {
      label: "environment-data:provider-portability:cancel-review",
      operationKind: "mutation",
      capabilityGroup: "portability",
      requiresInteractiveUser: true,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.commitImport]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.commitImport,
    {
      label: "environment-data:provider-portability:commit-import",
      operationKind: "mutation",
      capabilityGroup: "portability",
      requiresInteractiveUser: true,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
    {
      label: "environment-data:provider-portability:prepare-handoff",
      operationKind: "mutation",
      capabilityGroup: "handoff",
      requiresInteractiveUser: false,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
    {
      label: "environment-data:provider-portability:confirm-handoff",
      operationKind: "mutation",
      capabilityGroup: "handoff",
      requiresInteractiveUser: true,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts,
    {
      label: "environment-data:linked-accounts:list",
      operationKind: "query",
      capabilityGroup: "linked_accounts",
      requiresInteractiveUser: false,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
    {
      label: "environment-data:linked-accounts:request-grant",
      operationKind: "mutation",
      capabilityGroup: "linked_accounts",
      requiresInteractiveUser: false,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
    {
      label: "environment-data:linked-accounts:decide-grant",
      operationKind: "mutation",
      capabilityGroup: "linked_accounts",
      requiresInteractiveUser: true,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant,
    {
      label: "environment-data:linked-accounts:revoke-grant",
      operationKind: "mutation",
      capabilityGroup: "linked_accounts",
      requiresInteractiveUser: true,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
    {
      label: "environment-data:linked-accounts:unlink",
      operationKind: "mutation",
      capabilityGroup: "linked_accounts",
      requiresInteractiveUser: true,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
    {
      label: "environment-data:linked-accounts:disclose-execution-location",
      operationKind: "query",
      capabilityGroup: "linked_accounts",
      requiresInteractiveUser: false,
    },
  ),
  [PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun]: buildPortabilityCommandDescriptor(
    PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
    {
      label: "environment-data:linked-accounts:authorize-local-model-run",
      operationKind: "mutation",
      capabilityGroup: "local_host_auth",
      requiresInteractiveUser: false,
    },
  ),
};

export function portabilityCommandRequiredScopes(
  method: PortabilityRpcMethod,
  input?: unknown,
): readonly AuthEnvironmentScope[] {
  return clientRpcRequiredScopes(method, input);
}

export function hasPortabilityScopes(
  session: SessionGrantInput | null | undefined,
  method: PortabilityRpcMethod,
  input?: unknown,
): boolean {
  if (!session) return false;
  return portabilityCommandRequiredScopes(method, input).every((scope) =>
    sessionGrantsScope(session, scope),
  );
}

export type PortabilityCommandGuardResult =
  | {
      readonly allowed: true;
      readonly method: PortabilityRpcMethod;
      readonly requiredScopes: readonly AuthEnvironmentScope[];
      readonly telemetryMeta: Readonly<Record<string, unknown>>;
    }
  | {
      readonly allowed: false;
      readonly method: PortabilityRpcMethod;
      readonly reason: "unsupported_peer" | "missing_scope" | "interactive_required";
      readonly requiredScopes: readonly AuthEnvironmentScope[];
      readonly missingScopes: readonly AuthEnvironmentScope[];
      readonly unavailableReason: string;
      readonly fallbackAlternatives: ReadonlyArray<PortabilityFallbackAlternative>;
      readonly telemetryMeta: Readonly<Record<string, unknown>>;
    };

function peerCompatibilityForGroup(
  group: PortabilityCapabilityGroup,
  peerMethods: PeerMethodSurface,
  resolve: M,
): PeerCompatibilityAssessment {
  switch (group) {
    case "portability":
      return assessProviderPortabilityCompatibility(peerMethods, resolve);
    case "handoff": {
      if (supportsSingleOwnerHandoff(peerMethods)) {
        return {
          supported: true,
          missingMethods: [],
          unavailableReason: null,
          fallbackMessage: null,
          fallbackAlternatives: [],
        };
      }
      return {
        supported: false,
        missingMethods: findMissingMethods(peerMethods, SINGLE_OWNER_HANDOFF_METHODS),
        unavailableReason: resolve(
          msg(
            "This environment does not support single-owner account handoff. Sign in directly on the target environment instead.",
          ),
        ),
        fallbackMessage: null,
        fallbackAlternatives: [
          {
            kind: "sign_in",
            label: resolve(msg("Sign in on destination")),
          },
        ],
      };
    }
    case "linked_accounts":
      return assessLinkedAccountsCompatibility(peerMethods, resolve);
    case "local_host_auth": {
      if (supportsLocalHostAuth(peerMethods)) {
        return {
          supported: true,
          missingMethods: [],
          unavailableReason: null,
          fallbackMessage: null,
          fallbackAlternatives: [],
        };
      }
      return {
        supported: false,
        missingMethods: findMissingMethods(peerMethods, LOCAL_HOST_AUTH_METHODS),
        unavailableReason: resolve(
          msg(
            "This environment does not support local execution with host-managed authentication.",
          ),
        ),
        fallbackMessage: null,
        fallbackAlternatives: [
          {
            kind: "sign_in",
            label: resolve(msg("Sign in locally")),
          },
        ],
      };
    }
  }
}

export function evaluatePortabilityCommandGuard(
  params: {
    readonly method: PortabilityRpcMethod;
    readonly input?: unknown;
    readonly session: SessionGrantInput | null | undefined;
    readonly peerMethods?: PeerMethodSurface;
    readonly isInteractiveUser?: boolean | undefined;
  },
  resolve: M = mSource,
): PortabilityCommandGuardResult {
  const descriptor = PORTABILITY_COMMAND_DESCRIPTORS[params.method];
  const requiredScopes = descriptor.requiredScopes(params.input);
  const telemetryMeta = descriptor.redactTelemetry(params.input);

  if (params.peerMethods !== undefined) {
    const compatibility = peerCompatibilityForGroup(
      descriptor.capabilityGroup,
      params.peerMethods,
      resolve,
    );
    if (!compatibility.supported) {
      return {
        allowed: false,
        method: params.method,
        reason: "unsupported_peer",
        requiredScopes,
        missingScopes: [],
        unavailableReason:
          compatibility.unavailableReason ??
          resolve(msg("This environment does not support this portability operation.")),
        fallbackAlternatives: compatibility.fallbackAlternatives,
        telemetryMeta,
      };
    }
  }

  if (descriptor.requiresInteractiveUser && params.isInteractiveUser === false) {
    return {
      allowed: false,
      method: params.method,
      reason: "interactive_required",
      requiredScopes,
      missingScopes: [],
      unavailableReason: resolve(
        msg("This provider portability action requires direct interactive confirmation."),
      ),
      fallbackAlternatives: [],
      telemetryMeta,
    };
  }

  const missingScopes = params.session
    ? requiredScopes.filter((scope) => !sessionGrantsScope(params.session!, scope))
    : requiredScopes;
  if (missingScopes.length > 0) {
    return {
      allowed: false,
      method: params.method,
      reason: "missing_scope",
      requiredScopes,
      missingScopes,
      unavailableReason: resolve(
        msg("This connection does not have permission for this provider portability action."),
      ),
      fallbackAlternatives: [],
      telemetryMeta,
    };
  }

  return {
    allowed: true,
    method: params.method,
    requiredScopes,
    telemetryMeta,
  };
}

export type PortabilityCommandInvoke = <A, E>(
  method: PortabilityRpcMethod,
  input: unknown,
  environmentId: EnvironmentId,
) => Effect.Effect<A, E>;

function makeGuardedPortabilityCommand<R, ER, Input, A, E>(
  runtime: Atom.AtomRuntime<EnvironmentRegistry | R, ER>,
  descriptor: PortabilityCommandDescriptor,
  executeRequest: (
    input: Input,
    registry: AtomRegistry.AtomRegistry,
    environmentId: EnvironmentId,
  ) => Effect.Effect<A, E>,
  options?: {
    readonly scheduler?: AtomCommandScheduler;
    readonly concurrency?: AtomCommandConcurrency<{
      readonly environmentId: EnvironmentId;
      readonly input: Input;
    }>;
  },
) {
  const permissions = createCommandPermissions(runtime, descriptor.method);
  const command = createEnvironmentCommand(runtime, {
    label: descriptor.label,
    ...(options?.scheduler === undefined ? {} : { scheduler: options.scheduler }),
    ...(options?.concurrency === undefined ? {} : { concurrency: options.concurrency }),
    execute: (input: Input, registry, environmentId) =>
      permissions
        .authorize(registry, environmentId, input)
        .pipe(Effect.andThen(() => executeRequest(input, registry, environmentId))),
  });
  return {
    ...command,
    descriptor,
    requiredScopes: permissions.requiredScopes,
    permissionAtom: permissions.permissionAtom,
  };
}

export interface PortabilityEnvironmentCommandsTransport<E = unknown> {
  readonly listEligibility: (
    input: Record<string, never>,
    environmentId: EnvironmentId,
  ) => Effect.Effect<PortabilityEligibilityListResult, E>;
  readonly exportArchive: (
    input: PortabilityExportSecretRequest,
    environmentId: EnvironmentId,
  ) => Effect.Effect<unknown, E>;
  readonly inspectArchive: (
    input: { readonly archiveBytesBase64: string; readonly password: Redacted.Redacted<string> },
    environmentId: EnvironmentId,
  ) => Effect.Effect<PortabilityInspectionReview, E>;
  readonly cancelReview: (
    input: PortabilityCancelReviewInput,
    environmentId: EnvironmentId,
  ) => Effect.Effect<unknown, E>;
  readonly commitImport: (
    input: PortabilityCommitInput,
    environmentId: EnvironmentId,
  ) => Effect.Effect<PortabilityCommitResult, E>;
  readonly prepareHandoff: (
    input: PortabilityHandoffPrepareInput,
    environmentId: EnvironmentId,
  ) => Effect.Effect<PortabilityHandoffReview, E>;
  readonly confirmHandoff: (
    input: PortabilityHandoffConfirmInput,
    environmentId: EnvironmentId,
  ) => Effect.Effect<PortabilityHandoffOutcome, E>;
  readonly listLinkedAccounts: (
    input: Record<string, never>,
    environmentId: EnvironmentId,
  ) => Effect.Effect<LinkedAccountsListResult, E>;
  readonly requestLinkedGrant: (
    input: LinkedAccountGrantRequestInput,
    environmentId: EnvironmentId,
  ) => Effect.Effect<ReadonlyArray<LinkedProviderAccountGrant>, E>;
  readonly decideLinkedGrant: (
    input: LinkedAccountGrantDecisionInput,
    environmentId: EnvironmentId,
  ) => Effect.Effect<LinkedProviderAccountGrant, E>;
  readonly revokeLinkedGrant: (
    input: LinkedAccountRevokeInput,
    environmentId: EnvironmentId,
  ) => Effect.Effect<LinkedProviderAccountGrant, E>;
  readonly unlinkLinkedAccount: (
    input: LinkedAccountUnlinkInput,
    environmentId: EnvironmentId,
  ) => Effect.Effect<LinkedAccountUnlinkResult, E>;
  readonly discloseExecutionLocation: (
    input: {
      readonly grantId: LinkedProviderAccountReference["grantId"];
      readonly selectedMode: LinkedExecutionMode;
      readonly projectId?: ProjectId;
    },
    environmentId: EnvironmentId,
  ) => Effect.Effect<LinkedExecutionLocationDisclosure, E>;
}

export type PortabilityTransportRpcTag = Exclude<
  PortabilityRpcMethod,
  typeof PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun
>;

function makePortabilityRpcTransportMethod<R, ER, E, TTag extends PortabilityTransportRpcTag>(
  runtime: Atom.AtomRuntime<EnvironmentRegistry | R, ER>,
  registry: AtomRegistry.AtomRegistry,
  tag: TTag,
  mapError: (cause: unknown, method: TTag, environmentId: EnvironmentId) => E,
) {
  const rpcCommand = createEnvironmentRpcCommand(runtime, {
    label: PORTABILITY_COMMAND_DESCRIPTORS[tag].label,
    tag,
  });
  return (
    input: EnvironmentRpcInput<TTag>,
    environmentId: EnvironmentId,
  ): Effect.Effect<EnvironmentRpcSuccess<TTag>, E> =>
    rpcCommand
      .run(registry, { environmentId, input })
      .pipe(Effect.mapError((cause) => mapError(cause, tag, environmentId)));
}

/**
 * Strongly-typed RPC transport over `WsRpcProtocolClient` for client apps.
 */
export function createPortabilityRpcTransport<R, ER, E>(
  runtime: Atom.AtomRuntime<EnvironmentRegistry | R, ER>,
  registry: AtomRegistry.AtomRegistry,
  mapError: (cause: unknown, method: PortabilityTransportRpcTag, environmentId: EnvironmentId) => E,
): PortabilityEnvironmentCommandsTransport<E> {
  return {
    listEligibility: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
      mapError,
    ),
    exportArchive: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
      mapError,
    ),
    inspectArchive: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
      mapError,
    ),
    cancelReview: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.cancelReview,
      mapError,
    ),
    commitImport: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.commitImport,
      mapError,
    ),
    prepareHandoff: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
      mapError,
    ),
    confirmHandoff: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
      mapError,
    ),
    listLinkedAccounts: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts,
      mapError,
    ),
    requestLinkedGrant: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
      mapError,
    ),
    decideLinkedGrant: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
      mapError,
    ),
    revokeLinkedGrant: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant,
      mapError,
    ),
    unlinkLinkedAccount: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
      mapError,
    ),
    discloseExecutionLocation: makePortabilityRpcTransportMethod(
      runtime,
      registry,
      PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
      mapError,
    ),
  };
}

/**
 * Shared guarded commands for all portability and linked-account mutations, enforcing
 * `clientRpcRequiredScopes` and exposing `permissionAtom` for every client surface.
 */
export function createPortabilityEnvironmentCommands<R, ER, E>(
  runtime: Atom.AtomRuntime<EnvironmentRegistry | R, ER>,
  transport: PortabilityEnvironmentCommandsTransport<E>,
  options?: { readonly scheduler?: AtomCommandScheduler },
) {
  const serialPerEnvironment = {
    mode: "serial" as const,
    key: ({ environmentId }: { readonly environmentId: EnvironmentId }) => environmentId,
  };
  return {
    listEligibility: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.listEligibility],
      (input: Record<string, never>, _registry, environmentId) =>
        transport.listEligibility(input, environmentId),
      options,
    ),
    exportArchive: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.exportArchive],
      (input: PortabilityExportSecretRequest, _registry, environmentId) =>
        transport.exportArchive(input, environmentId),
      { ...options, concurrency: serialPerEnvironment },
    ),
    inspectArchive: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.inspectArchive],
      (
        input: {
          readonly archiveBytesBase64: string;
          readonly password: Redacted.Redacted<string>;
        },
        _registry,
        environmentId,
      ) => transport.inspectArchive(input, environmentId),
      { ...options, concurrency: serialPerEnvironment },
    ),
    cancelReview: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.cancelReview],
      (input: PortabilityCancelReviewInput, _registry, environmentId) =>
        transport.cancelReview(input, environmentId),
      options,
    ),
    commitImport: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.commitImport],
      (input: PortabilityCommitInput, _registry, environmentId) =>
        transport.commitImport(input, environmentId),
      { ...options, concurrency: serialPerEnvironment },
    ),
    prepareHandoff: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff],
      (input: PortabilityHandoffPrepareInput, _registry, environmentId) =>
        transport.prepareHandoff(input, environmentId),
      { ...options, concurrency: serialPerEnvironment },
    ),
    confirmHandoff: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff],
      (input: PortabilityHandoffConfirmInput, _registry, environmentId) =>
        transport.confirmHandoff(input, environmentId),
      { ...options, concurrency: serialPerEnvironment },
    ),
    listLinkedAccounts: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts],
      (input: Record<string, never>, _registry, environmentId) =>
        transport.listLinkedAccounts(input, environmentId),
      options,
    ),
    requestLinkedGrant: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant],
      (input: LinkedAccountGrantRequestInput, _registry, environmentId) =>
        transport.requestLinkedGrant(input, environmentId),
      { ...options, concurrency: serialPerEnvironment },
    ),
    decideLinkedGrant: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant],
      (input: LinkedAccountGrantDecisionInput, _registry, environmentId) =>
        transport.decideLinkedGrant(input, environmentId),
      { ...options, concurrency: serialPerEnvironment },
    ),
    revokeLinkedGrant: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant],
      (input: LinkedAccountRevokeInput, _registry, environmentId) =>
        transport.revokeLinkedGrant(input, environmentId),
      { ...options, concurrency: serialPerEnvironment },
    ),
    unlinkLinkedAccount: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount],
      (input: LinkedAccountUnlinkInput, _registry, environmentId) =>
        transport.unlinkLinkedAccount(input, environmentId),
      { ...options, concurrency: serialPerEnvironment },
    ),
    discloseExecutionLocation: makeGuardedPortabilityCommand(
      runtime,
      PORTABILITY_COMMAND_DESCRIPTORS[PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation],
      (
        input: {
          readonly grantId: LinkedProviderAccountReference["grantId"];
          readonly selectedMode: LinkedExecutionMode;
          readonly projectId?: ProjectId;
        },
        _registry,
        environmentId,
      ) => transport.discloseExecutionLocation(input, environmentId),
      options,
    ),
  };
}

// ── Export Selection State & Reducer (Multi-Environment Keyed) ──

export type ExportAccountFieldOption =
  | "includeSettings"
  | "includeCredential"
  | "includeSecretReferences"
  | "includeFullSession"
  | "includeResolvedVaultSecrets"
  | "includeWarmUpPreference"
  | "includeLinkedHint";

export interface ExportAccountSelectionDraft {
  readonly instanceId: ProviderInstanceId;
  readonly selected: boolean;
  readonly includeSettings: boolean;
  readonly includeCredential: boolean;
  readonly includeSecretReferences: boolean;
  readonly includeFullSession: boolean;
  readonly includeResolvedVaultSecrets: boolean;
  readonly includeWarmUpPreference: boolean;
  readonly includeLinkedHint: boolean;
}

export interface EnvironmentExportSelectionState {
  readonly environmentId: EnvironmentId;
  readonly eligibilityByInstanceId: Readonly<Record<string, PortabilityAccountEligibility>>;
  readonly accountOrder: ReadonlyArray<ProviderInstanceId>;
  readonly accounts: Readonly<Record<string, ExportAccountSelectionDraft>>;
  readonly includeWarmUpPrompt: boolean;
  readonly acknowledgePasswordLossWarning: boolean;
  readonly acknowledgeRotatingSessionWarning: boolean;
  readonly passwordDraft: Redacted.Redacted<string> | null;
  readonly lastInterruptionReason: PortabilityInterruptionReason | null;
}

export type MultiEnvironmentExportState = Readonly<Record<string, EnvironmentExportSelectionState>>;

export function createEnvironmentExportSelectionState(
  environmentId: EnvironmentId,
): EnvironmentExportSelectionState {
  return {
    environmentId,
    eligibilityByInstanceId: {},
    accountOrder: [],
    accounts: {},
    includeWarmUpPrompt: false,
    acknowledgePasswordLossWarning: false,
    acknowledgeRotatingSessionWarning: false,
    passwordDraft: null,
    lastInterruptionReason: null,
  };
}

function clampSelectionDraftToEligibility(
  draft: ExportAccountSelectionDraft,
  eligibility: PortabilityAccountEligibility,
): ExportAccountSelectionDraft {
  const canLinkHint = eligibility.supportedExecutionModes.length > 0;
  const canExportAnyCredential =
    eligibility.canExportCredential === true || eligibility.canExportFullSession === true;
  return {
    instanceId: eligibility.instanceId,
    selected: draft.selected,
    includeSettings: eligibility.canExportConfig && draft.includeSettings,
    includeCredential: canExportAnyCredential && draft.includeCredential,
    includeSecretReferences: eligibility.canExportSecretReference && draft.includeSecretReferences,
    includeFullSession: eligibility.canExportFullSession === true && draft.includeFullSession,
    includeResolvedVaultSecrets:
      eligibility.canResolveVaultSecrets === true && draft.includeResolvedVaultSecrets,
    includeWarmUpPreference: eligibility.canIncludeWarmUp && draft.includeWarmUpPreference,
    includeLinkedHint: canLinkHint && draft.includeLinkedHint,
  };
}

function defaultSelectionDraftForEligibility(
  eligibility: PortabilityAccountEligibility,
): ExportAccountSelectionDraft {
  return {
    instanceId: eligibility.instanceId,
    selected: false,
    includeSettings: eligibility.canExportConfig,
    includeCredential: false,
    includeSecretReferences: false,
    includeFullSession: false,
    includeResolvedVaultSecrets: false,
    includeWarmUpPreference: false,
    includeLinkedHint: false,
  };
}

export type ExportSelectionAction =
  | {
      readonly type: "hydrate_eligibility";
      readonly environmentId: EnvironmentId;
      readonly result: PortabilityEligibilityListResult;
    }
  | {
      readonly type: "toggle_account";
      readonly environmentId: EnvironmentId;
      readonly instanceId: ProviderInstanceId;
      readonly selected?: boolean;
    }
  | {
      readonly type: "set_all_accounts";
      readonly environmentId: EnvironmentId;
      readonly selected: boolean;
    }
  | {
      readonly type: "set_account_option";
      readonly environmentId: EnvironmentId;
      readonly instanceId: ProviderInstanceId;
      readonly option: ExportAccountFieldOption;
      readonly value: boolean;
    }
  | {
      readonly type: "set_include_warm_up_prompt";
      readonly environmentId: EnvironmentId;
      readonly value: boolean;
    }
  | {
      readonly type: "set_password_loss_acknowledged";
      readonly environmentId: EnvironmentId;
      readonly acknowledged: boolean;
    }
  | {
      readonly type: "set_rotating_session_acknowledged";
      readonly environmentId: EnvironmentId;
      readonly acknowledged: boolean;
    }
  | {
      readonly type: "set_password_draft";
      readonly environmentId: EnvironmentId;
      readonly password: string | null;
    }
  | {
      readonly type: "clear_password_draft";
      readonly environmentId: EnvironmentId;
    }
  | {
      readonly type: "reset_environment";
      readonly environmentId: EnvironmentId;
    };

export function exportSelectionReducer(
  state: EnvironmentExportSelectionState,
  action: ExportSelectionAction,
): EnvironmentExportSelectionState {
  if (action.environmentId !== state.environmentId) return state;

  switch (action.type) {
    case "hydrate_eligibility": {
      if (action.result.environmentId !== state.environmentId) return state;
      const eligibilityByInstanceId: Record<string, PortabilityAccountEligibility> = {};
      const accounts: Record<string, ExportAccountSelectionDraft> = {};
      const accountOrder: ProviderInstanceId[] = [];
      for (const account of action.result.accounts) {
        eligibilityByInstanceId[account.instanceId] = account;
        accountOrder.push(account.instanceId);
        const existing = state.accounts[account.instanceId];
        accounts[account.instanceId] = existing
          ? clampSelectionDraftToEligibility(existing, account)
          : defaultSelectionDraftForEligibility(account);
      }
      return {
        ...state,
        eligibilityByInstanceId,
        accountOrder,
        accounts,
        lastInterruptionReason: null,
      };
    }
    case "toggle_account": {
      const existing = state.accounts[action.instanceId];
      if (!existing) return state;
      const nextSelected = action.selected ?? !existing.selected;
      return {
        ...state,
        accounts: {
          ...state.accounts,
          [action.instanceId]: { ...existing, selected: nextSelected },
        },
      };
    }
    case "set_all_accounts": {
      const accounts: Record<string, ExportAccountSelectionDraft> = {};
      for (const [id, draft] of Object.entries(state.accounts)) {
        accounts[id] = { ...draft, selected: action.selected };
      }
      return { ...state, accounts };
    }
    case "set_account_option": {
      const existing = state.accounts[action.instanceId];
      const eligibility = state.eligibilityByInstanceId[action.instanceId];
      if (!existing || !eligibility) return state;
      const updated = clampSelectionDraftToEligibility(
        { ...existing, [action.option]: action.value },
        eligibility,
      );
      return {
        ...state,
        accounts: {
          ...state.accounts,
          [action.instanceId]: updated,
        },
      };
    }
    case "set_include_warm_up_prompt":
      return { ...state, includeWarmUpPrompt: action.value };
    case "set_password_loss_acknowledged":
      return { ...state, acknowledgePasswordLossWarning: action.acknowledged };
    case "set_rotating_session_acknowledged":
      return { ...state, acknowledgeRotatingSessionWarning: action.acknowledged };
    case "set_password_draft":
      return {
        ...state,
        passwordDraft:
          action.password === null || action.password.length === 0
            ? null
            : Redacted.make(action.password),
      };
    case "clear_password_draft":
      return { ...state, passwordDraft: null };
    case "reset_environment":
      return createEnvironmentExportSelectionState(state.environmentId);
  }
}

function multiEnvironmentExportReducer(
  state: MultiEnvironmentExportState,
  action: ExportSelectionAction,
): MultiEnvironmentExportState {
  const current =
    state[action.environmentId] ?? createEnvironmentExportSelectionState(action.environmentId);
  const next = exportSelectionReducer(current, action);
  return next === current && Object.hasOwn(state, action.environmentId)
    ? state
    : { ...state, [action.environmentId]: next };
}

export interface ExportAccountWarning {
  readonly instanceId: ProviderInstanceId;
  readonly displayName: string;
  readonly disposition: PortabilityAccountEligibility["disposition"];
  readonly reasons: ReadonlyArray<PortabilityReasonDetail>;
  readonly fallbackAlternatives: ReadonlyArray<PortabilityFallbackAlternative>;
  readonly credentialExcluded: boolean;
  readonly singleOwnerHandoffAvailable: boolean;
}

export interface ExportSelectionSummary {
  readonly environmentId: EnvironmentId;
  readonly selectedAccounts: ReadonlyArray<ExportAccountSelectionDraft>;
  readonly selectedCount: number;
  readonly includesAnyCredential: boolean;
  readonly includesAnySecretReference: boolean;
  readonly includesAnyFullSession: boolean;
  readonly includesAnyResolvedVaultSecrets: boolean;
  readonly requiresPasswordLossAcknowledgement: boolean;
  readonly passwordLossAcknowledgementSatisfied: boolean;
  readonly requiresRotatingSessionAcknowledgement: boolean;
  readonly rotatingSessionAcknowledgementSatisfied: boolean;
  readonly passwordLengthValid: boolean;
  readonly warnings: ReadonlyArray<ExportAccountWarning>;
  readonly blockingReasons: ReadonlyArray<string>;
  readonly canSubmit: boolean;
}

export function deriveExportSelectionSummary(
  state: EnvironmentExportSelectionState,
  resolve: M = mSource,
): ExportSelectionSummary {
  const selectedAccounts: ExportAccountSelectionDraft[] = [];
  const warnings: ExportAccountWarning[] = [];

  for (const instanceId of state.accountOrder) {
    const draft = state.accounts[instanceId];
    if (!draft?.selected) continue;
    selectedAccounts.push(draft);
    const eligibility = state.eligibilityByInstanceId[instanceId];
    if (!eligibility) continue;
    const credentialExcluded =
      !eligibility.canExportCredential && !eligibility.canExportFullSession;
    const singleOwnerHandoffAvailable =
      eligibility.disposition === "single_owner_handoff" ||
      eligibility.fallbackAlternatives.some((alt) => alt.kind === "single_owner_handoff");
    if (
      credentialExcluded ||
      eligibility.reasons.some((reason) => reason.severity !== "info") ||
      eligibility.hasEndpointReviewItem ||
      eligibility.hasVaultReference
    ) {
      warnings.push({
        instanceId,
        displayName: eligibility.displayName,
        disposition: eligibility.disposition,
        reasons: eligibility.reasons,
        fallbackAlternatives: eligibility.fallbackAlternatives,
        credentialExcluded,
        singleOwnerHandoffAvailable,
      });
    }
  }

  const includesAnyCredential = selectedAccounts.some((item) => item.includeCredential);
  const includesAnySecretReference = selectedAccounts.some((item) => item.includeSecretReferences);
  const includesAnyFullSession = selectedAccounts.some((item) => item.includeFullSession);
  const includesAnyResolvedVaultSecrets = selectedAccounts.some(
    (item) => item.includeResolvedVaultSecrets,
  );
  const requiresPasswordLossAcknowledgement =
    includesAnyCredential || includesAnyFullSession || includesAnyResolvedVaultSecrets;
  const passwordLossAcknowledgementSatisfied =
    !requiresPasswordLossAcknowledgement || state.acknowledgePasswordLossWarning;
  const requiresRotatingSessionAcknowledgement =
    includesAnyFullSession || includesAnyResolvedVaultSecrets;
  const rotatingSessionAcknowledgementSatisfied =
    !requiresRotatingSessionAcknowledgement || state.acknowledgeRotatingSessionWarning;
  const trimmedPasswordLength =
    state.passwordDraft === null ? 0 : Redacted.value(state.passwordDraft).trim().length;
  const passwordLengthValid =
    trimmedPasswordLength >= T3_ACCOUNTS_MIN_PASSWORD_LENGTH &&
    trimmedPasswordLength <= T3_ACCOUNTS_MAX_PASSWORD_LENGTH;

  const blockingReasons: string[] = [];
  if (selectedAccounts.length === 0) {
    blockingReasons.push(resolve(msg("Select at least one provider account to export.")));
  }
  if (requiresPasswordLossAcknowledgement && !state.acknowledgePasswordLossWarning) {
    blockingReasons.push(
      resolve(
        msg(
          "Acknowledge that lost archive passwords cannot be recovered when exporting credentials.",
        ),
      ),
    );
  }
  if (requiresRotatingSessionAcknowledgement && !state.acknowledgeRotatingSessionWarning) {
    blockingReasons.push(
      resolve(
        msg(
          "Acknowledge the live login and rotating-session warning before exporting local auth files or resolved vault secrets.",
        ),
      ),
    );
  }
  if (selectedAccounts.length > 0 && !passwordLengthValid) {
    blockingReasons.push(
      resolve(
        msg`Enter an archive password between ${{ min: T3_ACCOUNTS_MIN_PASSWORD_LENGTH }} and ${{ max: T3_ACCOUNTS_MAX_PASSWORD_LENGTH }} characters.`,
      ),
    );
  }

  return {
    environmentId: state.environmentId,
    selectedAccounts,
    selectedCount: selectedAccounts.length,
    includesAnyCredential,
    includesAnySecretReference,
    includesAnyFullSession,
    includesAnyResolvedVaultSecrets,
    requiresPasswordLossAcknowledgement,
    passwordLossAcknowledgementSatisfied,
    requiresRotatingSessionAcknowledgement,
    rotatingSessionAcknowledgementSatisfied,
    passwordLengthValid,
    warnings,
    blockingReasons,
    canSubmit: blockingReasons.length === 0,
  };
}

export type BuildExportRequestResult =
  | {
      readonly ok: true;
      readonly request: PortabilityExportRequest;
      readonly secretRequest: PortabilityExportSecretRequest;
    }
  | {
      readonly ok: false;
      readonly blockingReasons: ReadonlyArray<string>;
    };

export function buildPortabilityExportRequest(
  state: EnvironmentExportSelectionState,
  options?: { readonly operationId?: PortabilityOperationId | undefined },
  resolve: M = mSource,
): BuildExportRequestResult {
  const summary = deriveExportSelectionSummary(state, resolve);
  if (!summary.canSubmit || state.passwordDraft === null) {
    return { ok: false, blockingReasons: summary.blockingReasons };
  }
  const [first, ...rest] = summary.selectedAccounts.map(
    (item): PortabilityExportAccountSelection => ({
      instanceId: item.instanceId,
      includeSettings: item.includeSettings,
      includeCredential: item.includeCredential,
      includeSecretReferences: item.includeSecretReferences,
      includeFullSession: item.includeFullSession,
      includeResolvedVaultSecrets: item.includeResolvedVaultSecrets,
      includeWarmUpPreference: item.includeWarmUpPreference,
      includeLinkedHint: item.includeLinkedHint,
    }),
  );
  if (first === undefined) {
    return { ok: false, blockingReasons: summary.blockingReasons };
  }
  const request: PortabilityExportRequest = {
    ...(options?.operationId !== undefined ? { operationId: options.operationId } : {}),
    selections: [first, ...rest],
    includeWarmUpPrompt: state.includeWarmUpPrompt,
    acknowledgePasswordLossWarning: state.acknowledgePasswordLossWarning,
    acknowledgeRotatingSessionWarning: state.acknowledgeRotatingSessionWarning,
  };
  return {
    ok: true,
    request,
    secretRequest: {
      ...request,
      password: state.passwordDraft,
    },
  };
}

// ── Review & Conflict Resolution State & Reducer ──

export interface ImportEntryDecisionDraft {
  readonly archiveLocalId: PortabilityReviewEntry["archiveLocalId"];
  readonly resolution: PortabilityDuplicateResolution;
  readonly targetInstanceId?: ProviderInstanceId | undefined;
  readonly displayName?: string | undefined;
  readonly allowDisabledConfigOnly: boolean;
  readonly approvedEndpointOrigins: ReadonlyArray<string>;
  readonly approvedVaultReferences: ReadonlyArray<SecretReference>;
  readonly includeWarmUpPreference: boolean;
}

export interface ImportSecretDraft {
  readonly archiveBytesBase64: string;
  readonly password: Redacted.Redacted<string>;
}

export interface EnvironmentImportReviewState {
  readonly environmentId: EnvironmentId;
  readonly fileName: string | null;
  readonly archiveDigest: ArchiveDigest | null;
  readonly secretDraft: ImportSecretDraft | null;
  readonly review: PortabilityInspectionReview | null;
  readonly decisionsByLocalId: Readonly<Record<string, ImportEntryDecisionDraft>>;
  readonly warmUpOptions: PortabilityWarmUpCommitOptions;
  readonly invalidatedReason: PortabilityInterruptionReason | null;
  readonly lastCommitResult: PortabilityCommitResult | null;
}

export type MultiEnvironmentImportState = Readonly<Record<string, EnvironmentImportReviewState>>;

export const DEFAULT_WARM_UP_COMMIT_OPTIONS: PortabilityWarmUpCommitOptions = {
  mapPreferences: false,
  enableAutomation: false,
  replaceSharedPrompt: false,
};

export function createEnvironmentImportReviewState(
  environmentId: EnvironmentId,
): EnvironmentImportReviewState {
  return {
    environmentId,
    fileName: null,
    archiveDigest: null,
    secretDraft: null,
    review: null,
    decisionsByLocalId: {},
    warmUpOptions: { ...DEFAULT_WARM_UP_COMMIT_OPTIONS },
    invalidatedReason: null,
    lastCommitResult: null,
  };
}

function normalizeEndpointOrigin(origin: string): string {
  return origin.trim().replace(/\/+$/u, "").toLowerCase();
}

function sameSecretReference(left: SecretReference, right: SecretReference): boolean {
  return left.provider === right.provider && left.reference === right.reference;
}

function resolveInitialDecision(entry: PortabilityReviewEntry): ImportEntryDecisionDraft {
  // Conflicts always default to skip so existing credentials and threads are never silently overwritten.
  const resolution: PortabilityDuplicateResolution =
    entry.conflictStatus !== "none"
      ? "skip"
      : entry.allowedResolutions.includes(entry.defaultResolution)
        ? entry.defaultResolution
        : "skip";
  return {
    archiveLocalId: entry.archiveLocalId,
    resolution,
    ...(resolution === "replace" && entry.suggestedTargetInstanceId !== undefined
      ? { targetInstanceId: entry.suggestedTargetInstanceId }
      : {}),
    ...(entry.suggestedDisplayName !== undefined
      ? { displayName: entry.suggestedDisplayName }
      : { displayName: entry.displayName }),
    allowDisabledConfigOnly: false,
    approvedEndpointOrigins: entry.endpointReviewItems
      .filter((item) => item.requiresExplicitApproval === false && item.approved === true)
      .map((item) => item.endpointOrigin),
    approvedVaultReferences: entry.vaultReviewItems
      .filter((item) => item.requiresExplicitBinding === false && item.approved === true)
      .map((item) => ({ provider: item.secretProvider, reference: item.referencePath })),
    includeWarmUpPreference: false,
  };
}

export type ImportReviewAction =
  | {
      readonly type: "set_archive_draft";
      readonly environmentId: EnvironmentId;
      readonly fileName: string | null;
      readonly archiveDigest?: ArchiveDigest | null | undefined;
      readonly archiveBytesBase64?: string | null | undefined;
      readonly password?: string | null | undefined;
    }
  | {
      readonly type: "hydrate_review";
      readonly environmentId: EnvironmentId;
      readonly review: PortabilityInspectionReview;
    }
  | {
      readonly type: "set_entry_resolution";
      readonly environmentId: EnvironmentId;
      readonly archiveLocalId: PortabilityReviewEntry["archiveLocalId"];
      readonly resolution: PortabilityDuplicateResolution;
      readonly targetInstanceId?: ProviderInstanceId | undefined;
    }
  | {
      readonly type: "set_entry_display_name";
      readonly environmentId: EnvironmentId;
      readonly archiveLocalId: PortabilityReviewEntry["archiveLocalId"];
      readonly displayName: string;
    }
  | {
      readonly type: "set_entry_allow_disabled_config_only";
      readonly environmentId: EnvironmentId;
      readonly archiveLocalId: PortabilityReviewEntry["archiveLocalId"];
      readonly allowDisabledConfigOnly: boolean;
    }
  | {
      readonly type: "set_endpoint_approval";
      readonly environmentId: EnvironmentId;
      readonly archiveLocalId: PortabilityReviewEntry["archiveLocalId"];
      readonly endpointOrigin: string;
      readonly approved: boolean;
    }
  | {
      readonly type: "set_vault_approval";
      readonly environmentId: EnvironmentId;
      readonly archiveLocalId: PortabilityReviewEntry["archiveLocalId"];
      readonly reference: SecretReference;
      readonly approved: boolean;
    }
  | {
      readonly type: "set_entry_warm_up_opt_in";
      readonly environmentId: EnvironmentId;
      readonly archiveLocalId: PortabilityReviewEntry["archiveLocalId"];
      readonly includeWarmUpPreference: boolean;
    }
  | {
      readonly type: "set_warm_up_options";
      readonly environmentId: EnvironmentId;
      readonly patch: Partial<PortabilityWarmUpCommitOptions>;
    }
  | {
      readonly type: "record_commit_result";
      readonly environmentId: EnvironmentId;
      readonly result: PortabilityCommitResult;
    }
  | {
      readonly type: "mark_review_status";
      readonly environmentId: EnvironmentId;
      readonly status: PortabilityInspectionReview["status"];
    }
  | {
      readonly type: "wipe_secret_draft";
      readonly environmentId: EnvironmentId;
    }
  | {
      readonly type: "reset_environment";
      readonly environmentId: EnvironmentId;
    };

export function importReviewReducer(
  state: EnvironmentImportReviewState,
  action: ImportReviewAction,
): EnvironmentImportReviewState {
  if (action.environmentId !== state.environmentId) return state;

  switch (action.type) {
    case "set_archive_draft": {
      const clearingFile = action.fileName === null && state.fileName !== null;
      const nextDigest =
        action.archiveDigest === undefined
          ? clearingFile
            ? null
            : state.archiveDigest
          : action.archiveDigest;
      const nextBytes =
        action.archiveBytesBase64 === undefined
          ? action.fileName === null
            ? null
            : (state.secretDraft?.archiveBytesBase64 ?? null)
          : action.archiveBytesBase64;
      const bytesChanged =
        action.archiveBytesBase64 !== undefined &&
        state.secretDraft !== null &&
        action.archiveBytesBase64 !== state.secretDraft.archiveBytesBase64;
      const fileChanged =
        clearingFile ||
        bytesChanged ||
        (action.fileName !== null &&
          state.fileName !== null &&
          action.fileName !== state.fileName) ||
        (nextDigest !== null &&
          state.review !== null &&
          nextDigest !== state.review.binding.archiveDigest);
      const nextPassword =
        action.password === undefined
          ? (state.secretDraft?.password ?? null)
          : action.password === null || action.password.length === 0
            ? null
            : Redacted.make(action.password);
      return {
        ...state,
        fileName: action.fileName,
        archiveDigest: nextDigest,
        secretDraft:
          nextBytes !== null && nextBytes.length > 0 && nextPassword !== null
            ? { archiveBytesBase64: nextBytes, password: nextPassword }
            : nextBytes !== null && nextBytes.length > 0
              ? { archiveBytesBase64: nextBytes, password: Redacted.make("") }
              : null,
        review:
          fileChanged && state.review !== null
            ? { ...state.review, status: "stale" }
            : state.review,
      };
    }
    case "hydrate_review": {
      if (action.review.binding.destinationEnvironmentId !== state.environmentId) {
        return state;
      }
      const decisionsByLocalId: Record<string, ImportEntryDecisionDraft> = {};
      for (const entry of action.review.entries) {
        decisionsByLocalId[entry.archiveLocalId] = resolveInitialDecision(entry);
      }
      return {
        ...state,
        archiveDigest: action.review.binding.archiveDigest,
        review: action.review,
        decisionsByLocalId,
        warmUpOptions: {
          mapPreferences: false,
          enableAutomation: action.review.warmUp?.enableAutomationDefault ?? false,
          replaceSharedPrompt: action.review.warmUp?.replaceSharedPromptDefault ?? false,
        },
        invalidatedReason: null,
        lastCommitResult: null,
      };
    }
    case "set_entry_resolution": {
      const entry = state.review?.entries.find(
        (item) => item.archiveLocalId === action.archiveLocalId,
      );
      const existing = state.decisionsByLocalId[action.archiveLocalId];
      if (!entry || !existing) return state;
      // Disallowed resolutions (such as blocked replace on conflicting identities) cannot be selected.
      if (!entry.allowedResolutions.includes(action.resolution)) return state;
      const targetInstanceId =
        action.resolution === "replace"
          ? (action.targetInstanceId ??
            existing.targetInstanceId ??
            entry.suggestedTargetInstanceId)
          : undefined;
      return {
        ...state,
        decisionsByLocalId: {
          ...state.decisionsByLocalId,
          [action.archiveLocalId]: {
            ...existing,
            resolution: action.resolution,
            ...(targetInstanceId !== undefined
              ? { targetInstanceId }
              : { targetInstanceId: undefined }),
          },
        },
      };
    }
    case "set_entry_display_name": {
      const existing = state.decisionsByLocalId[action.archiveLocalId];
      if (!existing) return state;
      return {
        ...state,
        decisionsByLocalId: {
          ...state.decisionsByLocalId,
          [action.archiveLocalId]: {
            ...existing,
            displayName: action.displayName,
          },
        },
      };
    }
    case "set_entry_allow_disabled_config_only": {
      const existing = state.decisionsByLocalId[action.archiveLocalId];
      if (!existing) return state;
      return {
        ...state,
        decisionsByLocalId: {
          ...state.decisionsByLocalId,
          [action.archiveLocalId]: {
            ...existing,
            allowDisabledConfigOnly: action.allowDisabledConfigOnly,
          },
        },
      };
    }
    case "set_endpoint_approval": {
      const existing = state.decisionsByLocalId[action.archiveLocalId];
      if (!existing) return state;
      const normalized = normalizeEndpointOrigin(action.endpointOrigin);
      const without = existing.approvedEndpointOrigins.filter(
        (origin) => normalizeEndpointOrigin(origin) !== normalized,
      );
      const approvedEndpointOrigins = action.approved
        ? [...without, action.endpointOrigin]
        : without;
      return {
        ...state,
        decisionsByLocalId: {
          ...state.decisionsByLocalId,
          [action.archiveLocalId]: {
            ...existing,
            approvedEndpointOrigins,
          },
        },
      };
    }
    case "set_vault_approval": {
      const existing = state.decisionsByLocalId[action.archiveLocalId];
      if (!existing) return state;
      const without = existing.approvedVaultReferences.filter(
        (ref) => !sameSecretReference(ref, action.reference),
      );
      const approvedVaultReferences = action.approved ? [...without, action.reference] : without;
      return {
        ...state,
        decisionsByLocalId: {
          ...state.decisionsByLocalId,
          [action.archiveLocalId]: {
            ...existing,
            approvedVaultReferences,
          },
        },
      };
    }
    case "set_entry_warm_up_opt_in": {
      const entry = state.review?.entries.find(
        (item) => item.archiveLocalId === action.archiveLocalId,
      );
      const existing = state.decisionsByLocalId[action.archiveLocalId];
      if (!entry || !existing || !entry.hasWarmUpPreference) return state;
      return {
        ...state,
        decisionsByLocalId: {
          ...state.decisionsByLocalId,
          [action.archiveLocalId]: {
            ...existing,
            includeWarmUpPreference: action.includeWarmUpPreference,
          },
        },
      };
    }
    case "set_warm_up_options":
      return {
        ...state,
        warmUpOptions: { ...state.warmUpOptions, ...action.patch },
      };
    case "record_commit_result":
      return {
        ...state,
        lastCommitResult: action.result,
        secretDraft: null,
        review: state.review === null ? null : { ...state.review, status: "committed" },
      };
    case "mark_review_status":
      return state.review === null
        ? state
        : {
            ...state,
            review: { ...state.review, status: action.status },
          };
    case "wipe_secret_draft":
      return { ...state, secretDraft: null };
    case "reset_environment":
      return createEnvironmentImportReviewState(state.environmentId);
  }
}

function multiEnvironmentImportReducer(
  state: MultiEnvironmentImportState,
  action: ImportReviewAction,
): MultiEnvironmentImportState {
  const current =
    state[action.environmentId] ?? createEnvironmentImportReviewState(action.environmentId);
  const next = importReviewReducer(current, action);
  return next === current && Object.hasOwn(state, action.environmentId)
    ? state
    : { ...state, [action.environmentId]: next };
}

export interface ReviewFreshnessCheckContext {
  readonly nowMs?: number | undefined;
  readonly currentEnvironmentId?: EnvironmentId | undefined;
  readonly currentArchiveDigest?: ArchiveDigest | undefined;
  readonly currentInstanceRevisions?: Readonly<Record<string, number>> | undefined;
  readonly currentDestinationSettingsRevision?: number | undefined;
  readonly currentSessionId?: AuthSessionId | undefined;
}

export type ReviewValidationResult =
  | {
      readonly valid: true;
    }
  | {
      readonly valid: false;
      readonly reason:
        | "missing_review"
        | "stale_review"
        | "review_expired"
        | "review_cancelled"
        | "environment_mismatch"
        | "approval_required"
        | "invalid_decision";
      readonly message: string;
      readonly demandsFreshReview: boolean;
      readonly blockedEntryIds: ReadonlyArray<PortabilityReviewEntry["archiveLocalId"]>;
    };

export function validateReviewForCommit(
  state: EnvironmentImportReviewState,
  context: ReviewFreshnessCheckContext = {},
  resolve: M = mSource,
): ReviewValidationResult {
  const review = state.review;
  if (review === null) {
    return {
      valid: false,
      reason: "missing_review",
      message: resolve(msg("Inspect an archive before importing provider accounts.")),
      demandsFreshReview: true,
      blockedEntryIds: [],
    };
  }

  if (state.invalidatedReason === "cancelled" || review.status === "cancelled") {
    return {
      valid: false,
      reason: "review_cancelled",
      message: resolve(
        msg("This import review was cancelled. Inspect the archive again to continue."),
      ),
      demandsFreshReview: true,
      blockedEntryIds: [],
    };
  }

  const expiresAtMs = Date.parse(review.expiresAt);
  const expiredByClock =
    context.nowMs !== undefined && Number.isFinite(expiresAtMs) && context.nowMs >= expiresAtMs;
  if (state.invalidatedReason === "expired" || review.status === "expired" || expiredByClock) {
    return {
      valid: false,
      reason: "review_expired",
      message: resolve(
        msg("This import review has expired. Inspect the archive again to continue."),
      ),
      demandsFreshReview: true,
      blockedEntryIds: [],
    };
  }

  if (
    state.invalidatedReason !== null ||
    review.status === "stale" ||
    review.status === "committed"
  ) {
    return {
      valid: false,
      reason: "stale_review",
      message: resolve(
        msg(
          "This import review is no longer current. Inspect the archive again before committing.",
        ),
      ),
      demandsFreshReview: true,
      blockedEntryIds: [],
    };
  }

  if (
    review.binding.destinationEnvironmentId !== state.environmentId ||
    (context.currentEnvironmentId !== undefined &&
      context.currentEnvironmentId !== review.binding.destinationEnvironmentId)
  ) {
    return {
      valid: false,
      reason: "environment_mismatch",
      message: resolve(
        msg(
          "The target environment changed since inspection. Inspect the archive on the target environment.",
        ),
      ),
      demandsFreshReview: true,
      blockedEntryIds: [],
    };
  }

  const expectedDigest = context.currentArchiveDigest ?? state.archiveDigest;
  if (expectedDigest !== null && expectedDigest !== review.binding.archiveDigest) {
    return {
      valid: false,
      reason: "stale_review",
      message: resolve(
        msg("The selected archive file changed since inspection. Inspect the new file first."),
      ),
      demandsFreshReview: true,
      blockedEntryIds: [],
    };
  }

  if (
    context.currentSessionId !== undefined &&
    context.currentSessionId !== review.binding.sessionId
  ) {
    return {
      valid: false,
      reason: "stale_review",
      message: resolve(
        msg(
          "Your connection session changed since inspection. Inspect the archive again to continue.",
        ),
      ),
      demandsFreshReview: true,
      blockedEntryIds: [],
    };
  }

  if (context.currentInstanceRevisions !== undefined) {
    for (const [instanceId, reviewedRevision] of Object.entries(review.binding.instanceRevisions)) {
      if (context.currentInstanceRevisions[instanceId] !== reviewedRevision) {
        return {
          valid: false,
          reason: "stale_review",
          message: resolve(
            msg(
              "Provider account settings changed on the destination since inspection. Inspect the archive again.",
            ),
          ),
          demandsFreshReview: true,
          blockedEntryIds: [],
        };
      }
    }
  }

  if (
    context.currentDestinationSettingsRevision !== undefined &&
    review.binding.destinationSettingsRevision !== undefined &&
    context.currentDestinationSettingsRevision !== review.binding.destinationSettingsRevision
  ) {
    return {
      valid: false,
      reason: "stale_review",
      message: resolve(
        msg("Destination provider settings changed since inspection. Inspect the archive again."),
      ),
      demandsFreshReview: true,
      blockedEntryIds: [],
    };
  }

  const blockedApprovalIds: PortabilityReviewEntry["archiveLocalId"][] = [];
  const invalidDecisionIds: PortabilityReviewEntry["archiveLocalId"][] = [];

  for (const entry of review.entries) {
    const decision = state.decisionsByLocalId[entry.archiveLocalId];
    if (!decision) {
      invalidDecisionIds.push(entry.archiveLocalId);
      continue;
    }
    if (!entry.allowedResolutions.includes(decision.resolution)) {
      invalidDecisionIds.push(entry.archiveLocalId);
      continue;
    }
    if (decision.resolution === "skip") continue;

    if (decision.resolution === "replace" && decision.targetInstanceId === undefined) {
      invalidDecisionIds.push(entry.archiveLocalId);
      continue;
    }

    const approvedEndpoints = new Set(
      decision.approvedEndpointOrigins.map(normalizeEndpointOrigin),
    );
    const missingEndpointApproval = entry.endpointReviewItems.some(
      (item) =>
        item.requiresExplicitApproval !== false &&
        !approvedEndpoints.has(normalizeEndpointOrigin(item.endpointOrigin)),
    );
    const missingVaultApproval = entry.vaultReviewItems.some(
      (item) =>
        item.requiresExplicitBinding !== false &&
        !decision.approvedVaultReferences.some((ref) =>
          sameSecretReference(ref, {
            provider: item.secretProvider,
            reference: item.referencePath,
          }),
        ),
    );
    if (missingEndpointApproval || missingVaultApproval) {
      blockedApprovalIds.push(entry.archiveLocalId);
    }
  }

  if (invalidDecisionIds.length > 0) {
    return {
      valid: false,
      reason: "invalid_decision",
      message: resolve(msg("One or more accounts have an unsupported conflict resolution choice.")),
      demandsFreshReview: false,
      blockedEntryIds: invalidDecisionIds,
    };
  }

  if (blockedApprovalIds.length > 0) {
    return {
      valid: false,
      reason: "approval_required",
      message: resolve(
        msg(
          "Approve custom endpoints and vault secret references before importing the selected accounts.",
        ),
      ),
      demandsFreshReview: false,
      blockedEntryIds: blockedApprovalIds,
    };
  }

  return { valid: true };
}

export type BuildCommitInputResult =
  | {
      readonly ok: true;
      readonly commitInput: PortabilityCommitInput;
    }
  | ({ readonly ok: false } & Extract<ReviewValidationResult, { readonly valid: false }>);

export function buildPortabilityCommitInput(
  state: EnvironmentImportReviewState,
  options: {
    readonly operationId: PortabilityOperationId;
    readonly context?: ReviewFreshnessCheckContext | undefined;
  },
  resolve: M = mSource,
): BuildCommitInputResult {
  const validation = validateReviewForCommit(state, options.context, resolve);
  if (!validation.valid) {
    return { ok: false, ...validation };
  }
  const review = state.review!;
  const decisions = review.entries.map((entry): PortabilityCommitEntryDecision => {
    const draft = state.decisionsByLocalId[entry.archiveLocalId]!;
    const trimmedName = draft.displayName?.trim();
    return {
      archiveLocalId: entry.archiveLocalId,
      resolution: draft.resolution,
      ...(draft.resolution === "replace" && draft.targetInstanceId !== undefined
        ? { targetInstanceId: draft.targetInstanceId }
        : {}),
      ...(trimmedName !== undefined && trimmedName.length > 0 ? { displayName: trimmedName } : {}),
      allowDisabledConfigOnly: draft.allowDisabledConfigOnly,
      approvedEndpointOrigins: [...draft.approvedEndpointOrigins],
      approvedVaultReferences: [...draft.approvedVaultReferences],
      includeWarmUpPreference: draft.includeWarmUpPreference,
    };
  });

  const [first, ...rest] = decisions;
  if (first === undefined) {
    return {
      ok: false,
      valid: false,
      reason: "invalid_decision",
      message: resolve(msg("The archive contains no entries to import.")),
      demandsFreshReview: false,
      blockedEntryIds: [],
    };
  }

  const anyWarmUpEntryOptIn = decisions.some((decision) => decision.includeWarmUpPreference);
  const warmUp: PortabilityWarmUpCommitOptions = {
    mapPreferences: state.warmUpOptions.mapPreferences || anyWarmUpEntryOptIn,
    enableAutomation: state.warmUpOptions.enableAutomation,
    replaceSharedPrompt: state.warmUpOptions.replaceSharedPrompt,
  };

  const commitInput: PortabilityCommitInput = {
    operationId: options.operationId,
    reviewId: review.reviewId,
    expectedBinding: review.binding,
    decisions: [first, ...rest],
    warmUp,
  };
  assertNoForbiddenSecretFields(commitInput);
  return { ok: true, commitInput };
}

export interface UnresolvedCommitEntry {
  readonly archiveLocalId: PortabilityReviewEntry["archiveLocalId"];
  readonly driver: ProviderDriverKind;
  readonly status: PortabilityEntryOutcomeStatus;
  readonly resolution: PortabilityDuplicateResolution;
  readonly displayName?: string | undefined;
  readonly committedInstanceId?: ProviderInstanceId | undefined;
  readonly verificationStatus: PortabilityEntryOutcome["verificationStatus"];
  readonly recoveryState: PortabilityEntryOutcome["recoveryState"];
  readonly retryable: boolean;
  readonly error?: PortabilityRedactedError | undefined;
  readonly reasons: ReadonlyArray<PortabilityReasonDetail>;
  readonly fallbackAlternatives: ReadonlyArray<PortabilityFallbackAlternative>;
}

const RESOLVED_OUTCOME_STATUSES = new Set<PortabilityEntryOutcomeStatus>([
  "imported",
  "replaced",
  "skipped",
  "disabled_config_only",
]);

export function isUnresolvedCommitOutcome(outcome: PortabilityEntryOutcome): boolean {
  return (
    !RESOLVED_OUTCOME_STATUSES.has(outcome.status) ||
    outcome.recoveryState === "requires_user_action"
  );
}

/** Extracts ONLY unresolved entries from a mixed-result commit so resolved entries are never re-applied. */
export function extractUnresolvedEntries(
  commitResult: PortabilityCommitResult,
): ReadonlyArray<UnresolvedCommitEntry> {
  return commitResult.outcomes.filter(isUnresolvedCommitOutcome).map((outcome) => ({
    archiveLocalId: outcome.archiveLocalId,
    driver: outcome.driver,
    status: outcome.status,
    resolution: outcome.resolution,
    ...(outcome.displayName !== undefined ? { displayName: outcome.displayName } : {}),
    ...(outcome.committedInstanceId !== undefined
      ? { committedInstanceId: outcome.committedInstanceId }
      : {}),
    verificationStatus: outcome.verificationStatus,
    recoveryState: outcome.recoveryState,
    retryable: outcome.error?.retryable ?? outcome.status === "unverified",
    ...(outcome.error !== undefined ? { error: outcome.error } : {}),
    reasons: outcome.reasons,
    fallbackAlternatives: outcome.fallbackAlternatives,
  }));
}

export function filterDecisionsForUnresolvedEntries(
  commitResult: PortabilityCommitResult,
  decisions: ReadonlyArray<PortabilityCommitEntryDecision>,
): ReadonlyArray<PortabilityCommitEntryDecision> {
  const unresolvedIds = new Set(
    extractUnresolvedEntries(commitResult).map((entry) => entry.archiveLocalId),
  );
  return decisions.filter((decision) => unresolvedIds.has(decision.archiveLocalId));
}

export type BuildMixedRetryCommitInputResult =
  | {
      readonly ok: true;
      readonly commitInput: PortabilityCommitInput;
      readonly retriedEntryIds: ReadonlyArray<PortabilityReviewEntry["archiveLocalId"]>;
    }
  | {
      readonly ok: false;
      readonly reason:
        | "nothing_to_retry"
        | Extract<ReviewValidationResult, { readonly valid: false }>["reason"];
      readonly message: string;
      readonly demandsFreshReview: boolean;
      readonly blockedEntryIds: ReadonlyArray<PortabilityReviewEntry["archiveLocalId"]>;
    };

export function buildMixedRetryCommitInput(
  state: EnvironmentImportReviewState,
  previousCommitResult: PortabilityCommitResult,
  options: {
    readonly operationId: PortabilityOperationId;
    readonly context?: ReviewFreshnessCheckContext | undefined;
  },
  resolve: M = mSource,
): BuildMixedRetryCommitInputResult {
  const unresolvedIds = new Set(
    extractUnresolvedEntries(previousCommitResult).map((entry) => entry.archiveLocalId),
  );
  if (unresolvedIds.size === 0) {
    return {
      ok: false,
      reason: "nothing_to_retry",
      message: resolve(msg("All entries from the previous import are already resolved.")),
      demandsFreshReview: false,
      blockedEntryIds: [],
    };
  }
  const built = buildPortabilityCommitInput(state, options, resolve);
  if (!built.ok) {
    return built;
  }
  const filtered = filterDecisionsForUnresolvedEntries(
    previousCommitResult,
    built.commitInput.decisions,
  );
  const [first, ...rest] = filtered;
  if (first === undefined) {
    return {
      ok: false,
      reason: "nothing_to_retry",
      message: resolve(msg("None of the unresolved entries are present in this review.")),
      demandsFreshReview: false,
      blockedEntryIds: [],
    };
  }
  return {
    ok: true,
    commitInput: {
      ...built.commitInput,
      decisions: [first, ...rest],
    },
    retriedEntryIds: filtered.map((decision) => decision.archiveLocalId),
  };
}

// ── Linked Account & Execution-Location Helpers ──

export type ProviderAccountOriginKind = "independent" | "linked";

export interface LinkedAccountStatusPresentation {
  readonly status: LinkedAccountGrantStatus;
  readonly tone: "ready" | "warning" | "error" | "muted";
  readonly badge: string;
  readonly detail: string;
  readonly isSelectable: boolean;
  readonly pendingHostRevocation: boolean;
  readonly isUnlinkedLocally: boolean;
}

export function formatLinkedAccountStatus(
  input: {
    readonly status: LinkedAccountGrantStatus;
    readonly hostLabel?: string | undefined;
    readonly statusReason?: string | undefined;
    readonly lastError?: PortabilityRedactedError | undefined;
    readonly locallyUnlinked?: boolean | undefined;
  },
  resolve: M = mSource,
): LinkedAccountStatusPresentation {
  const host = input.hostLabel ?? resolve(msg("host environment"));
  if (input.status === "pending_host_revocation" || input.locallyUnlinked === true) {
    return {
      status: input.status,
      tone: "warning",
      badge: resolve(msg("Unlinked (pending host revocation)")),
      detail: resolve(
        msg`Removed locally while ${{ host }} was offline. Revocation will sync when the host reconnects.`,
      ),
      isSelectable: false,
      pendingHostRevocation: true,
      isUnlinkedLocally: true,
    };
  }
  switch (input.status) {
    case "active":
      return {
        status: "active",
        tone: "ready",
        badge: resolve(msg`Linked from ${{ host }}`),
        detail: resolve(msg`Credentials stay on ${{ host }}.`),
        isSelectable: true,
        pendingHostRevocation: false,
        isUnlinkedLocally: false,
      };
    case "pending":
      return {
        status: "pending",
        tone: "warning",
        badge: resolve(msg("Pending host approval")),
        detail: resolve(msg`Waiting for ${{ host }} to approve this linked account grant.`),
        isSelectable: false,
        pendingHostRevocation: false,
        isUnlinkedLocally: false,
      };
    case "host_offline":
      return {
        status: "host_offline",
        tone: "warning",
        badge: resolve(msg("Host offline")),
        detail: resolve(msg`${{ host }} is unreachable. Reconnect it to use this linked account.`),
        isSelectable: false,
        pendingHostRevocation: false,
        isUnlinkedLocally: false,
      };
    case "revoked":
      return {
        status: "revoked",
        tone: "error",
        badge: resolve(msg("Revoked")),
        detail:
          input.statusReason ??
          input.lastError?.message ??
          resolve(msg`Access was revoked on ${{ host }}.`),
        isSelectable: false,
        pendingHostRevocation: false,
        isUnlinkedLocally: false,
      };
    case "expired":
      return {
        status: "expired",
        tone: "warning",
        badge: resolve(msg("Expired")),
        detail: resolve(msg`Grant expired. Request renewal from ${{ host }} or sign in locally.`),
        isSelectable: false,
        pendingHostRevocation: false,
        isUnlinkedLocally: false,
      };
    case "identity_changed":
      return {
        status: "identity_changed",
        tone: "error",
        badge: resolve(msg("Identity changed")),
        detail: resolve(
          msg`The account on ${{ host }} changed since this link was granted. Re-verify before using it.`,
        ),
        isSelectable: false,
        pendingHostRevocation: false,
        isUnlinkedLocally: false,
      };
  }
}

export function formatLinkedUnlinkOutcome(
  result: LinkedAccountUnlinkResult,
  hostLabel?: string,
  resolve: M = mSource,
): LinkedAccountStatusPresentation {
  return formatLinkedAccountStatus(
    {
      status: result.status,
      hostLabel,
      locallyUnlinked: result.unlinked,
    },
    resolve,
  );
}

export interface LinkedAccountsLocalState {
  readonly environmentId: EnvironmentId;
  readonly referencesByGrantId: Readonly<Record<string, LinkedProviderAccountReference>>;
  readonly pendingHostRevocationGrantIds: ReadonlyArray<LinkedProviderAccountReference["grantId"]>;
  readonly hostOfflineEnvironmentIds: ReadonlyArray<EnvironmentId>;
}

export function createLinkedAccountsLocalState(
  environmentId: EnvironmentId,
): LinkedAccountsLocalState {
  return {
    environmentId,
    referencesByGrantId: {},
    pendingHostRevocationGrantIds: [],
    hostOfflineEnvironmentIds: [],
  };
}

export function applyOfflineLinkedAccountUnlink(
  state: LinkedAccountsLocalState,
  grantId: LinkedProviderAccountReference["grantId"],
): LinkedAccountsLocalState {
  const pendingSet = new Set(state.pendingHostRevocationGrantIds);
  pendingSet.add(grantId);
  const existing = state.referencesByGrantId[grantId];
  const referencesByGrantId =
    existing === undefined
      ? state.referencesByGrantId
      : {
          ...state.referencesByGrantId,
          [grantId]: {
            ...existing,
            status: "pending_host_revocation" as const,
          },
        };
  return {
    ...state,
    referencesByGrantId,
    pendingHostRevocationGrantIds: [...pendingSet],
  };
}

export interface ReconcileLinkedAccountsResult {
  readonly state: LinkedAccountsLocalState;
  readonly pendingRevocationsToSync: ReadonlyArray<LinkedProviderAccountReference["grantId"]>;
  readonly clearedPendingGrantIds: ReadonlyArray<LinkedProviderAccountReference["grantId"]>;
}

export function reconcileLinkedAccountsOnReconnect(
  state: LinkedAccountsLocalState,
  params: {
    readonly listed: LinkedAccountsListResult;
    readonly onlineHostIds?: ReadonlySet<EnvironmentId> | undefined;
    readonly verifiedHostEnvironmentId?: EnvironmentId | undefined;
    readonly hostIdentityMatches?: boolean | undefined;
  },
): ReconcileLinkedAccountsResult {
  if (params.listed.environmentId !== state.environmentId) {
    return {
      state,
      pendingRevocationsToSync: state.pendingHostRevocationGrantIds,
      clearedPendingGrantIds: [],
    };
  }

  const pendingSet = new Set<LinkedProviderAccountReference["grantId"]>(
    state.pendingHostRevocationGrantIds,
  );
  const seenGrantIds = new Set<string>();
  const referencesByGrantId: Record<string, LinkedProviderAccountReference> = {};
  const pendingRevocationsToSync: LinkedProviderAccountReference["grantId"][] = [];
  const clearedPendingGrantIds: LinkedProviderAccountReference["grantId"][] = [];
  const hostOfflineEnvironmentIds = new Set<EnvironmentId>();

  for (const reference of params.listed.linkedReferences) {
    seenGrantIds.add(reference.grantId);
    const isHostOnline =
      params.onlineHostIds === undefined
        ? true
        : params.onlineHostIds.has(reference.hostEnvironmentId);
    if (!isHostOnline) {
      hostOfflineEnvironmentIds.add(reference.hostEnvironmentId);
    }

    if (pendingSet.has(reference.grantId)) {
      if (reference.status === "revoked" || reference.status === "expired") {
        pendingSet.delete(reference.grantId);
        clearedPendingGrantIds.push(reference.grantId);
        referencesByGrantId[reference.grantId] = reference;
      } else {
        // Keep local revocation enforced even if the host still reports active until sync completes.
        if (isHostOnline) {
          pendingRevocationsToSync.push(reference.grantId);
        }
        referencesByGrantId[reference.grantId] = {
          ...reference,
          status: "pending_host_revocation",
        };
      }
      continue;
    }

    const identityMismatched =
      params.verifiedHostEnvironmentId !== undefined &&
      params.verifiedHostEnvironmentId === reference.hostEnvironmentId &&
      params.hostIdentityMatches === false;
    if (identityMismatched) {
      referencesByGrantId[reference.grantId] = {
        ...reference,
        status: "identity_changed",
      };
      continue;
    }

    if (!isHostOnline && reference.status === "active") {
      referencesByGrantId[reference.grantId] = {
        ...reference,
        status: "host_offline",
      };
      continue;
    }

    referencesByGrantId[reference.grantId] = reference;
  }

  for (const pendingId of pendingSet) {
    if (!seenGrantIds.has(pendingId)) {
      pendingSet.delete(pendingId);
      clearedPendingGrantIds.push(pendingId);
    }
  }

  return {
    state: {
      environmentId: state.environmentId,
      referencesByGrantId,
      pendingHostRevocationGrantIds: [...pendingSet],
      hostOfflineEnvironmentIds: [...hostOfflineEnvironmentIds],
    },
    pendingRevocationsToSync,
    clearedPendingGrantIds,
  };
}

export interface FormattedProviderAccountEntry {
  readonly kind: ProviderAccountOriginKind;
  readonly instanceId: ProviderInstanceId;
  readonly driver: ProviderDriverKind;
  readonly displayName: string;
  readonly badgeLabel: string;
  readonly subtitle: string;
  readonly isSelectableInPicker: boolean;
  readonly canEditLocalCredentials: boolean;
  readonly canExport: boolean;
  readonly credentialsRemainOnHost: boolean;
  readonly hostEnvironmentId?: EnvironmentId | undefined;
  readonly hostLabel?: string | undefined;
  readonly grantId?: LinkedProviderAccountReference["grantId"] | undefined;
  readonly allowedExecutionModes: ReadonlyArray<LinkedExecutionMode>;
  readonly preferredExecutionMode?: LinkedExecutionMode | undefined;
  readonly linkedStatus?: LinkedAccountStatusPresentation | undefined;
}

export function formatIndependentAccountForPicker(
  provider: Pick<
    ServerProvider,
    "instanceId" | "driver" | "displayName" | "enabled" | "installed" | "auth"
  >,
  options?: { readonly environmentLabel?: string | undefined },
  resolve: M = mSource,
): FormattedProviderAccountEntry {
  const displayName = resolveProviderInstanceDisplayName(provider);
  const env = options?.environmentLabel;
  return {
    kind: "independent",
    instanceId: provider.instanceId,
    driver: provider.driver,
    displayName,
    badgeLabel: resolve(msg("Independent")),
    subtitle: env ? resolve(msg`Stored on ${{ env }}`) : resolve(msg("Stored on this environment")),
    isSelectableInPicker: provider.enabled && provider.installed,
    canEditLocalCredentials: true,
    canExport: true,
    credentialsRemainOnHost: false,
    allowedExecutionModes: [],
  };
}

export function formatLinkedAccountForPicker(
  reference: LinkedProviderAccountReference,
  options?: { readonly hostOnline?: boolean | undefined },
  resolve: M = mSource,
): FormattedProviderAccountEntry {
  const effectiveStatus: LinkedAccountGrantStatus =
    reference.status === "active" && options?.hostOnline === false
      ? "host_offline"
      : reference.status;
  const linkedStatus = formatLinkedAccountStatus(
    {
      status: effectiveStatus,
      hostLabel: reference.hostLabel,
      lastError: reference.lastError,
    },
    resolve,
  );
  const host = reference.hostLabel ?? String(reference.hostEnvironmentId);
  return {
    kind: "linked",
    instanceId: reference.consumerInstanceId,
    driver: reference.driver,
    displayName: reference.displayName,
    badgeLabel: linkedStatus.badge,
    subtitle: reference.accountHint
      ? `${reference.accountHint} · ${resolve(msg`Hosted on ${{ host }}`)}`
      : resolve(msg`Hosted on ${{ host }}`),
    isSelectableInPicker: linkedStatus.isSelectable,
    canEditLocalCredentials: false,
    canExport: false,
    credentialsRemainOnHost: true,
    hostEnvironmentId: reference.hostEnvironmentId,
    hostLabel: reference.hostLabel,
    grantId: reference.grantId,
    allowedExecutionModes: reference.allowedExecutionModes,
    preferredExecutionMode: reference.preferredExecutionMode,
    linkedStatus,
  };
}

export interface ExecutionLocationSummary {
  readonly grantId: LinkedProviderAccountReference["grantId"];
  readonly selectedMode: LinkedExecutionMode;
  readonly availableModes: ReadonlyArray<LinkedExecutionMode>;
  readonly executionEnvironmentId: EnvironmentId;
  readonly executionEnvironmentLabel: string;
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostLabel: string;
  readonly checkoutLocation: "host_workspace" | "consumer_workspace";
  readonly checkoutLabel: string;
  readonly modelDataFlowSummary: string;
  readonly credentialsRemainOnHost: true;
  readonly available: boolean;
  readonly unavailableReason: string | null;
  readonly alternatives: ReadonlyArray<PortabilityFallbackAlternative>;
}

export function summarizeExecutionLocation(
  input:
    | {
        readonly disclosure: LinkedExecutionLocationDisclosure;
        readonly hostLabel?: string | undefined;
        readonly executionEnvironmentLabel?: string | undefined;
      }
    | {
        readonly reference: LinkedProviderAccountReference;
        readonly consumerEnvironmentId: EnvironmentId;
        readonly consumerLabel?: string | undefined;
        readonly selectedMode?: LinkedExecutionMode | undefined;
        readonly hostOnline?: boolean | undefined;
        readonly hostHasCheckout?: boolean | undefined;
        readonly localHostAuthSupported?: boolean | undefined;
        readonly projectId?: ProjectId | undefined;
        readonly workspacePath?: string | undefined;
      },
  resolve: M = mSource,
): ExecutionLocationSummary {
  if ("disclosure" in input) {
    const { disclosure } = input;
    const hostLabel =
      input.hostLabel ?? disclosure.hostLabel ?? String(disclosure.hostEnvironmentId);
    const executionEnvironmentLabel =
      input.executionEnvironmentLabel ??
      disclosure.executionEnvironmentLabel ??
      String(disclosure.executionEnvironmentId);
    return {
      grantId: disclosure.grantId,
      selectedMode: disclosure.selectedMode,
      availableModes: disclosure.availableModes,
      executionEnvironmentId: disclosure.executionEnvironmentId,
      executionEnvironmentLabel,
      hostEnvironmentId: disclosure.hostEnvironmentId,
      hostLabel,
      checkoutLocation: disclosure.checkoutLocation,
      checkoutLabel:
        disclosure.checkoutLocation === "host_workspace"
          ? resolve(msg`Checkout on ${{ hostLabel }}`)
          : resolve(msg`Checkout on ${{ executionEnvironmentLabel }}`),
      modelDataFlowSummary: disclosure.modelExchangeFlowDescription,
      credentialsRemainOnHost: true,
      available: disclosure.unavailableReason === undefined,
      unavailableReason: disclosure.unavailableReason ?? null,
      alternatives: disclosure.alternatives,
    };
  }

  const { reference } = input;
  const hostLabel = reference.hostLabel ?? String(reference.hostEnvironmentId);
  const consumerLabel = input.consumerLabel ?? String(input.consumerEnvironmentId);
  const selectedMode: LinkedExecutionMode =
    input.selectedMode ??
    reference.preferredExecutionMode ??
    reference.allowedExecutionModes[0] ??
    "host";
  const isHostMode = selectedMode === "host";
  const executionEnvironmentId = isHostMode
    ? reference.hostEnvironmentId
    : input.consumerEnvironmentId;
  const executionEnvironmentLabel = isHostMode ? hostLabel : consumerLabel;
  const checkoutLocation = isHostMode ? "host_workspace" : "consumer_workspace";

  let unavailableReason: string | null = null;
  const alternatives: PortabilityFallbackAlternative[] = [];

  if (reference.status !== "active") {
    unavailableReason = formatLinkedAccountStatus(
      { status: reference.status, hostLabel, lastError: reference.lastError },
      resolve,
    ).detail;
  } else if (input.hostOnline === false) {
    unavailableReason = resolve(
      msg`${{ hostLabel }} is offline. Linked execution requires an active connection to the host.`,
    );
  } else if (!reference.allowedExecutionModes.includes(selectedMode)) {
    unavailableReason = resolve(
      msg`${{ mode: selectedMode }} execution is not permitted by this linked account grant.`,
    );
  } else if (isHostMode && input.hostHasCheckout === false) {
    unavailableReason = resolve(msg`No matching project checkout was found on ${{ hostLabel }}.`);
    if (reference.allowedExecutionModes.includes("local_host_auth")) {
      alternatives.push({
        kind: "link_account",
        label: resolve(msg("Use local workspace with host auth")),
        supportedExecutionModes: ["local_host_auth"],
      });
    }
  } else if (!isHostMode && input.localHostAuthSupported === false) {
    unavailableReason = resolve(
      msg`Local execution with host-managed auth is not supported for this provider on ${{ consumerLabel }}.`,
    );
    if (reference.allowedExecutionModes.includes("host")) {
      alternatives.push({
        kind: "link_account",
        label: resolve(msg`Run on ${{ hostLabel }}`),
        supportedExecutionModes: ["host"],
      });
    }
  }

  if (unavailableReason !== null) {
    alternatives.push({
      kind: "sign_in",
      label: resolve(msg("Sign in locally")),
      description: resolve(msg("Configure an independent account directly on this environment.")),
    });
  }

  const modelDataFlowSummary = isHostMode
    ? resolve(
        msg`Files, tools, and model requests run on ${{ hostLabel }} using its hosted credentials.`,
      )
    : resolve(
        msg`Files and tools run locally on ${{ consumerLabel }}, while model requests authenticate through ${{ hostLabel }} without copying credentials.`,
      );

  return {
    grantId: reference.grantId,
    selectedMode,
    availableModes: reference.allowedExecutionModes,
    executionEnvironmentId,
    executionEnvironmentLabel,
    hostEnvironmentId: reference.hostEnvironmentId,
    hostLabel,
    checkoutLocation,
    checkoutLabel: isHostMode
      ? resolve(msg`Checkout on ${{ hostLabel }}`)
      : resolve(msg`Checkout on ${{ consumerLabel }}`),
    modelDataFlowSummary,
    credentialsRemainOnHost: true,
    available: unavailableReason === null,
    unavailableReason,
    alternatives,
  };
}

// ── Single-Owner Handoff State Helper ──

export type PortabilityHandoffPhase =
  | "idle"
  | "preparing"
  | "reviewing"
  | "confirming"
  | "completed"
  | "cancelled"
  | "failed"
  | "expired";

export interface EnvironmentHandoffState {
  readonly environmentId: EnvironmentId;
  readonly phase: PortabilityHandoffPhase;
  readonly prepareInput: PortabilityHandoffPrepareInput | null;
  readonly review: PortabilityHandoffReview | null;
  readonly acceptedSourceImpact: boolean;
  readonly outcome: PortabilityHandoffOutcome | null;
  readonly error: PortabilityRedactedError | null;
}

export type MultiEnvironmentHandoffState = Readonly<Record<string, EnvironmentHandoffState>>;

export function createEnvironmentHandoffState(
  environmentId: EnvironmentId,
): EnvironmentHandoffState {
  return {
    environmentId,
    phase: "idle",
    prepareInput: null,
    review: null,
    acceptedSourceImpact: false,
    outcome: null,
    error: null,
  };
}

export type HandoffAction =
  | {
      readonly type: "start_prepare";
      readonly environmentId: EnvironmentId;
      readonly input: PortabilityHandoffPrepareInput;
    }
  | {
      readonly type: "hydrate_handoff_review";
      readonly environmentId: EnvironmentId;
      readonly review: PortabilityHandoffReview;
    }
  | {
      readonly type: "set_accepted_source_impact";
      readonly environmentId: EnvironmentId;
      readonly accepted: boolean;
    }
  | {
      readonly type: "mark_confirming";
      readonly environmentId: EnvironmentId;
    }
  | {
      readonly type: "record_handoff_outcome";
      readonly environmentId: EnvironmentId;
      readonly outcome: PortabilityHandoffOutcome;
    }
  | {
      readonly type: "fail_handoff";
      readonly environmentId: EnvironmentId;
      readonly error: PortabilityRedactedError;
    }
  | {
      readonly type: "reset_environment";
      readonly environmentId: EnvironmentId;
    };

export function handoffReducer(
  state: EnvironmentHandoffState,
  action: HandoffAction,
): EnvironmentHandoffState {
  if (action.environmentId !== state.environmentId) return state;

  switch (action.type) {
    case "start_prepare":
      return {
        environmentId: state.environmentId,
        phase: "preparing",
        prepareInput: action.input,
        review: null,
        acceptedSourceImpact: false,
        outcome: null,
        error: null,
      };
    case "hydrate_handoff_review":
      return {
        ...state,
        phase: "reviewing",
        review: action.review,
        acceptedSourceImpact: false,
        outcome: null,
        error: null,
      };
    case "set_accepted_source_impact":
      if (state.phase !== "reviewing" || state.review === null) return state;
      return { ...state, acceptedSourceImpact: action.accepted };
    case "mark_confirming":
      if (state.phase !== "reviewing" || state.review === null) return state;
      return { ...state, phase: "confirming" };
    case "record_handoff_outcome": {
      const phase: PortabilityHandoffPhase =
        action.outcome.status === "transferred"
          ? "completed"
          : action.outcome.status === "cancelled"
            ? "cancelled"
            : action.outcome.status === "expired"
              ? "expired"
              : "failed";
      return {
        ...state,
        phase,
        outcome: action.outcome,
        error: action.outcome.error ?? null,
        acceptedSourceImpact: false,
      };
    }
    case "fail_handoff":
      return {
        ...state,
        phase: "failed",
        error: action.error,
        acceptedSourceImpact: false,
      };
    case "reset_environment":
      return createEnvironmentHandoffState(state.environmentId);
  }
}

export function canConfirmHandoff(state: EnvironmentHandoffState, nowMs?: number): boolean {
  if (state.phase !== "reviewing" || state.review === null || !state.acceptedSourceImpact) {
    return false;
  }
  const expiresAtMs = Date.parse(state.review.expiresAt);
  if (nowMs !== undefined && Number.isFinite(expiresAtMs) && nowMs >= expiresAtMs) {
    return false;
  }
  return true;
}

export type BuildHandoffConfirmResult =
  | {
      readonly ok: true;
      readonly input: PortabilityHandoffConfirmInput;
    }
  | {
      readonly ok: false;
      readonly reason: "not_ready" | "impact_not_accepted" | "expired";
      readonly message: string;
    };

export function buildHandoffConfirmInput(
  state: EnvironmentHandoffState,
  decision: "confirm" | "cancel",
  nowMs?: number,
  resolve: M = mSource,
): BuildHandoffConfirmResult {
  if (state.review === null || (state.phase !== "reviewing" && state.phase !== "confirming")) {
    return {
      ok: false,
      reason: "not_ready",
      message: resolve(msg("Prepare and review the single-owner handoff before confirming.")),
    };
  }
  const expiresAtMs = Date.parse(state.review.expiresAt);
  if (nowMs !== undefined && Number.isFinite(expiresAtMs) && nowMs >= expiresAtMs) {
    return {
      ok: false,
      reason: "expired",
      message: resolve(msg("This handoff review has expired. Prepare the handoff again.")),
    };
  }
  if (decision === "confirm" && !state.acceptedSourceImpact) {
    return {
      ok: false,
      reason: "impact_not_accepted",
      message: resolve(
        msg("Confirm that you understand the source account impact before continuing."),
      ),
    };
  }
  return {
    ok: true,
    input: {
      transferId: state.review.transferId,
      confirmationDigest: state.review.confirmationDigest,
      acceptedSourceImpact: true,
      decision,
    },
  };
}

// ── Unified Multi-Environment Workflow, Recovery & Secret-Free Snapshots ──

export type PortabilityInterruptionReason =
  | "disconnected"
  | "cancelled"
  | "backgrounded"
  | "expired"
  | "environment_removed"
  | "session_changed";

export interface ProviderPortabilityWorkflowState {
  readonly exportsByEnvironment: MultiEnvironmentExportState;
  readonly importsByEnvironment: MultiEnvironmentImportState;
  readonly handoffsByEnvironment: MultiEnvironmentHandoffState;
}

export function createPortabilityWorkflowState(): ProviderPortabilityWorkflowState {
  return {
    exportsByEnvironment: {},
    importsByEnvironment: {},
    handoffsByEnvironment: {},
  };
}

function recoverExportEnvironment(
  state: EnvironmentExportSelectionState,
  reason: PortabilityInterruptionReason,
): EnvironmentExportSelectionState {
  return {
    ...state,
    passwordDraft: null,
    acknowledgePasswordLossWarning: false,
    lastInterruptionReason: reason,
  };
}

function recoverImportEnvironment(
  state: EnvironmentImportReviewState,
  reason: PortabilityInterruptionReason,
): EnvironmentImportReviewState {
  const nextReviewStatus: PortabilityInspectionReview["status"] | null =
    state.review === null
      ? null
      : state.review.status === "committed"
        ? "committed"
        : reason === "cancelled"
          ? "cancelled"
          : reason === "expired"
            ? "expired"
            : "stale";
  return {
    ...state,
    secretDraft: null,
    invalidatedReason: reason,
    review:
      state.review === null || nextReviewStatus === null
        ? null
        : { ...state.review, status: nextReviewStatus },
  };
}

function recoverHandoffEnvironment(
  state: EnvironmentHandoffState,
  reason: PortabilityInterruptionReason,
): EnvironmentHandoffState {
  if (state.phase === "idle" || state.phase === "completed") {
    return state;
  }
  const nextPhase: PortabilityHandoffPhase =
    reason === "cancelled" ? "cancelled" : reason === "expired" ? "expired" : "idle";
  return {
    ...state,
    phase: nextPhase,
    review: nextPhase === "idle" ? null : state.review,
    acceptedSourceImpact: false,
  };
}

/**
 * Safe recovery transition when disconnected, cancelled, expired, or backgrounded:
 * immediately wipes in-memory passwords/archive bytes and invalidates pending reviews/handoffs
 * for the targeted environment (or all environments on app backgrounding) without touching others.
 */
export function recoverInterruptedWorkflow(
  state: ProviderPortabilityWorkflowState,
  params: {
    readonly environmentId?: EnvironmentId | undefined;
    readonly reason: PortabilityInterruptionReason;
  },
): ProviderPortabilityWorkflowState {
  const { environmentId, reason } = params;

  if (environmentId !== undefined && reason === "environment_removed") {
    const { [environmentId]: _exp, ...exportsByEnvironment } = state.exportsByEnvironment;
    const { [environmentId]: _imp, ...importsByEnvironment } = state.importsByEnvironment;
    const { [environmentId]: _hnd, ...handoffsByEnvironment } = state.handoffsByEnvironment;
    return { exportsByEnvironment, importsByEnvironment, handoffsByEnvironment };
  }

  const targetIds = new Set<string>(
    environmentId !== undefined
      ? [environmentId]
      : [
          ...Object.keys(state.exportsByEnvironment),
          ...Object.keys(state.importsByEnvironment),
          ...Object.keys(state.handoffsByEnvironment),
        ],
  );

  const exportsByEnvironment: Record<string, EnvironmentExportSelectionState> = {
    ...state.exportsByEnvironment,
  };
  const importsByEnvironment: Record<string, EnvironmentImportReviewState> = {
    ...state.importsByEnvironment,
  };
  const handoffsByEnvironment: Record<string, EnvironmentHandoffState> = {
    ...state.handoffsByEnvironment,
  };

  for (const id of targetIds) {
    const exp = exportsByEnvironment[id];
    if (exp !== undefined) exportsByEnvironment[id] = recoverExportEnvironment(exp, reason);
    const imp = importsByEnvironment[id];
    if (imp !== undefined) importsByEnvironment[id] = recoverImportEnvironment(imp, reason);
    const hnd = handoffsByEnvironment[id];
    if (hnd !== undefined) handoffsByEnvironment[id] = recoverHandoffEnvironment(hnd, reason);
  }

  return { exportsByEnvironment, importsByEnvironment, handoffsByEnvironment };
}

export type PortabilityWorkflowAction =
  | { readonly scope: "export"; readonly action: ExportSelectionAction }
  | { readonly scope: "import"; readonly action: ImportReviewAction }
  | { readonly scope: "handoff"; readonly action: HandoffAction }
  | {
      readonly scope: "interrupt";
      readonly environmentId?: EnvironmentId | undefined;
      readonly reason: PortabilityInterruptionReason;
    };

export function portabilityWorkflowReducer(
  state: ProviderPortabilityWorkflowState,
  event: PortabilityWorkflowAction,
): ProviderPortabilityWorkflowState {
  switch (event.scope) {
    case "export":
      return {
        ...state,
        exportsByEnvironment: multiEnvironmentExportReducer(
          state.exportsByEnvironment,
          event.action,
        ),
      };
    case "import":
      return {
        ...state,
        importsByEnvironment: multiEnvironmentImportReducer(
          state.importsByEnvironment,
          event.action,
        ),
      };
    case "handoff": {
      const current =
        state.handoffsByEnvironment[event.action.environmentId] ??
        createEnvironmentHandoffState(event.action.environmentId);
      const next = handoffReducer(current, event.action);
      return next === current &&
        Object.hasOwn(state.handoffsByEnvironment, event.action.environmentId)
        ? state
        : {
            ...state,
            handoffsByEnvironment: {
              ...state.handoffsByEnvironment,
              [event.action.environmentId]: next,
            },
          };
    }
    case "interrupt":
      return recoverInterruptedWorkflow(state, {
        environmentId: event.environmentId,
        reason: event.reason,
      });
  }
}

const SECRET_KEY_LOOKUP = new Set<string>([
  ...FORBIDDEN_PORTABILITY_SECRET_KEYS.map((key) => key.toLowerCase()),
  "passworddraft",
  "secretdraft",
]);

function scrubSecretFields(value: unknown): unknown {
  if (Redacted.isRedacted(value)) return undefined;
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value.map(scrubSecretFields).filter((item) => item !== undefined);
  }
  const result: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (SECRET_KEY_LOOKUP.has(key.toLowerCase()) || Redacted.isRedacted(entry)) {
      continue;
    }
    const scrubbed = scrubSecretFields(entry);
    if (scrubbed !== undefined) {
      result[key] = scrubbed;
    }
  }
  return result;
}

export interface SanitizedWorkflowSnapshot {
  readonly exportsByEnvironment: Readonly<
    Record<
      string,
      Omit<EnvironmentExportSelectionState, "passwordDraft"> & { readonly hasPasswordDraft: false }
    >
  >;
  readonly importsByEnvironment: Readonly<
    Record<
      string,
      Omit<EnvironmentImportReviewState, "secretDraft"> & { readonly hasSecretDraft: false }
    >
  >;
  readonly handoffsByEnvironment: MultiEnvironmentHandoffState;
}

/**
 * Produces a persistence-safe snapshot of the multi-environment workflow state with zero passwords,
 * archive bytes, ciphertext, or credential drafts, verified against `assertNoForbiddenSecretFields`.
 */
export function sanitizeWorkflowSnapshot(
  state: ProviderPortabilityWorkflowState,
): SanitizedWorkflowSnapshot {
  const exportsByEnvironment: Record<
    string,
    Omit<EnvironmentExportSelectionState, "passwordDraft"> & { readonly hasPasswordDraft: false }
  > = {};
  for (const [envId, entry] of Object.entries(state.exportsByEnvironment)) {
    const { passwordDraft: _wipedPassword, ...rest } = entry;
    exportsByEnvironment[envId] = {
      ...(scrubSecretFields(rest) as Omit<EnvironmentExportSelectionState, "passwordDraft">),
      hasPasswordDraft: false,
    };
  }

  const importsByEnvironment: Record<
    string,
    Omit<EnvironmentImportReviewState, "secretDraft"> & { readonly hasSecretDraft: false }
  > = {};
  for (const [envId, entry] of Object.entries(state.importsByEnvironment)) {
    const { secretDraft: _wipedSecret, ...rest } = entry;
    importsByEnvironment[envId] = {
      ...(scrubSecretFields(rest) as Omit<EnvironmentImportReviewState, "secretDraft">),
      hasSecretDraft: false,
    };
  }

  const handoffsByEnvironment = scrubSecretFields(
    state.handoffsByEnvironment,
  ) as MultiEnvironmentHandoffState;

  const snapshot: SanitizedWorkflowSnapshot = {
    exportsByEnvironment,
    importsByEnvironment,
    handoffsByEnvironment,
  };
  assertNoForbiddenSecretFields(snapshot);
  return snapshot;
}

export function assertWorkflowSnapshotHasNoSecrets(snapshot: unknown): void {
  assertNoForbiddenSecretFields(snapshot);
  const forbiddenPath = findForbiddenSecretKeyPath(snapshot);
  if (forbiddenPath !== undefined) {
    throw new Error(`Forbidden secret field in workflow snapshot at ${forbiddenPath}`);
  }
}

export function buildSafePortabilityNavigationParams(params: {
  readonly environmentId?: EnvironmentId | undefined;
  readonly tab?: "export" | "import" | "linked" | "handoff" | undefined;
  readonly reviewId?: PortabilityReviewId | undefined;
  readonly transferId?: string | undefined;
  readonly grantId?: string | undefined;
}): Readonly<Record<string, string>> {
  const safe: Record<string, string> = {};
  if (params.environmentId !== undefined) safe.environmentId = params.environmentId;
  if (params.tab !== undefined) safe.tab = params.tab;
  if (params.reviewId !== undefined) safe.reviewId = params.reviewId;
  if (params.transferId !== undefined) safe.transferId = params.transferId;
  if (params.grantId !== undefined) safe.grantId = params.grantId;
  assertNoForbiddenSecretFields(safe);
  return safe;
}
