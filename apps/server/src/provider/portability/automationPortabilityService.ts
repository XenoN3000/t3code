import {
  AuthAccessWriteScope,
  AuthEnvironmentScope,
  AuthGrantScope,
  AuthOrchestrationOperateScope,
  AuthOrchestrationReadScope,
  AuthProvidersManageScope,
  AuthSettingsWriteScope,
  AuthSourceControlWriteScope,
} from "@t3tools/contracts/auth";
import {
  AuthSessionId,
  EnvironmentId,
  IsoDateTime,
  PositiveInt,
  ProjectId,
  ScheduledTaskId,
  ThreadId,
  TrimmedNonEmptyString,
} from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  isRuntimeModeAbove,
  ProviderInteractionMode,
  RuntimeMode,
} from "@t3tools/contracts/providerPolicy";
import {
  LinkedAccountGrantId,
  LinkedAccountsListResult,
  LinkedExecutionLocationDisclosure,
  LinkedExecutionMode,
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityEligibilityListResult,
  PortabilityError,
  PortabilityHandoffPrepareInput,
  PortabilityHandoffReview,
  PortabilityOperationId,
  assertNoForbiddenSecretFields,
  decodePortabilityPublicStrict,
  type LinkedProviderAccountGrant,
  type LinkedProviderAccountReference,
  type PortabilityErrorReason,
} from "@t3tools/contracts/providerPortability";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as SecureRandom from "effect/crypto/SecureRandom";

import {
  assertNoSecretsInAutomatedResult,
  authorizePortabilityOperation,
  intersectPortabilityScopes,
  type PortabilityCallerContext,
  type PortabilityTransportContext,
} from "../../auth/PortabilityAuthorization.ts";
import {
  redactPortabilityError,
  sanitizePortabilityErrorMessage,
} from "./credentialPortability.ts";
import type {
  VerifyGrantForUseInput,
  VerifyReferenceForUseInput,
  VerifiedGrantResult,
} from "./linkedAccountGrantService.ts";
import type {
  DiscloseExecutionLocationInput,
  LinkedHostGrantLookupInput,
  LinkedHostGrantVerification,
} from "./linkedHostExecutionRouter.ts";

const MAX_ERROR_MESSAGE_LENGTH = 512;

const LOOPBACK_TRANSPORT: PortabilityTransportContext = {
  isLoopback: true,
  isTls: false,
  relayVerified: false,
  peerVerified: false,
};

export const AutomationCallerKind = Schema.Literals(["mcp_client", "scheduled_task"]);
export type AutomationCallerKind = typeof AutomationCallerKind.Type;

export interface AutomationCallerContext {
  readonly callerKind: AutomationCallerKind;
  readonly environmentId: EnvironmentId;
  readonly sessionId?: AuthSessionId | undefined;
  readonly subject?: string | undefined;
  readonly scopes: ReadonlyArray<AuthEnvironmentScope>;
  readonly hostPolicyScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly peerScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly grantScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly transport?: PortabilityTransportContext | undefined;
  readonly threadId?: ThreadId | undefined;
  readonly scheduledTaskId?: ScheduledTaskId | undefined;
  readonly isLinkedPeer?: boolean | undefined;
  readonly redactValues?: ReadonlyArray<string> | undefined;
}

export const AutomationPrivateReviewKind = Schema.Literals([
  "import_archive",
  "export_archive",
  "linked_account_grant",
  "single_owner_handoff",
]);
export type AutomationPrivateReviewKind = typeof AutomationPrivateReviewKind.Type;

export const AutomationPrivateReviewRequest = Schema.Struct({
  reviewKind: AutomationPrivateReviewKind,
  instanceId: Schema.optionalKey(ProviderInstanceId),
  driver: Schema.optionalKey(ProviderDriverKind),
  grantId: Schema.optionalKey(LinkedAccountGrantId),
  hostEnvironmentId: Schema.optionalKey(EnvironmentId),
  reason: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
});
export type AutomationPrivateReviewRequest = typeof AutomationPrivateReviewRequest.Type;

export const AutomationPrivateReviewIntent = Schema.Struct({
  requestId: PortabilityOperationId,
  status: Schema.Literal("user_action_required"),
  reviewKind: AutomationPrivateReviewKind,
  environmentId: EnvironmentId,
  requestedBy: AutomationCallerKind,
  settingsSection: Schema.Literal("Settings > Providers"),
  instruction: TrimmedNonEmptyString.check(Schema.isMaxLength(512)),
  instanceId: Schema.optionalKey(ProviderInstanceId),
  driver: Schema.optionalKey(ProviderDriverKind),
  grantId: Schema.optionalKey(LinkedAccountGrantId),
  hostEnvironmentId: Schema.optionalKey(EnvironmentId),
  reason: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
  createdAt: IsoDateTime,
  interactiveConfirmationRequired: Schema.Literal(true),
  allowsAutomatedCommit: Schema.Literal(false),
});
export type AutomationPrivateReviewIntent = typeof AutomationPrivateReviewIntent.Type;

export const AutomationHandoffPrepareResult = Schema.Struct({
  status: Schema.Literal("user_action_required"),
  settingsSection: Schema.Literal("Settings > Providers"),
  instruction: TrimmedNonEmptyString.check(Schema.isMaxLength(512)),
  interactiveConfirmationRequired: Schema.Literal(true),
  allowsAutomatedConfirm: Schema.Literal(false),
  review: PortabilityHandoffReview,
});
export type AutomationHandoffPrepareResult = typeof AutomationHandoffPrepareResult.Type;

export const AutomationDiscloseExecutionInput = Schema.Struct({
  grantId: LinkedAccountGrantId,
  selectedMode: LinkedExecutionMode,
  hostEnvironmentId: Schema.optionalKey(EnvironmentId),
  hostInstanceId: Schema.optionalKey(ProviderInstanceId),
  expectedBindingGeneration: Schema.optionalKey(PositiveInt),
  projectId: Schema.optionalKey(ProjectId),
  consumerLabel: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  workspacePath: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(1024))),
});
export type AutomationDiscloseExecutionInput = typeof AutomationDiscloseExecutionInput.Type;

export const AutomationCheckPermittedExecutionInput = Schema.Struct({
  grantId: LinkedAccountGrantId,
  executionMode: LinkedExecutionMode,
  hostEnvironmentId: EnvironmentId,
  hostInstanceId: ProviderInstanceId,
  expectedBindingGeneration: PositiveInt,
  requestedRuntimeMode: Schema.optionalKey(RuntimeMode),
  requiredScopes: Schema.optionalKey(Schema.Array(AuthGrantScope)),
  currentHostIdentityFingerprint: Schema.optionalKey(
    TrimmedNonEmptyString.check(Schema.isMaxLength(256)),
  ),
});
export type AutomationCheckPermittedExecutionInput =
  typeof AutomationCheckPermittedExecutionInput.Type;

export const AutomationPermittedExecutionResult = Schema.Struct({
  permitted: Schema.Literal(true),
  grantId: LinkedAccountGrantId,
  hostEnvironmentId: EnvironmentId,
  consumerEnvironmentId: EnvironmentId,
  hostInstanceId: ProviderInstanceId,
  driver: ProviderDriverKind,
  bindingGeneration: PositiveInt,
  executionMode: LinkedExecutionMode,
  effectiveScopes: Schema.Array(AuthEnvironmentScope),
  maxRuntimeMode: Schema.optionalKey(RuntimeMode),
  credentialsRemainOnHost: Schema.Literal(true),
  silentAccountSwitchOccurred: Schema.Literal(false),
});
export type AutomationPermittedExecutionResult = typeof AutomationPermittedExecutionResult.Type;

const decodeReviewRequestStrict = decodePortabilityPublicStrict(AutomationPrivateReviewRequest);
const decodeReviewIntentStrict = decodePortabilityPublicStrict(AutomationPrivateReviewIntent);
const decodeHandoffPrepareInputStrict = decodePortabilityPublicStrict(
  PortabilityHandoffPrepareInput,
);
const decodeHandoffPrepareResultStrict = decodePortabilityPublicStrict(
  AutomationHandoffPrepareResult,
);
const decodeDiscloseInputStrict = decodePortabilityPublicStrict(AutomationDiscloseExecutionInput);
const decodeCheckExecutionInputStrict = decodePortabilityPublicStrict(
  AutomationCheckPermittedExecutionInput,
);
const decodeCheckExecutionResultStrict = decodePortabilityPublicStrict(
  AutomationPermittedExecutionResult,
);
const decodeEligibilityStrict = decodePortabilityPublicStrict(PortabilityEligibilityListResult);
const decodeLinkedAccountsStrict = decodePortabilityPublicStrict(LinkedAccountsListResult);
const decodeDisclosureStrict = decodePortabilityPublicStrict(LinkedExecutionLocationDisclosure);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);

const containsRedactedValue = (value: unknown): boolean => {
  if (Redacted.isRedacted(value)) return true;
  if (value === null || typeof value !== "object") return false;
  if (Array.isArray(value)) return value.some(containsRedactedValue);
  return Object.values(value).some(containsRedactedValue);
};

const makeError = (
  reason: PortabilityErrorReason,
  message: string,
  redactValues?: ReadonlyArray<string>,
  retryable = false,
): PortabilityError =>
  new PortabilityError({
    reason,
    message: sanitizePortabilityErrorMessage(
      message,
      redactValues,
      "Portability operation was denied.",
    ).slice(0, MAX_ERROR_MESSAGE_LENGTH),
    retryable,
  });

const normalizeError = (
  error: unknown,
  fallbackReason: PortabilityErrorReason,
  fallbackMessage: string,
  redactValues?: ReadonlyArray<string>,
): PortabilityError =>
  redactPortabilityError(error, {
    fallbackReason,
    fallbackMessage,
    ...(redactValues !== undefined ? { redactValues } : {}),
  });

const assertSafeAutomationInput = (
  input: unknown,
  redactValues?: ReadonlyArray<string>,
): Effect.Effect<void, PortabilityError> =>
  Effect.try({
    try: () => {
      if (containsRedactedValue(input)) {
        throw new Error("Redacted secret value in automation input.");
      }
      assertNoForbiddenSecretFields(input);
      if (isRecord(input) && input.allowOnwardDelegation === true) {
        throw new Error("Onward delegation is forbidden.");
      }
    },
    catch: () =>
      makeError(
        "unauthorized",
        "Automated callers cannot submit passwords, archive bytes, approval handles, credentials, or onward delegation flags.",
        redactValues,
      ),
  });

const buildAutomatedCallerContext = (
  caller: AutomationCallerContext,
  extra?: Partial<PortabilityCallerContext>,
): Effect.Effect<
  {
    readonly portabilityCaller: PortabilityCallerContext;
    readonly transport: PortabilityTransportContext;
  },
  PortabilityError
> =>
  Effect.try({
    try: () => {
      if (caller.callerKind !== "mcp_client" && caller.callerKind !== "scheduled_task") {
        throw new Error("Invalid automation caller kind.");
      }
      const subject =
        caller.subject ?? (caller.callerKind === "mcp_client" ? "mcp-client" : "scheduled-task");
      // Force automated flags regardless of caller fields so no caller can claim interactive confirmation.
      const portabilityCaller: PortabilityCallerContext = {
        ...(caller.sessionId !== undefined ? { sessionId: caller.sessionId } : {}),
        subject,
        callerKind: caller.callerKind,
        isAutomated: true,
        interactiveConfirmed: false,
        environmentId: caller.environmentId,
        scopes: caller.scopes,
        ...(caller.hostPolicyScopes !== undefined
          ? { hostPolicyScopes: caller.hostPolicyScopes }
          : {}),
        ...(caller.peerScopes !== undefined ? { peerScopes: caller.peerScopes } : {}),
        ...(caller.grantScopes !== undefined ? { grantScopes: caller.grantScopes } : {}),
        ...extra,
      };
      return {
        portabilityCaller,
        transport: caller.transport ?? LOOPBACK_TRANSPORT,
      };
    },
    catch: () =>
      makeError(
        "unauthorized",
        "Caller must be an authenticated mcp_client or scheduled_task.",
        caller.redactValues,
      ),
  });

const isGrantExpiredAt = (grant: LinkedProviderAccountGrant, nowMs: number): boolean => {
  if (grant.status === "expired") return true;
  if (grant.expiresAt === null) return false;
  const expiresAtMs = Date.parse(grant.expiresAt);
  return Number.isNaN(expiresAtMs) || expiresAtMs <= nowMs;
};

const isGrantRevoked = (grant: LinkedProviderAccountGrant): boolean =>
  grant.status === "revoked" ||
  grant.status === "pending_host_revocation" ||
  (grant.revokedAt !== undefined && grant.revokedAt !== null);

const strictestRuntimeMode = (
  ...candidates: ReadonlyArray<RuntimeMode | undefined>
): RuntimeMode | undefined => {
  let strictest: RuntimeMode | undefined;
  for (const candidate of candidates) {
    if (candidate === undefined) continue;
    if (strictest === undefined || isRuntimeModeAbove(strictest, candidate)) {
      strictest = candidate;
    }
  }
  return strictest;
};

const reviewInstructionFor = (request: AutomationPrivateReviewRequest): string => {
  switch (request.reviewKind) {
    case "import_archive":
      return "User action required: open Settings > Providers to select the .t3accounts archive, enter its password privately, review conflicts, and confirm import.";
    case "export_archive":
      return "User action required: open Settings > Providers to choose export accounts, enter an encryption password privately, and save the archive.";
    case "linked_account_grant":
      return "User action required: open Settings > Providers to inspect and interactively approve or re-authorize the linked provider account grant.";
    case "single_owner_handoff":
      return "User action required: open Settings > Providers to review source impact and interactively confirm or cancel the single-owner handoff.";
  }
};

export class AutomationPortabilityPorts extends Context.Service<
  AutomationPortabilityPorts,
  {
    readonly listEligibility: (input: {
      readonly environmentId: EnvironmentId;
      readonly caller: PortabilityCallerContext;
      readonly transport: PortabilityTransportContext;
    }) => Effect.Effect<PortabilityEligibilityListResult, PortabilityError>;
    readonly listLinkedAccounts: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<LinkedAccountsListResult, PortabilityError>;
    readonly discloseExecutionLocation: (
      input: DiscloseExecutionLocationInput,
    ) => Effect.Effect<LinkedExecutionLocationDisclosure, PortabilityError>;
    readonly verifyHostGrant: (
      input: LinkedHostGrantLookupInput,
    ) => Effect.Effect<Option.Option<LinkedHostGrantVerification>, PortabilityError>;
    readonly verifyGrantForUse?:
      | ((params: VerifyGrantForUseInput) => Effect.Effect<VerifiedGrantResult, PortabilityError>)
      | undefined;
    readonly verifyReferenceForUse?:
      | ((
          input: VerifyReferenceForUseInput,
        ) => Effect.Effect<LinkedProviderAccountReference, PortabilityError>)
      | undefined;
    readonly prepareHandoff?:
      | ((
          input: PortabilityHandoffPrepareInput,
          caller: AutomationCallerContext,
        ) => Effect.Effect<PortabilityHandoffReview, PortabilityError>)
      | undefined;
    readonly recordReviewIntent?:
      | ((intent: AutomationPrivateReviewIntent) => Effect.Effect<void, PortabilityError>)
      | undefined;
  }
>()("t3/provider/portability/automationPortabilityService/AutomationPortabilityPorts") {}

export class AutomationPortabilityService extends Context.Service<
  AutomationPortabilityService,
  {
    readonly getAccountPortabilityStatus: (
      caller: AutomationCallerContext,
    ) => Effect.Effect<PortabilityEligibilityListResult, PortabilityError>;
    readonly listLinkedAccountStatus: (
      caller: AutomationCallerContext,
    ) => Effect.Effect<LinkedAccountsListResult, PortabilityError>;
    readonly requestPrivateReview: (
      caller: AutomationCallerContext,
      request: AutomationPrivateReviewRequest,
    ) => Effect.Effect<AutomationPrivateReviewIntent, PortabilityError>;
    readonly prepareHandoffRequest: (
      caller: AutomationCallerContext,
      input: PortabilityHandoffPrepareInput,
    ) => Effect.Effect<AutomationHandoffPrepareResult, PortabilityError>;
    readonly discloseExecutionLocation: (
      caller: AutomationCallerContext,
      input: AutomationDiscloseExecutionInput,
    ) => Effect.Effect<LinkedExecutionLocationDisclosure, PortabilityError>;
    readonly checkPermittedExecution: (
      caller: AutomationCallerContext,
      input: AutomationCheckPermittedExecutionInput,
    ) => Effect.Effect<AutomationPermittedExecutionResult, PortabilityError>;
    readonly authorizeAutomatedCall: (
      caller: AutomationCallerContext,
      method: string,
      input: unknown,
    ) => Effect.Effect<void, PortabilityError>;
    readonly decideLinkedGrant: (
      caller: AutomationCallerContext,
      input: unknown,
    ) => Effect.Effect<never, PortabilityError>;
    readonly confirmHandoff: (
      caller: AutomationCallerContext,
      input: unknown,
    ) => Effect.Effect<never, PortabilityError>;
    readonly commitImport: (
      caller: AutomationCallerContext,
      input: unknown,
    ) => Effect.Effect<never, PortabilityError>;
    readonly exportArchive: (
      caller: AutomationCallerContext,
      input: unknown,
    ) => Effect.Effect<never, PortabilityError>;
    readonly inspectArchive: (
      caller: AutomationCallerContext,
      input: unknown,
    ) => Effect.Effect<never, PortabilityError>;
    readonly submitPassword: (
      caller: AutomationCallerContext,
      input: unknown,
    ) => Effect.Effect<never, PortabilityError>;
  }
>()("t3/provider/portability/automationPortabilityService") {}

const make = Effect.gen(function* () {
  const ports = yield* AutomationPortabilityPorts;
  const random = yield* SecureRandom.SecureRandom;

  const verifyGrantBoundary = Effect.fn("AutomationPortabilityService.verifyGrantBoundary")(
    function* (
      caller: AutomationCallerContext,
      params: {
        readonly grantId: LinkedAccountGrantId;
        readonly executionMode: LinkedExecutionMode;
        readonly hostEnvironmentId?: EnvironmentId | undefined;
        readonly hostInstanceId?: ProviderInstanceId | undefined;
        readonly expectedBindingGeneration?: number | undefined;
        readonly requestedRuntimeMode?: RuntimeMode | undefined;
        readonly requiredScopes?: ReadonlyArray<AuthGrantScope> | undefined;
        readonly currentHostIdentityFingerprint?: string | undefined;
        readonly allowUnsupportedModeForDisclosure?: boolean | undefined;
      },
    ) {
      const nowMs = yield* Clock.currentTimeMillis;
      const maybeVerification = yield* ports
        .verifyHostGrant({
          grantId: params.grantId,
          consumerEnvironmentId: caller.environmentId,
          ...(params.hostEnvironmentId !== undefined
            ? { hostEnvironmentId: params.hostEnvironmentId }
            : {}),
        })
        .pipe(
          Effect.mapError((error) =>
            normalizeError(
              error,
              "unauthorized",
              "User action required: failed to verify linked account grant.",
              caller.redactValues,
            ),
          ),
        );

      if (Option.isNone(maybeVerification)) {
        return yield* makeError(
          "unauthorized",
          "User action required: linked account grant is missing or not authorized for this environment. Open Settings > Providers; no fallback account was selected.",
          caller.redactValues,
        );
      }

      const verification = maybeVerification.value;
      const { grant } = verification;

      if (grant.allowOnwardDelegation !== false) {
        return yield* makeError(
          "unauthorized",
          "Onward delegation of linked accounts is not permitted.",
          caller.redactValues,
        );
      }
      if (grant.consumer.environmentId !== caller.environmentId) {
        return yield* makeError(
          "unauthorized",
          "User action required: linked account grant does not belong to this environment.",
          caller.redactValues,
        );
      }
      if (!verification.hostOnline || grant.status === "host_offline") {
        return yield* makeError(
          "host_offline",
          "User action required: the account host is offline. Wait for reconnection or sign in locally; no fallback account was selected.",
          caller.redactValues,
          true,
        );
      }
      if (isGrantRevoked(grant)) {
        return yield* makeError(
          "grant_revoked",
          "User action required: linked account grant has been revoked. Open Settings > Providers to request a new grant or sign in locally; no fallback account was selected.",
          caller.redactValues,
        );
      }
      if (grant.status === "identity_changed") {
        return yield* makeError(
          "identity_changed",
          "User action required: host account identity changed. Open Settings > Providers to re-authorize this link; no fallback account was selected.",
          caller.redactValues,
        );
      }
      if (isGrantExpiredAt(grant, nowMs)) {
        return yield* makeError(
          "grant_expired",
          "User action required: linked account grant has expired. Open Settings > Providers to renew it; no fallback account was selected.",
          caller.redactValues,
        );
      }
      if (grant.status !== "active") {
        return yield* makeError(
          "unauthorized",
          "User action required: linked account grant is not active and requires interactive host approval in Settings > Providers; no fallback account was selected.",
          caller.redactValues,
        );
      }
      if (
        params.hostEnvironmentId !== undefined &&
        grant.hostEnvironmentId !== params.hostEnvironmentId
      ) {
        return yield* makeError(
          "unauthorized",
          "User action required: linked account grant does not match the requested host environment.",
          caller.redactValues,
        );
      }
      if (params.hostInstanceId !== undefined && grant.hostInstanceId !== params.hostInstanceId) {
        return yield* makeError(
          "unauthorized",
          "User action required: linked account grant does not match the pinned host provider instance.",
          caller.redactValues,
        );
      }
      if (
        params.expectedBindingGeneration !== undefined &&
        grant.bindingGeneration !== params.expectedBindingGeneration
      ) {
        return yield* makeError(
          "identity_changed",
          "User action required: linked account grant binding generation is stale. Refresh verification in Settings > Providers; no fallback account was selected.",
          caller.redactValues,
        );
      }

      if (ports.verifyReferenceForUse !== undefined) {
        yield* ports
          .verifyReferenceForUse({
            grantId: grant.grantId,
            consumerEnvironmentId: caller.environmentId,
            executionMode: params.executionMode,
            currentHostBindingGeneration:
              params.expectedBindingGeneration ?? grant.bindingGeneration,
          })
          .pipe(
            Effect.catchIf(
              (error) =>
                Boolean(params.allowUnsupportedModeForDisclosure) &&
                Predicate.isTagged(error, "PortabilityError") &&
                error.reason === "unsupported_mode",
              () => Effect.void,
            ),
            Effect.mapError((error) =>
              normalizeError(
                error,
                "unauthorized",
                "User action required: linked account reference verification failed.",
                caller.redactValues,
              ),
            ),
          );
      }

      if (ports.verifyGrantForUse !== undefined) {
        yield* ports
          .verifyGrantForUse({
            grantId: grant.grantId,
            hostEnvironmentId: grant.hostEnvironmentId,
            hostInstanceId: grant.hostInstanceId,
            consumer: grant.consumer,
            executionMode: params.executionMode,
            callerScopes: caller.scopes,
            ...(verification.hostPolicyScopes !== undefined || caller.hostPolicyScopes !== undefined
              ? { hostPolicyScopes: verification.hostPolicyScopes ?? caller.hostPolicyScopes }
              : {}),
            ...(verification.peerScopes !== undefined || caller.peerScopes !== undefined
              ? { peerScopes: verification.peerScopes ?? caller.peerScopes }
              : {}),
            ...(params.requiredScopes !== undefined
              ? { requiredScopes: params.requiredScopes }
              : {}),
            ...(params.requestedRuntimeMode !== undefined
              ? { requestedRuntimeMode: params.requestedRuntimeMode }
              : {}),
            hostOnline: verification.hostOnline,
            currentHostBindingGeneration:
              params.expectedBindingGeneration ?? grant.bindingGeneration,
            ...(params.currentHostIdentityFingerprint !== undefined
              ? { currentHostIdentityFingerprint: params.currentHostIdentityFingerprint }
              : {}),
          })
          .pipe(
            Effect.catchIf(
              (error) =>
                Boolean(params.allowUnsupportedModeForDisclosure) &&
                Predicate.isTagged(error, "PortabilityError") &&
                error.reason === "unsupported_mode",
              () => Effect.void,
            ),
            Effect.mapError((error) =>
              normalizeError(
                error,
                "unauthorized",
                "User action required: linked account grant verification failed.",
                caller.redactValues,
              ),
            ),
          );
      }

      const grantScopes =
        caller.grantScopes === undefined
          ? grant.scopes
          : intersectPortabilityScopes(grant.scopes, caller.grantScopes, caller.grantScopes);
      const effectiveScopes = intersectPortabilityScopes(
        caller.scopes,
        verification.hostPolicyScopes ?? caller.hostPolicyScopes ?? caller.scopes,
        verification.peerScopes ?? caller.peerScopes ?? caller.scopes,
        grantScopes,
      );
      if (params.requiredScopes !== undefined) {
        const missingScope = params.requiredScopes.find(
          (scope) => !effectiveScopes.includes(scope),
        );
        if (missingScope !== undefined) {
          return yield* makeError(
            "unauthorized",
            `User action required: linked account grant lacks required scope '${missingScope}'.`,
            caller.redactValues,
          );
        }
      }

      const maxRuntimeMode = strictestRuntimeMode(
        grant.maxRuntimeMode,
        verification.hostMaxRuntimeMode,
        verification.peerMaxRuntimeMode,
      );
      if (
        params.requestedRuntimeMode !== undefined &&
        isRuntimeModeAbove(params.requestedRuntimeMode, maxRuntimeMode)
      ) {
        return yield* makeError(
          "unauthorized",
          "User action required: requested runtime mode exceeds the linked grant ceiling.",
          caller.redactValues,
        );
      }

      if (!params.allowUnsupportedModeForDisclosure) {
        if (!grant.allowedExecutionModes.includes(params.executionMode)) {
          return yield* makeError(
            "unsupported_mode",
            `User action required: execution mode '${params.executionMode}' is not approved for this linked grant.`,
            caller.redactValues,
          );
        }
        if (
          params.executionMode === "local_host_auth" &&
          verification.localHostAuthSupported === false
        ) {
          return yield* makeError(
            "unsupported_mode",
            verification.localHostAuthUnavailableReason ??
              "User action required: local execution with host authorization is unsupported for this provider; no fallback account was selected.",
            caller.redactValues,
          );
        }
      }

      return { verification, effectiveScopes, grantScopes, maxRuntimeMode };
    },
  );

  const getAccountPortabilityStatus: AutomationPortabilityService["Service"]["getAccountPortabilityStatus"] =
    Effect.fn("AutomationPortabilityService.getAccountPortabilityStatus")(function* (caller) {
      const { portabilityCaller, transport } = yield* buildAutomatedCallerContext(caller);
      yield* authorizePortabilityOperation({
        method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
        input: {},
        caller: portabilityCaller,
        transport,
      }).pipe(
        Effect.mapError((error) =>
          normalizeError(
            error,
            "unauthorized",
            "Not authorized to read account portability status.",
            caller.redactValues,
          ),
        ),
      );

      const rawResult = yield* ports
        .listEligibility({
          environmentId: caller.environmentId,
          caller: portabilityCaller,
          transport,
        })
        .pipe(
          Effect.mapError((error) =>
            normalizeError(
              error,
              "storage",
              "Failed to read account portability status.",
              caller.redactValues,
            ),
          ),
        );

      const clean = yield* assertNoSecretsInAutomatedResult(rawResult).pipe(
        Effect.mapError((error) =>
          normalizeError(error, "unauthorized", error.message, caller.redactValues),
        ),
      );
      return yield* Effect.try({
        try: () => decodeEligibilityStrict(clean),
        catch: () =>
          makeError(
            "unauthorized",
            "Eligibility result failed strict public validation.",
            caller.redactValues,
          ),
      });
    });

  const listLinkedAccountStatus: AutomationPortabilityService["Service"]["listLinkedAccountStatus"] =
    Effect.fn("AutomationPortabilityService.listLinkedAccountStatus")(function* (caller) {
      const { portabilityCaller, transport } = yield* buildAutomatedCallerContext(caller);
      yield* authorizePortabilityOperation({
        method: PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts,
        input: {},
        caller: portabilityCaller,
        transport,
      }).pipe(
        Effect.mapError((error) =>
          normalizeError(
            error,
            "unauthorized",
            "Not authorized to list linked account status.",
            caller.redactValues,
          ),
        ),
      );

      const rawResult = yield* ports
        .listLinkedAccounts(caller.environmentId)
        .pipe(
          Effect.mapError((error) =>
            normalizeError(
              error,
              "storage",
              "Failed to list linked account status.",
              caller.redactValues,
            ),
          ),
        );

      const clean = yield* assertNoSecretsInAutomatedResult(rawResult).pipe(
        Effect.mapError((error) =>
          normalizeError(error, "unauthorized", error.message, caller.redactValues),
        ),
      );
      return yield* Effect.try({
        try: () => decodeLinkedAccountsStrict(clean),
        catch: () =>
          makeError(
            "unauthorized",
            "Linked account list failed strict public validation.",
            caller.redactValues,
          ),
      });
    });

  const requestPrivateReview: AutomationPortabilityService["Service"]["requestPrivateReview"] =
    Effect.fn("AutomationPortabilityService.requestPrivateReview")(function* (caller, request) {
      yield* assertSafeAutomationInput(request, caller.redactValues);
      if (caller.isLinkedPeer === true) {
        return yield* makeError(
          "unauthorized",
          "Linked peer callers cannot initiate private review on another environment.",
          caller.redactValues,
        );
      }

      const decodedRequest = yield* Effect.try({
        try: () => decodeReviewRequestStrict(request),
        catch: () =>
          makeError(
            "unauthorized",
            "Invalid private review request; forbidden or unexpected fields are rejected.",
            caller.redactValues,
          ),
      });

      const { portabilityCaller, transport } = yield* buildAutomatedCallerContext(caller);
      yield* authorizePortabilityOperation({
        method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
        input: {},
        caller: portabilityCaller,
        transport,
      }).pipe(
        Effect.mapError((error) =>
          normalizeError(
            error,
            "unauthorized",
            "Not authorized to initiate private portability review.",
            caller.redactValues,
          ),
        ),
      );

      const nowMs = yield* Clock.currentTimeMillis;
      const uuid = yield* random.uuidV4();
      const sanitizedReason =
        decodedRequest.reason !== undefined
          ? sanitizePortabilityErrorMessage(
              decodedRequest.reason,
              caller.redactValues,
              "Private interactive review requested.",
            ).slice(0, 256)
          : undefined;

      const intentPayload = {
        requestId: PortabilityOperationId.make(`review-req-${uuid}`),
        status: "user_action_required" as const,
        reviewKind: decodedRequest.reviewKind,
        environmentId: caller.environmentId,
        requestedBy: caller.callerKind,
        settingsSection: "Settings > Providers" as const,
        instruction: reviewInstructionFor(decodedRequest),
        ...(decodedRequest.instanceId !== undefined
          ? { instanceId: decodedRequest.instanceId }
          : {}),
        ...(decodedRequest.driver !== undefined ? { driver: decodedRequest.driver } : {}),
        ...(decodedRequest.grantId !== undefined ? { grantId: decodedRequest.grantId } : {}),
        ...(decodedRequest.hostEnvironmentId !== undefined
          ? { hostEnvironmentId: decodedRequest.hostEnvironmentId }
          : {}),
        ...(sanitizedReason !== undefined ? { reason: sanitizedReason } : {}),
        createdAt: IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(nowMs))),
        interactiveConfirmationRequired: true as const,
        allowsAutomatedCommit: false as const,
      };

      const clean = yield* assertNoSecretsInAutomatedResult(intentPayload).pipe(
        Effect.mapError((error) =>
          normalizeError(error, "unauthorized", error.message, caller.redactValues),
        ),
      );
      const intent = yield* Effect.try({
        try: () => decodeReviewIntentStrict(clean),
        catch: () =>
          makeError(
            "unauthorized",
            "Private review intent failed strict public validation.",
            caller.redactValues,
          ),
      });

      if (ports.recordReviewIntent !== undefined) {
        yield* ports
          .recordReviewIntent(intent)
          .pipe(
            Effect.mapError((error) =>
              normalizeError(
                error,
                "storage",
                "Failed to record private review request intent.",
                caller.redactValues,
              ),
            ),
          );
      }

      return intent;
    });

  const prepareHandoffRequest: AutomationPortabilityService["Service"]["prepareHandoffRequest"] =
    Effect.fn("AutomationPortabilityService.prepareHandoffRequest")(function* (caller, input) {
      yield* assertSafeAutomationInput(input, caller.redactValues);
      if (caller.isLinkedPeer === true) {
        return yield* makeError(
          "unauthorized",
          "Linked peer callers cannot initiate single-owner handoffs.",
          caller.redactValues,
        );
      }

      const decodedInput = yield* Effect.try({
        try: () => decodeHandoffPrepareInputStrict(input),
        catch: () =>
          makeError("unauthorized", "Invalid handoff preparation request.", caller.redactValues),
      });

      const { portabilityCaller, transport } = yield* buildAutomatedCallerContext(caller);
      yield* authorizePortabilityOperation({
        method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
        input: decodedInput,
        caller: portabilityCaller,
        transport,
        targetAccount: {
          isLinkedAccount: false,
          hostEnvironmentId: decodedInput.sourceEnvironmentId,
        },
      }).pipe(
        Effect.mapError((error) =>
          normalizeError(
            error,
            "unauthorized",
            "Not authorized to prepare a single-owner handoff request.",
            caller.redactValues,
          ),
        ),
      );

      if (ports.prepareHandoff === undefined) {
        return yield* makeError(
          "handoff_unavailable",
          "User action required: open Settings > Providers to initiate and confirm single-owner handoff.",
          caller.redactValues,
        );
      }

      const review = yield* ports
        .prepareHandoff(decodedInput, caller)
        .pipe(
          Effect.mapError((error) =>
            normalizeError(
              error,
              "handoff_unavailable",
              "Failed to prepare single-owner handoff review.",
              caller.redactValues,
            ),
          ),
        );

      const resultPayload = {
        status: "user_action_required" as const,
        settingsSection: "Settings > Providers" as const,
        instruction:
          "User action required: open Settings > Providers to review source impact and privately confirm or cancel this single-owner handoff. Automation cannot confirm handoffs.",
        interactiveConfirmationRequired: true as const,
        allowsAutomatedConfirm: false as const,
        review,
      };

      const clean = yield* assertNoSecretsInAutomatedResult(resultPayload).pipe(
        Effect.mapError((error) =>
          normalizeError(error, "unauthorized", error.message, caller.redactValues),
        ),
      );
      return yield* Effect.try({
        try: () => decodeHandoffPrepareResultStrict(clean),
        catch: () =>
          makeError(
            "unauthorized",
            "Handoff preparation result failed strict public validation.",
            caller.redactValues,
          ),
      });
    });

  const discloseExecutionLocation: AutomationPortabilityService["Service"]["discloseExecutionLocation"] =
    Effect.fn("AutomationPortabilityService.discloseExecutionLocation")(function* (caller, input) {
      yield* assertSafeAutomationInput(input, caller.redactValues);
      const decodedInput = yield* Effect.try({
        try: () => decodeDiscloseInputStrict(input),
        catch: () =>
          makeError(
            "unauthorized",
            "Invalid execution location disclosure input.",
            caller.redactValues,
          ),
      });

      const { verification, grantScopes } = yield* verifyGrantBoundary(caller, {
        grantId: decodedInput.grantId,
        executionMode: decodedInput.selectedMode,
        hostEnvironmentId: decodedInput.hostEnvironmentId,
        hostInstanceId: decodedInput.hostInstanceId,
        expectedBindingGeneration: decodedInput.expectedBindingGeneration,
        allowUnsupportedModeForDisclosure: true,
      });

      const { portabilityCaller, transport } = yield* buildAutomatedCallerContext(caller, {
        hostPolicyScopes: verification.hostPolicyScopes ?? caller.hostPolicyScopes,
        peerScopes: verification.peerScopes ?? caller.peerScopes,
        grantScopes,
      });

      const authDecision = yield* authorizePortabilityOperation({
        method: PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
        input: decodedInput,
        caller: portabilityCaller,
        transport,
      }).pipe(
        Effect.mapError((error) =>
          normalizeError(
            error,
            "unauthorized",
            "User action required: caller is not authorized to inspect execution location for this grant.",
            caller.redactValues,
          ),
        ),
      );

      const rawDisclosure = yield* ports
        .discloseExecutionLocation({
          grantId: decodedInput.grantId,
          consumerEnvironmentId: caller.environmentId,
          selectedMode: decodedInput.selectedMode,
          ...(decodedInput.projectId !== undefined ? { projectId: decodedInput.projectId } : {}),
          ...(decodedInput.consumerLabel !== undefined
            ? { consumerLabel: decodedInput.consumerLabel }
            : {}),
          ...(decodedInput.workspacePath !== undefined
            ? { workspacePath: decodedInput.workspacePath }
            : {}),
          callerScopes: authDecision.effectiveScopes,
          ...(caller.redactValues !== undefined ? { redactValues: caller.redactValues } : {}),
        })
        .pipe(
          Effect.mapError((error) =>
            normalizeError(
              error,
              "unauthorized",
              "User action required: failed to disclose execution location.",
              caller.redactValues,
            ),
          ),
        );

      const clean = yield* assertNoSecretsInAutomatedResult(rawDisclosure).pipe(
        Effect.mapError((error) =>
          normalizeError(error, "unauthorized", error.message, caller.redactValues),
        ),
      );
      return yield* Effect.try({
        try: () => decodeDisclosureStrict(clean),
        catch: () =>
          makeError(
            "unauthorized",
            "Execution disclosure failed strict public validation.",
            caller.redactValues,
          ),
      });
    });

  const checkPermittedExecution: AutomationPortabilityService["Service"]["checkPermittedExecution"] =
    Effect.fn("AutomationPortabilityService.checkPermittedExecution")(function* (caller, input) {
      yield* assertSafeAutomationInput(input, caller.redactValues);
      const decodedInput = yield* Effect.try({
        try: () => decodeCheckExecutionInputStrict(input),
        catch: () =>
          makeError(
            "unauthorized",
            "Invalid permitted execution check input.",
            caller.redactValues,
          ),
      });

      const { verification, effectiveScopes, grantScopes, maxRuntimeMode } =
        yield* verifyGrantBoundary(caller, {
          grantId: decodedInput.grantId,
          executionMode: decodedInput.executionMode,
          hostEnvironmentId: decodedInput.hostEnvironmentId,
          hostInstanceId: decodedInput.hostInstanceId,
          expectedBindingGeneration: decodedInput.expectedBindingGeneration,
          requestedRuntimeMode: decodedInput.requestedRuntimeMode,
          requiredScopes: decodedInput.requiredScopes,
          currentHostIdentityFingerprint: decodedInput.currentHostIdentityFingerprint,
          allowUnsupportedModeForDisclosure: false,
        });

      const { portabilityCaller, transport } = yield* buildAutomatedCallerContext(caller, {
        hostPolicyScopes: verification.hostPolicyScopes ?? caller.hostPolicyScopes,
        peerScopes: verification.peerScopes ?? caller.peerScopes,
        grantScopes,
      });

      const method =
        decodedInput.executionMode === "local_host_auth"
          ? PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun
          : PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation;

      yield* authorizePortabilityOperation({
        method,
        input: decodedInput,
        caller: portabilityCaller,
        transport,
      }).pipe(
        Effect.mapError((error) =>
          normalizeError(
            error,
            "unauthorized",
            "User action required: caller is not authorized to execute against this linked grant.",
            caller.redactValues,
          ),
        ),
      );

      const resultPayload = {
        permitted: true as const,
        grantId: verification.grant.grantId,
        hostEnvironmentId: verification.grant.hostEnvironmentId,
        consumerEnvironmentId: verification.grant.consumer.environmentId,
        hostInstanceId: verification.grant.hostInstanceId,
        driver: verification.grant.driver,
        bindingGeneration: verification.grant.bindingGeneration,
        executionMode: decodedInput.executionMode,
        effectiveScopes: [...effectiveScopes],
        ...(maxRuntimeMode !== undefined ? { maxRuntimeMode } : {}),
        credentialsRemainOnHost: true as const,
        silentAccountSwitchOccurred: false as const,
      };

      const clean = yield* assertNoSecretsInAutomatedResult(resultPayload).pipe(
        Effect.mapError((error) =>
          normalizeError(error, "unauthorized", error.message, caller.redactValues),
        ),
      );
      return yield* Effect.try({
        try: () => decodeCheckExecutionResultStrict(clean),
        catch: () =>
          makeError(
            "unauthorized",
            "Execution authorization result failed strict public validation.",
            caller.redactValues,
          ),
      });
    });

  const authorizeAutomatedCall: AutomationPortabilityService["Service"]["authorizeAutomatedCall"] =
    Effect.fn("AutomationPortabilityService.authorizeAutomatedCall")(
      function* (caller, method, input) {
        yield* assertSafeAutomationInput(input, caller.redactValues);
        const { portabilityCaller, transport } = yield* buildAutomatedCallerContext(caller);
        yield* authorizePortabilityOperation({
          method,
          input,
          caller: portabilityCaller,
          transport,
        }).pipe(
          Effect.mapError((error) =>
            normalizeError(
              error,
              "unauthorized",
              "Automated callers cannot invoke privileged interactive portability operations.",
              caller.redactValues,
            ),
          ),
        );
      },
    );

  const isPortabilityError = Schema.is(PortabilityError);

  const rejectPrivileged = (
    caller: AutomationCallerContext,
    method: string,
    input: unknown,
    message: string,
  ): Effect.Effect<never, PortabilityError> =>
    authorizeAutomatedCall(caller, method, input).pipe(
      Effect.andThen(Effect.fail(makeError("unauthorized", message, caller.redactValues))),
      Effect.mapError((error) =>
        makeError(
          "unauthorized",
          isPortabilityError(error) ? error.message : message,
          caller.redactValues,
        ),
      ),
    );

  const decideLinkedGrant: AutomationPortabilityService["Service"]["decideLinkedGrant"] = Effect.fn(
    "AutomationPortabilityService.decideLinkedGrant",
  )(function* (caller, input) {
    return yield* rejectPrivileged(
      caller,
      PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
      input,
      "Automated callers cannot self-approve or decide linked account grants.",
    );
  });

  const confirmHandoff: AutomationPortabilityService["Service"]["confirmHandoff"] = Effect.fn(
    "AutomationPortabilityService.confirmHandoff",
  )(function* (caller, input) {
    return yield* rejectPrivileged(
      caller,
      PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
      input,
      "Automated callers cannot confirm single-owner account handoffs.",
    );
  });

  const commitImport: AutomationPortabilityService["Service"]["commitImport"] = Effect.fn(
    "AutomationPortabilityService.commitImport",
  )(function* (caller, input) {
    return yield* rejectPrivileged(
      caller,
      PROVIDER_PORTABILITY_WS_METHODS.commitImport,
      input,
      "Automated callers cannot commit provider account imports.",
    );
  });

  const exportArchive: AutomationPortabilityService["Service"]["exportArchive"] = Effect.fn(
    "AutomationPortabilityService.exportArchive",
  )(function* (caller, input) {
    return yield* rejectPrivileged(
      caller,
      PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
      input,
      "Automated callers cannot export provider account archives or credentials.",
    );
  });

  const inspectArchive: AutomationPortabilityService["Service"]["inspectArchive"] = Effect.fn(
    "AutomationPortabilityService.inspectArchive",
  )(function* (caller, input) {
    return yield* rejectPrivileged(
      caller,
      PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
      input,
      "Automated callers cannot inspect or decrypt encrypted provider archives.",
    );
  });

  const submitPassword: AutomationPortabilityService["Service"]["submitPassword"] = Effect.fn(
    "AutomationPortabilityService.submitPassword",
  )(function* (caller, _input) {
    return yield* makeError(
      "unauthorized",
      "Automated callers cannot submit or handle archive passwords. Open Settings > Providers for private interactive entry.",
      caller.redactValues,
    );
  });

  return AutomationPortabilityService.of({
    getAccountPortabilityStatus,
    listLinkedAccountStatus,
    requestPrivateReview,
    prepareHandoffRequest,
    discloseExecutionLocation,
    checkPermittedExecution,
    authorizeAutomatedCall,
    decideLinkedGrant,
    confirmHandoff,
    commitImport,
    exportArchive,
    inspectArchive,
    submitPassword,
  });
});

export const layer = Layer.effect(AutomationPortabilityService, make);

export const AUTOMATION_PORTABILITY_REQUIRED_SCOPES = {
  status: [AuthProvidersManageScope],
  linkedAccounts: [AuthOrchestrationReadScope],
  requestReview: [AuthProvidersManageScope],
  prepareHandoff: [AuthProvidersManageScope, AuthAccessWriteScope],
  discloseExecution: [AuthOrchestrationOperateScope],
  checkExecution: [AuthOrchestrationOperateScope],
} as const;

export function scopesForAutomationModes(input: {
  readonly runtimeMode: RuntimeMode;
  readonly interactionMode: ProviderInteractionMode;
  readonly readOnly?: boolean | undefined;
}): ReadonlyArray<AuthEnvironmentScope> {
  if (input.readOnly === true) {
    return [AuthOrchestrationReadScope];
  }
  if (input.runtimeMode === "full-access" && input.interactionMode === "default") {
    return [
      AuthOrchestrationReadScope,
      AuthOrchestrationOperateScope,
      AuthProvidersManageScope,
      AuthAccessWriteScope,
      AuthSettingsWriteScope,
      AuthSourceControlWriteScope,
    ];
  }
  return [AuthOrchestrationReadScope, AuthOrchestrationOperateScope, AuthProvidersManageScope];
}

export function toScheduledTaskAutomationCaller(input: {
  readonly environmentId: EnvironmentId;
  readonly scheduledTaskId: ScheduledTaskId;
  readonly runtimeMode: RuntimeMode;
  readonly interactionMode: ProviderInteractionMode;
  readonly threadId?: ThreadId | undefined;
  readonly hostPolicyScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly grantScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly redactValues?: ReadonlyArray<string> | undefined;
}): AutomationCallerContext {
  return {
    callerKind: "scheduled_task",
    environmentId: input.environmentId,
    scheduledTaskId: input.scheduledTaskId,
    subject: `scheduled-task:${input.scheduledTaskId}`,
    ...(input.threadId !== undefined ? { threadId: input.threadId } : {}),
    scopes: scopesForAutomationModes({
      runtimeMode: input.runtimeMode,
      interactionMode: input.interactionMode,
    }),
    ...(input.hostPolicyScopes !== undefined ? { hostPolicyScopes: input.hostPolicyScopes } : {}),
    ...(input.grantScopes !== undefined ? { grantScopes: input.grantScopes } : {}),
    ...(input.redactValues !== undefined ? { redactValues: input.redactValues } : {}),
  };
}
