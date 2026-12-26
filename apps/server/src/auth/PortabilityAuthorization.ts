import type { AuthEnvironmentScope } from "@t3tools/contracts/auth";
import type { AuthSessionId, EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { clientRpcRequiredScopes } from "@t3tools/contracts/clientRpcPermissions";
import {
  LinkedAccountGrantDecisionInput,
  LinkedAccountGrantRequestInput,
  LinkedAccountRevokeInput,
  LinkedAccountUnlinkInput,
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityCancelReviewInput,
  PortabilityCommitInput,
  PortabilityError,
  PortabilityExportRequest,
  PortabilityHandoffConfirmInput,
  PortabilityHandoffPrepareInput,
  PortabilityInspectSecretInput,
  T3_ACCOUNTS_MAX_PASSWORD_LENGTH,
  T3_ACCOUNTS_MIN_PASSWORD_LENGTH,
  assertNoForbiddenSecretFields,
} from "@t3tools/contracts/providerPortability";
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";

export type PortabilityRpcMethod =
  (typeof PROVIDER_PORTABILITY_WS_METHODS)[keyof typeof PROVIDER_PORTABILITY_WS_METHODS];

export type PortabilityCallerKind =
  | "interactive_user"
  | "mcp_client"
  | "scheduled_task"
  | "automated"
  | "peer_link";

export interface PortabilityTransportContext {
  readonly isLoopback: boolean;
  readonly isTls: boolean;
  readonly relayVerified: boolean;
  readonly peerVerified: boolean;
  readonly transportHeader?: string | undefined;
}

export interface PortabilityTargetAccountContext {
  readonly isLinkedAccount?: boolean | undefined;
  readonly hostEnvironmentId?: EnvironmentId | undefined;
  readonly allowOnwardDelegation?: boolean | undefined;
}

export interface PortabilityCallerContext {
  readonly sessionId?: AuthSessionId | undefined;
  readonly subject?: string | undefined;
  readonly callerKind?: PortabilityCallerKind | undefined;
  readonly isAutomated?: boolean | undefined;
  readonly scopes: ReadonlyArray<AuthEnvironmentScope>;
  readonly hostPolicyScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly peerScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly grantScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly interactiveConfirmed?: boolean | undefined;
  readonly environmentId?: EnvironmentId | undefined;
  readonly targetAccount?: PortabilityTargetAccountContext | undefined;
}

export interface PortabilityOperationAuthorizationInput {
  readonly method: string;
  readonly input: unknown;
  readonly caller: PortabilityCallerContext;
  readonly transport: PortabilityTransportContext;
  readonly requireInteractiveUser?: boolean | undefined;
  readonly targetAccount?: PortabilityTargetAccountContext | undefined;
}

export interface PortabilityAuthorizationDecision {
  readonly method: PortabilityRpcMethod;
  readonly effectiveScopes: ReadonlyArray<AuthEnvironmentScope>;
  readonly requiredScopes: ReadonlyArray<AuthEnvironmentScope>;
  readonly isAutomatedCaller: boolean;
  readonly isSecretBearing: boolean;
}

const PORTABILITY_METHODS = new Set<string>(Object.values(PROVIDER_PORTABILITY_WS_METHODS));

const AUTOMATED_ALLOWED_METHODS = new Set<PortabilityRpcMethod>([
  PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
  PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts,
  PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
  PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
  PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
  PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
]);

const PRIVILEGED_INTERACTIVE_METHODS = new Set<PortabilityRpcMethod>([
  PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
  PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
  PROVIDER_PORTABILITY_WS_METHODS.cancelReview,
  PROVIDER_PORTABILITY_WS_METHODS.commitImport,
  PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
  PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
  PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant,
  PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
]);

const DELEGATION_SENSITIVE_METHODS = new Set<PortabilityRpcMethod>([
  PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
  PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
  PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
  PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
]);

const decodeExportRequest = Schema.decodeUnknownSync(PortabilityExportRequest);
const decodeInspectInputWire = Schema.decodeUnknownSync(PortabilityInspectSecretInput);
const decodeInspectInputDecoded = Schema.decodeUnknownSync(
  Schema.toType(PortabilityInspectSecretInput),
);
const decodeCancelReviewInput = Schema.decodeUnknownSync(PortabilityCancelReviewInput);
const decodeCommitInput = Schema.decodeUnknownSync(PortabilityCommitInput);
const decodeHandoffPrepareInput = Schema.decodeUnknownSync(PortabilityHandoffPrepareInput);
const decodeHandoffConfirmInput = Schema.decodeUnknownSync(PortabilityHandoffConfirmInput);
const decodeGrantRequestInput = Schema.decodeUnknownSync(LinkedAccountGrantRequestInput);
const decodeGrantDecisionInput = Schema.decodeUnknownSync(LinkedAccountGrantDecisionInput);
const decodeRevokeGrantInput = Schema.decodeUnknownSync(LinkedAccountRevokeInput);
const decodeUnlinkInput = Schema.decodeUnknownSync(LinkedAccountUnlinkInput);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);

const isValidPasswordCandidate = (value: unknown): boolean => {
  const raw = Redacted.isRedacted(value) ? Redacted.value(value) : value;
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  return (
    trimmed.length >= T3_ACCOUNTS_MIN_PASSWORD_LENGTH &&
    trimmed.length <= T3_ACCOUNTS_MAX_PASSWORD_LENGTH
  );
};

const containsRedactedValue = (value: unknown): boolean => {
  if (Redacted.isRedacted(value)) return true;
  if (value === null || typeof value !== "object") return false;
  if (Array.isArray(value)) return value.some(containsRedactedValue);
  return Object.values(value).some(containsRedactedValue);
};

const isPortabilityMethod = (method: string): method is PortabilityRpcMethod =>
  PORTABILITY_METHODS.has(method);

const isAutomatedCallerContext = (caller: PortabilityCallerContext): boolean =>
  caller.isAutomated === true ||
  caller.callerKind === "mcp_client" ||
  caller.callerKind === "scheduled_task" ||
  caller.callerKind === "automated" ||
  caller.subject === "mcp-client" ||
  caller.subject === "scheduled-task" ||
  caller.subject?.startsWith("mcp-client") === true;

const hasPasswordField = (input: unknown): boolean =>
  isRecord(input) && Object.hasOwn(input, "password") && input.password !== undefined;

const validatePortabilityInput = (
  method: PortabilityRpcMethod,
  input: unknown,
): {
  readonly valid: boolean;
  readonly isSecretBearing: boolean;
  readonly carriesSecretMaterial: boolean;
} => {
  try {
    switch (method) {
      case PROVIDER_PORTABILITY_WS_METHODS.listEligibility:
      case PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts: {
        const hasPwd = hasPasswordField(input);
        return {
          valid: input === undefined || isRecord(input),
          isSecretBearing: hasPwd,
          carriesSecretMaterial: hasPwd,
        };
      }
      case PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation:
      case PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun: {
        const hasPwd = hasPasswordField(input);
        return {
          valid: isRecord(input),
          isSecretBearing: hasPwd,
          carriesSecretMaterial: hasPwd,
        };
      }
      case PROVIDER_PORTABILITY_WS_METHODS.exportArchive: {
        if (input === undefined) {
          return { valid: false, isSecretBearing: false, carriesSecretMaterial: false };
        }
        const decoded = decodeExportRequest(input);
        const hasPassword = hasPasswordField(input);
        if (hasPassword && !isValidPasswordCandidate((input as Record<string, unknown>).password)) {
          return { valid: false, isSecretBearing: true, carriesSecretMaterial: true };
        }
        const isSecretBearing =
          hasPassword ||
          decoded.selections.some(
            (selection) => selection.includeCredential || selection.includeSecretReferences,
          );
        return { valid: true, isSecretBearing, carriesSecretMaterial: isSecretBearing };
      }
      case PROVIDER_PORTABILITY_WS_METHODS.inspectArchive: {
        if (!isRecord(input)) {
          return { valid: false, isSecretBearing: true, carriesSecretMaterial: true };
        }
        if (Redacted.isRedacted(input.password)) {
          decodeInspectInputDecoded(input);
        } else {
          decodeInspectInputWire(input);
        }
        return { valid: true, isSecretBearing: true, carriesSecretMaterial: true };
      }
      case PROVIDER_PORTABILITY_WS_METHODS.cancelReview: {
        decodeCancelReviewInput(input);
        const hasPwd = hasPasswordField(input);
        return { valid: true, isSecretBearing: hasPwd, carriesSecretMaterial: hasPwd };
      }
      case PROVIDER_PORTABILITY_WS_METHODS.commitImport: {
        decodeCommitInput(input);
        const hasPwd = hasPasswordField(input);
        return { valid: true, isSecretBearing: hasPwd, carriesSecretMaterial: hasPwd };
      }
      case PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff:
        decodeHandoffPrepareInput(input);
        return {
          valid: true,
          isSecretBearing: true,
          carriesSecretMaterial: hasPasswordField(input),
        };
      case PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff:
        decodeHandoffConfirmInput(input);
        return { valid: true, isSecretBearing: true, carriesSecretMaterial: true };
      case PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant: {
        decodeGrantRequestInput(input);
        const hasPwd = hasPasswordField(input);
        return { valid: true, isSecretBearing: hasPwd, carriesSecretMaterial: hasPwd };
      }
      case PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant: {
        if (input === undefined) {
          return { valid: false, isSecretBearing: false, carriesSecretMaterial: false };
        }
        decodeGrantDecisionInput(input);
        const hasPwd = hasPasswordField(input);
        return { valid: true, isSecretBearing: hasPwd, carriesSecretMaterial: hasPwd };
      }
      case PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant: {
        decodeRevokeGrantInput(input);
        const hasPwd = hasPasswordField(input);
        return { valid: true, isSecretBearing: hasPwd, carriesSecretMaterial: hasPwd };
      }
      case PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount: {
        decodeUnlinkInput(input);
        const hasPwd = hasPasswordField(input);
        return { valid: true, isSecretBearing: hasPwd, carriesSecretMaterial: hasPwd };
      }
    }
  } catch {
    const hasPwd = hasPasswordField(input);
    return { valid: false, isSecretBearing: hasPwd, carriesSecretMaterial: hasPwd };
  }
};

/**
 * Computes the effective scope intersection across caller, host policy, peer link, and
 * optional grant restrictions. Never widens authority beyond any boundary.
 */
export function intersectPortabilityScopes(
  callerScopes: ReadonlyArray<AuthEnvironmentScope>,
  hostPolicyScopes: ReadonlyArray<AuthEnvironmentScope>,
  peerScopes: ReadonlyArray<AuthEnvironmentScope>,
  grantScopes?: ReadonlyArray<AuthEnvironmentScope>,
): ReadonlyArray<AuthEnvironmentScope> {
  const hostSet = new Set(hostPolicyScopes);
  const peerSet = new Set(peerScopes);
  const grantSet = grantScopes === undefined ? undefined : new Set(grantScopes);
  const seen = new Set<AuthEnvironmentScope>();
  const intersected: AuthEnvironmentScope[] = [];
  for (const scope of callerScopes) {
    if (
      !seen.has(scope) &&
      hostSet.has(scope) &&
      peerSet.has(scope) &&
      (grantSet === undefined || grantSet.has(scope))
    ) {
      seen.add(scope);
      intersected.push(scope);
    }
  }
  return intersected;
}

/**
 * Verifies that a route is confidential and endpoint-verified before carrying secrets,
 * passwords, or credential exchanges. Rejects plaintext non-loopback and unverified routes.
 */
export function isConfidentialVerifiedTransport(context: PortabilityTransportContext): boolean {
  const header = context.transportHeader?.trim().toLowerCase();
  if (header === "insecure" || header === "unverified") {
    return false;
  }
  if (context.isLoopback) {
    return true;
  }
  if (header !== undefined && header.length > 0) {
    if (header !== "https" && header !== "wss" && header !== "tls") {
      return false;
    }
  }
  return context.isTls && (context.peerVerified || context.relayVerified);
}

/**
 * Rejects any forbidden secret, password, token, or archive byte fields in automated results.
 */
export const assertNoSecretsInAutomatedResult = <T>(value: T): Effect.Effect<T, PortabilityError> =>
  Effect.try({
    try: () => {
      if (containsRedactedValue(value)) {
        throw new Error("Redacted value in automated portability result.");
      }
      assertNoForbiddenSecretFields(value);
      return value;
    },
    catch: () =>
      portabilityError(
        "unauthorized",
        "Automated portability results cannot contain secret or archive fields.",
      ),
  });

const portabilityError = (reason: "unauthorized" | "insecure_transport", message: string) =>
  new PortabilityError({
    reason,
    message,
    retryable: false,
  });

const checkOnwardDelegation = (
  method: PortabilityRpcMethod,
  input: unknown,
  caller: PortabilityCallerContext,
  targetAccount: PortabilityTargetAccountContext | undefined,
): PortabilityError | undefined => {
  if (isRecord(input) && input.allowOnwardDelegation === true) {
    return portabilityError(
      "unauthorized",
      "Onward delegation of linked accounts is not permitted.",
    );
  }
  const shouldCheckTarget =
    DELEGATION_SENSITIVE_METHODS.has(method) ||
    method === PROVIDER_PORTABILITY_WS_METHODS.exportArchive;
  if (!shouldCheckTarget || targetAccount === undefined) {
    return undefined;
  }
  if (targetAccount.isLinkedAccount === true) {
    return portabilityError(
      "unauthorized",
      "Onward delegation of linked accounts is not permitted.",
    );
  }
  if (
    targetAccount.hostEnvironmentId !== undefined &&
    caller.environmentId !== undefined &&
    targetAccount.hostEnvironmentId !== caller.environmentId
  ) {
    return portabilityError(
      "unauthorized",
      "Only the hosting environment may authorize or delegate this provider account.",
    );
  }
  return undefined;
};

/**
 * Enforces portability and linked-account trust boundaries: caller automation limits,
 * onward-delegation denial, confidential verified transport, intersected scopes, and
 * private interactive confirmation. Fails closed with redacted `PortabilityError`.
 */
export const authorizePortabilityOperation = Effect.fn(
  "PortabilityAuthorization.authorizeOperation",
)(function* ({
  method,
  input,
  caller,
  transport,
  requireInteractiveUser,
  targetAccount,
}: PortabilityOperationAuthorizationInput) {
  if (!isPortabilityMethod(method)) {
    return yield* portabilityError("unauthorized", "Unknown portability operation.");
  }

  const validation = validatePortabilityInput(method, input);
  if (!validation.valid) {
    return yield* portabilityError("unauthorized", "Invalid portability authorization input.");
  }

  const isAutomatedCaller = isAutomatedCallerContext(caller);
  if (
    isAutomatedCaller &&
    (!AUTOMATED_ALLOWED_METHODS.has(method) || validation.carriesSecretMaterial)
  ) {
    return yield* portabilityError(
      "unauthorized",
      "Automated callers may only read redacted portability status, run permitted linked work, or initiate review.",
    );
  }

  const resolvedTarget = targetAccount ?? caller.targetAccount;
  const delegationError = checkOnwardDelegation(method, input, caller, resolvedTarget);
  if (delegationError !== undefined) {
    return yield* delegationError;
  }

  if (validation.isSecretBearing && !isConfidentialVerifiedTransport(transport)) {
    return yield* portabilityError(
      "insecure_transport",
      "Secret-bearing portability operations require a confidential and verified transport.",
    );
  }

  const effectiveScopes = intersectPortabilityScopes(
    caller.scopes,
    caller.hostPolicyScopes ?? caller.scopes,
    caller.peerScopes ?? caller.scopes,
    caller.grantScopes,
  );

  const requiredScopes = yield* Effect.try({
    try: () => clientRpcRequiredScopes(method, input),
    catch: () => portabilityError("unauthorized", "Invalid portability authorization input."),
  });

  const missingScope = requiredScopes.find((scope) => !effectiveScopes.includes(scope));
  if (missingScope !== undefined) {
    return yield* portabilityError(
      "unauthorized",
      `The authenticated session is missing required scope: ${missingScope}.`,
    );
  }

  const needsInteractive = requireInteractiveUser ?? PRIVILEGED_INTERACTIVE_METHODS.has(method);
  if (needsInteractive && (isAutomatedCaller || caller.interactiveConfirmed !== true)) {
    return yield* portabilityError(
      "unauthorized",
      "Private interactive user confirmation is required for this portability operation.",
    );
  }

  return {
    method,
    effectiveScopes,
    requiredScopes,
    isAutomatedCaller,
    isSecretBearing: validation.isSecretBearing,
  } satisfies PortabilityAuthorizationDecision;
});
