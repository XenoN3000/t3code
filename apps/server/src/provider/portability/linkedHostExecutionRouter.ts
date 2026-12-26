import {
  AuthGrantScope,
  AuthOrchestrationOperateScope,
  type AuthEnvironmentScope,
} from "@t3tools/contracts/auth";
import {
  EnvironmentId,
  PositiveInt,
  ProjectId,
  RunId,
  ThreadId,
  TrimmedNonEmptyString,
} from "@t3tools/contracts/baseSchemas";
import type { ProviderOptionSelection } from "@t3tools/contracts/model";
import {
  OrchestrationV2LinkOrigin,
  OrchestrationV2ThreadReference,
} from "@t3tools/contracts/orchestrationV2";
import { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  isRuntimeModeAbove,
  ProviderInteractionMode,
  RuntimeMode,
} from "@t3tools/contracts/providerPolicy";
import {
  LinkedAccountGrantId,
  LinkedExecutionLocationDisclosure,
  LinkedExecutionMode,
  PortabilityError,
  PortabilityFallbackAlternative,
  PortabilityRedactedError,
  decodePortabilityPublicStrict,
  type LinkedProviderAccountGrant,
  type PortabilityErrorReason,
} from "@t3tools/contracts/providerPortability";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";

import { intersectPortabilityScopes } from "../../auth/PortabilityAuthorization.ts";
import {
  redactPortabilityError,
  sanitizePortabilityErrorMessage,
} from "./credentialPortability.ts";

const MAX_ERROR_MESSAGE_LENGTH = 512;
const MAX_WORKSPACE_PATH_LENGTH = 1024;
const MAX_LABEL_LENGTH = 128;
const REDACTED_PATH_MARKER = "[REDACTED_PATH]";
const UNIX_HOME_OR_SYSTEM_PATH_PATTERN =
  /(?:^|(?<=[\s"'(=]))(?:~\/|\/(?:Users|home|var|tmp|etc|opt|private|root)\/)[^\s"'),;]+/g;
const WINDOWS_PATH_PATTERN = /(?:^|(?<=[\s"'(=]))[A-Za-z]:\\[^\s"'),;]+/g;

const isAuthGrantScope = Schema.is(AuthGrantScope);

export const LinkedThreadOrigin = Schema.Struct({
  originEnvironmentId: EnvironmentId,
  originLabel: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  originThreadId: Schema.optionalKey(ThreadId),
  originThreadTitle: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
  threadReference: Schema.optionalKey(OrchestrationV2ThreadReference),
  linkOrigin: Schema.optionalKey(OrchestrationV2LinkOrigin),
});
export type LinkedThreadOrigin = typeof LinkedThreadOrigin.Type;

export const HostProjectDescriptor = Schema.Struct({
  projectId: ProjectId,
  title: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  workspacePath: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(1024))),
});
export type HostProjectDescriptor = typeof HostProjectDescriptor.Type;

export const HostExecutionLaunchedResult = Schema.Struct({
  status: Schema.Literal("launched"),
  grantId: LinkedAccountGrantId,
  hostEnvironmentId: EnvironmentId,
  hostLabel: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  hostInstanceId: ProviderInstanceId,
  bindingGeneration: PositiveInt,
  projectId: ProjectId,
  workspacePath: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(1024))),
  threadId: ThreadId,
  runId: Schema.optionalKey(Schema.NullOr(RunId)),
  effectiveScopes: Schema.Array(AuthGrantScope),
  effectiveRuntimeMode: RuntimeMode,
  threadOrigin: LinkedThreadOrigin,
  credentialsRemainOnHost: Schema.Literal(true),
});
export type HostExecutionLaunchedResult = typeof HostExecutionLaunchedResult.Type;

export const HostExecutionCheckoutUnavailableResult = Schema.Struct({
  status: Schema.Literal("checkout_unavailable"),
  reason: Schema.Literals(["project_not_found", "project_access_denied", "checkout_missing"]),
  grantId: LinkedAccountGrantId,
  hostEnvironmentId: EnvironmentId,
  hostLabel: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  hostInstanceId: ProviderInstanceId,
  requestedProjectId: ProjectId,
  permittedProjects: Schema.Array(HostProjectDescriptor),
  error: PortabilityRedactedError,
  alternatives: Schema.Array(PortabilityFallbackAlternative),
  explicitTransferRecommended: Schema.Literal(true),
  implicitTransferAttempted: Schema.Literal(false),
  localThreadMutated: Schema.Literal(false),
  credentialsRemainOnHost: Schema.Literal(true),
});
export type HostExecutionCheckoutUnavailableResult =
  typeof HostExecutionCheckoutUnavailableResult.Type;

export const HostExecutionLaunchResult = Schema.Union([
  HostExecutionLaunchedResult,
  HostExecutionCheckoutUnavailableResult,
]);
export type HostExecutionLaunchResult = typeof HostExecutionLaunchResult.Type;

const decodeDisclosureStrict = decodePortabilityPublicStrict(LinkedExecutionLocationDisclosure);
const decodeLaunchResultStrict = decodePortabilityPublicStrict(HostExecutionLaunchResult);
const decodeThreadOriginStrict = decodePortabilityPublicStrict(LinkedThreadOrigin);
const decodeHostProjectStrict = decodePortabilityPublicStrict(HostProjectDescriptor);

export type RuntimeModeCeilingPolicy = "clamp" | "reject";

export interface LinkedHostGrantLookupInput {
  readonly grantId: LinkedAccountGrantId;
  readonly consumerEnvironmentId: EnvironmentId;
  readonly hostEnvironmentId?: EnvironmentId | undefined;
}

export interface LinkedHostGrantVerification {
  readonly grant: LinkedProviderAccountGrant;
  readonly hostOnline: boolean;
  readonly hostPolicyScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly hostMaxRuntimeMode?: RuntimeMode | undefined;
  readonly peerScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly peerMaxRuntimeMode?: RuntimeMode | undefined;
  readonly localHostAuthSupported?: boolean | undefined;
  readonly localHostAuthUnavailableReason?: string | undefined;
}

export interface LinkedHostGrantVerifierPort {
  readonly verifyGrant: (
    input: LinkedHostGrantLookupInput,
  ) => Effect.Effect<Option.Option<LinkedHostGrantVerification>, PortabilityError>;
}

export interface HostProjectLookupInput {
  readonly hostEnvironmentId: EnvironmentId;
  readonly projectId: ProjectId;
  readonly callerScopes: ReadonlyArray<AuthGrantScope>;
}

export type HostProjectLookupOutcome =
  | {
      readonly status: "ready";
      readonly project: HostProjectDescriptor;
    }
  | {
      readonly status: "not_found";
    }
  | {
      readonly status: "access_denied";
    }
  | {
      readonly status: "checkout_missing";
      readonly project?: HostProjectDescriptor | undefined;
    };

export interface HostProjectLookupPort {
  readonly inspectProject: (
    input: HostProjectLookupInput,
  ) => Effect.Effect<HostProjectLookupOutcome, PortabilityError>;
  readonly listPermittedProjects: (input: {
    readonly hostEnvironmentId: EnvironmentId;
    readonly callerScopes: ReadonlyArray<AuthGrantScope>;
  }) => Effect.Effect<ReadonlyArray<HostProjectDescriptor>, PortabilityError>;
}

export type HostLaunchWorkspaceStrategy =
  | { readonly type: "root"; readonly branch?: string | undefined }
  | {
      readonly type: "existing_worktree";
      readonly worktreePath: string;
      readonly branch?: string | undefined;
    }
  | {
      readonly type: "worktree";
      readonly baseRef?: string | undefined;
      readonly branch?: string | undefined;
      readonly startFromOrigin?: boolean | undefined;
    };

export interface AuthorizedRemoteLaunchRequest {
  readonly grantId: LinkedAccountGrantId;
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly bindingGeneration: typeof PositiveInt.Type;
  readonly projectId: ProjectId;
  readonly title: string;
  readonly model: string;
  readonly modelOptions?: ReadonlyArray<ProviderOptionSelection> | undefined;
  readonly runtimeMode: RuntimeMode;
  readonly interactionMode: ProviderInteractionMode;
  readonly workspaceStrategy: HostLaunchWorkspaceStrategy;
  readonly message?: string | undefined;
  readonly clientRequestId?: string | undefined;
  readonly effectiveScopes: ReadonlyArray<AuthGrantScope>;
  readonly threadOrigin: LinkedThreadOrigin;
}

export interface AuthorizedRemoteLaunchResponse {
  readonly threadId: ThreadId;
  readonly runId?: RunId | null | undefined;
}

export interface AuthorizedRemoteLaunchPort {
  readonly launchHostThread: (
    request: AuthorizedRemoteLaunchRequest,
  ) => Effect.Effect<AuthorizedRemoteLaunchResponse, PortabilityError>;
}

export interface DiscloseExecutionLocationInput {
  readonly grantId: LinkedAccountGrantId;
  readonly consumerEnvironmentId: EnvironmentId;
  readonly selectedMode: LinkedExecutionMode;
  readonly consumerLabel?: string | undefined;
  readonly projectId?: ProjectId | undefined;
  readonly workspacePath?: string | undefined;
  readonly callerScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly redactValues?: ReadonlyArray<string> | undefined;
}

export interface LaunchHostExecutionInput {
  readonly grantId: LinkedAccountGrantId;
  readonly consumerEnvironmentId: EnvironmentId;
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly bindingGeneration: typeof PositiveInt.Type;
  readonly projectId: ProjectId;
  readonly title: string;
  readonly model: string;
  readonly modelOptions?: ReadonlyArray<ProviderOptionSelection> | undefined;
  readonly requestedRuntimeMode?: RuntimeMode | undefined;
  readonly ceilingPolicy?: RuntimeModeCeilingPolicy | undefined;
  readonly interactionMode?: ProviderInteractionMode | undefined;
  readonly workspaceStrategy?: HostLaunchWorkspaceStrategy | undefined;
  readonly message?: string | undefined;
  readonly clientRequestId?: string | undefined;
  readonly callerScopes: ReadonlyArray<AuthEnvironmentScope>;
  readonly hostPolicyScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly peerScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly requiredScopes?: ReadonlyArray<AuthGrantScope> | undefined;
  readonly hostMaxRuntimeMode?: RuntimeMode | undefined;
  readonly peerMaxRuntimeMode?: RuntimeMode | undefined;
  readonly threadOrigin?: LinkedThreadOrigin | undefined;
  readonly allowOnwardDelegation?: boolean | undefined;
  readonly redactValues?: ReadonlyArray<string> | undefined;
}

export class LinkedHostExecutionPorts extends Context.Service<
  LinkedHostExecutionPorts,
  {
    readonly grants: LinkedHostGrantVerifierPort;
    readonly hostProjects: HostProjectLookupPort;
    readonly remoteLaunch: AuthorizedRemoteLaunchPort;
  }
>()("t3/provider/portability/linkedHostExecutionRouter/LinkedHostExecutionPorts") {}

export class LinkedHostExecutionRouter extends Context.Service<
  LinkedHostExecutionRouter,
  {
    readonly discloseExecutionLocation: (
      input: DiscloseExecutionLocationInput,
    ) => Effect.Effect<LinkedExecutionLocationDisclosure, PortabilityError>;
    readonly launchHostExecution: (
      input: LaunchHostExecutionInput,
    ) => Effect.Effect<HostExecutionLaunchResult, PortabilityError>;
  }
>()("t3/provider/portability/linkedHostExecutionRouter") {}

function makePortabilityError(
  reason: PortabilityErrorReason,
  message: string,
  retryable = false,
): PortabilityError {
  return new PortabilityError({
    reason,
    message: message.slice(0, MAX_ERROR_MESSAGE_LENGTH),
    retryable,
  });
}

function sanitizeMessage(
  rawMessage: string,
  redactValues: ReadonlyArray<string> | undefined,
  fallbackMessage: string,
): string {
  const withoutPaths = rawMessage
    .replace(UNIX_HOME_OR_SYSTEM_PATH_PATTERN, REDACTED_PATH_MARKER)
    .replace(WINDOWS_PATH_PATTERN, REDACTED_PATH_MARKER);
  return sanitizePortabilityErrorMessage(withoutPaths, redactValues, fallbackMessage);
}

function normalizeOptionalLabel(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed || trimmed.length === 0) return undefined;
  return trimmed.slice(0, MAX_LABEL_LENGTH);
}

function normalizeOptionalWorkspacePath(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed || trimmed.length === 0) return undefined;
  return trimmed.slice(0, MAX_WORKSPACE_PATH_LENGTH);
}

function isGrantExpiredAt(grant: LinkedProviderAccountGrant, nowMs: number): boolean {
  if (grant.status === "expired") return true;
  if (grant.expiresAt === null) return false;
  const expiresAtMs = Date.parse(grant.expiresAt);
  return Number.isNaN(expiresAtMs) || expiresAtMs <= nowMs;
}

function isGrantRevoked(grant: LinkedProviderAccountGrant): boolean {
  return (
    grant.status === "revoked" ||
    grant.status === "pending_host_revocation" ||
    (grant.revokedAt !== undefined && grant.revokedAt !== null)
  );
}

function strictestRuntimeMode(
  ...candidates: ReadonlyArray<RuntimeMode | undefined>
): RuntimeMode | undefined {
  let strictest: RuntimeMode | undefined;
  for (const candidate of candidates) {
    if (candidate === undefined) continue;
    if (strictest === undefined || isRuntimeModeAbove(strictest, candidate)) {
      strictest = candidate;
    }
  }
  return strictest;
}

function resolveAvailableModes(
  verification: LinkedHostGrantVerification,
  nowMs: number,
): ReadonlyArray<LinkedExecutionMode> {
  const { grant } = verification;
  if (
    !verification.hostOnline ||
    grant.status === "host_offline" ||
    isGrantRevoked(grant) ||
    grant.status === "identity_changed" ||
    isGrantExpiredAt(grant, nowMs) ||
    grant.status !== "active"
  ) {
    return [];
  }
  const available: Array<LinkedExecutionMode> = [];
  if (grant.allowedExecutionModes.includes("host")) {
    available.push("host");
  }
  if (
    grant.allowedExecutionModes.includes("local_host_auth") &&
    verification.localHostAuthSupported !== false
  ) {
    available.push("local_host_auth");
  }
  return available;
}

function buildUnavailableDisclosureDetails(
  verification: LinkedHostGrantVerification,
  selectedMode: LinkedExecutionMode,
  availableModes: ReadonlyArray<LinkedExecutionMode>,
  nowMs: number,
  redactValues: ReadonlyArray<string> | undefined,
): {
  readonly unavailableReason: string;
  readonly alternatives: ReadonlyArray<PortabilityFallbackAlternative>;
} {
  const { grant } = verification;
  let unavailableReason: string;
  const alternatives: Array<PortabilityFallbackAlternative> = [];

  if (!verification.hostOnline || grant.status === "host_offline") {
    unavailableReason = "The account host is currently offline, so linked execution cannot start.";
    alternatives.push({
      kind: "retry",
      label: "Retry when host reconnects",
      description: "Wait for the account host to come online and re-verify the grant.",
    });
  } else if (isGrantRevoked(grant)) {
    unavailableReason = "This linked account grant has been revoked by the host.";
  } else if (grant.status === "identity_changed") {
    unavailableReason = "The host account identity changed; a new host authorization is required.";
  } else if (isGrantExpiredAt(grant, nowMs)) {
    unavailableReason = "This linked account grant has expired and requires renewal.";
  } else if (grant.status !== "active") {
    unavailableReason = "This linked account grant is not active.";
  } else if (selectedMode === "local_host_auth") {
    const rawReason =
      verification.localHostAuthUnavailableReason ??
      (grant.allowedExecutionModes.includes("local_host_auth")
        ? "The selected provider adapter or runtime version does not support local execution with host authorization."
        : "This host grant does not permit local execution with host authorization.");
    unavailableReason = sanitizeMessage(
      rawReason,
      redactValues,
      "Local execution with host authorization is unavailable for this account.",
    );
  } else {
    unavailableReason = "This host grant does not permit execution on the account host.";
  }

  if (availableModes.includes("host") && selectedMode !== "host") {
    alternatives.push({
      kind: "link_account",
      label: "Run on account host instead",
      description: "Execute the agent, tools, and workspace directly on the account host.",
      supportedExecutionModes: ["host"],
    });
  }
  if (availableModes.includes("local_host_auth") && selectedMode !== "local_host_auth") {
    alternatives.push({
      kind: "link_account",
      label: "Run locally with host authorization",
      description:
        "Keep tools and workspace local while authorizing approved model requests on the host.",
      supportedExecutionModes: ["local_host_auth"],
    });
  }

  alternatives.push(
    {
      kind: "sign_in",
      label: "Sign in locally",
      description: "Authenticate an independent provider account on this environment.",
    },
    {
      kind: "config_only_import",
      label: "Import safe configuration",
      description: "Copy non-secret settings without linking host execution.",
    },
  );

  return { unavailableReason, alternatives };
}

const buildThreadOrigin = Effect.fn("LinkedHostExecutionRouter.buildThreadOrigin")(function* (
  consumerEnvironmentId: EnvironmentId,
  origin: LinkedThreadOrigin | undefined,
) {
  if (origin !== undefined && origin.originEnvironmentId !== consumerEnvironmentId) {
    return yield* makePortabilityError(
      "unauthorized",
      "Thread origin environment does not match the consuming environment.",
    );
  }
  if (
    origin?.threadReference?.environmentId !== undefined &&
    origin.threadReference.environmentId !== consumerEnvironmentId
  ) {
    return yield* makePortabilityError(
      "unauthorized",
      "Thread reference environment does not match the consuming environment.",
    );
  }

  const threadReference =
    origin?.threadReference ??
    (origin?.originThreadId !== undefined
      ? {
          threadId: origin.originThreadId,
          environmentId: consumerEnvironmentId,
          ...(origin.originThreadTitle !== undefined ? { title: origin.originThreadTitle } : {}),
        }
      : undefined);

  const normalized = {
    originEnvironmentId: consumerEnvironmentId,
    ...(origin?.originLabel !== undefined ? { originLabel: origin.originLabel } : {}),
    ...(origin?.originThreadId !== undefined ? { originThreadId: origin.originThreadId } : {}),
    ...(origin?.originThreadTitle !== undefined
      ? { originThreadTitle: origin.originThreadTitle }
      : {}),
    ...(threadReference !== undefined ? { threadReference } : {}),
    ...(origin?.linkOrigin !== undefined ? { linkOrigin: origin.linkOrigin } : {}),
  };

  return yield* Effect.try({
    try: () => decodeThreadOriginStrict(normalized),
    catch: (cause) =>
      redactPortabilityError(cause, {
        fallbackReason: "unauthorized",
        fallbackMessage: "Invalid linked thread origin metadata.",
      }),
  });
});

function buildCheckoutUnavailableOutcome(input: {
  readonly reason: "project_not_found" | "project_access_denied" | "checkout_missing";
  readonly grant: LinkedProviderAccountGrant;
  readonly requestedProjectId: ProjectId;
  readonly permittedProjects: ReadonlyArray<HostProjectDescriptor>;
  readonly redactValues?: ReadonlyArray<string> | undefined;
}): Effect.Effect<HostExecutionCheckoutUnavailableResult, PortabilityError> {
  const { reason, grant, requestedProjectId, permittedProjects, redactValues } = input;

  const rawMessage =
    reason === "project_access_denied"
      ? "Caller is not authorized to access the selected host project. No files were transferred and the local thread was left unchanged."
      : reason === "checkout_missing"
        ? "The selected project checkout is missing on the account host. Select a permitted host project or use an explicit transfer flow; no files were transferred."
        : "The selected project was not found on the account host. Select a permitted host project or use an explicit transfer flow; no files were transferred.";

  const alternatives: Array<PortabilityFallbackAlternative> = [];
  if (permittedProjects.length > 0) {
    alternatives.push({
      kind: "link_account",
      label: "Select a permitted host project",
      description: `Choose one of ${permittedProjects.length} accessible host project(s) for host execution.`,
      supportedExecutionModes: ["host"],
    });
  }
  alternatives.push({
    kind: "single_owner_handoff",
    label: "Use explicit transfer flow",
    description:
      "Start an explicit thread handoff or repository clone on the host instead of launching against a missing checkout.",
  });

  const payload = {
    status: "checkout_unavailable" as const,
    reason,
    grantId: grant.grantId,
    hostEnvironmentId: grant.hostEnvironmentId,
    ...(normalizeOptionalLabel(grant.hostLabel) !== undefined
      ? { hostLabel: normalizeOptionalLabel(grant.hostLabel) }
      : {}),
    hostInstanceId: grant.hostInstanceId,
    requestedProjectId,
    permittedProjects: permittedProjects.map((project) => ({
      projectId: project.projectId,
      title: project.title,
      ...(normalizeOptionalWorkspacePath(project.workspacePath) !== undefined
        ? { workspacePath: normalizeOptionalWorkspacePath(project.workspacePath) }
        : {}),
    })),
    error: {
      code: reason,
      message: sanitizeMessage(rawMessage, redactValues, "Selected host checkout is unavailable."),
      retryable: false,
      remediation: alternatives[0],
    },
    alternatives,
    explicitTransferRecommended: true as const,
    implicitTransferAttempted: false as const,
    localThreadMutated: false as const,
    credentialsRemainOnHost: true as const,
  };

  return Effect.try({
    try: () => decodeLaunchResultStrict(payload) as HostExecutionCheckoutUnavailableResult,
    catch: (cause) =>
      redactPortabilityError(cause, {
        fallbackReason: "storage",
        fallbackMessage: "Failed to build redacted host checkout outcome.",
        ...(redactValues !== undefined ? { redactValues } : {}),
      }),
  });
}

const make = Effect.gen(function* () {
  const ports = yield* LinkedHostExecutionPorts;

  const verifyActiveHostGrant = Effect.fn("LinkedHostExecutionRouter.verifyActiveHostGrant")(
    function* (input: LaunchHostExecutionInput, nowMs: number) {
      if (input.allowOnwardDelegation === true) {
        return yield* makePortabilityError(
          "unauthorized",
          "Onward delegation of linked accounts is not permitted.",
        );
      }

      const maybeVerification = yield* ports.grants
        .verifyGrant({
          grantId: input.grantId,
          consumerEnvironmentId: input.consumerEnvironmentId,
          hostEnvironmentId: input.hostEnvironmentId,
        })
        .pipe(
          Effect.mapError((cause) =>
            redactPortabilityError(cause, {
              fallbackReason: "unauthorized",
              fallbackMessage: "Failed to verify linked account grant.",
              ...(input.redactValues !== undefined ? { redactValues: input.redactValues } : {}),
            }),
          ),
        );

      if (Option.isNone(maybeVerification)) {
        return yield* makePortabilityError(
          "unauthorized",
          "Linked account grant is missing or not authorized for this consumer.",
        );
      }

      const verification = maybeVerification.value;
      const { grant } = verification;

      if (!verification.hostOnline || grant.status === "host_offline") {
        return yield* makePortabilityError(
          "host_offline",
          "The account host is currently offline; host execution cannot start.",
          true,
        );
      }

      if (isGrantRevoked(grant)) {
        return yield* makePortabilityError(
          "grant_revoked",
          "Linked account grant has been revoked.",
        );
      }

      if (grant.status === "identity_changed") {
        return yield* makePortabilityError(
          "identity_changed",
          "Host account identity changed; re-authorization is required.",
        );
      }

      if (isGrantExpiredAt(grant, nowMs)) {
        return yield* makePortabilityError("grant_expired", "Linked account grant has expired.");
      }

      if (grant.status !== "active") {
        return yield* makePortabilityError("unauthorized", "Linked account grant is not active.");
      }

      if (grant.allowOnwardDelegation !== false) {
        return yield* makePortabilityError(
          "unauthorized",
          "Onward delegation of linked accounts is not permitted.",
        );
      }

      if (grant.consumer.environmentId !== input.consumerEnvironmentId) {
        return yield* makePortabilityError(
          "unauthorized",
          "Linked account grant does not match the consuming environment.",
        );
      }

      if (grant.hostEnvironmentId !== input.hostEnvironmentId) {
        return yield* makePortabilityError(
          "unauthorized",
          "Linked account grant does not match the selected host environment.",
        );
      }

      if (grant.hostInstanceId !== input.hostInstanceId) {
        return yield* makePortabilityError(
          "unauthorized",
          "Linked account grant does not match the pinned host provider instance.",
        );
      }

      if (grant.bindingGeneration !== input.bindingGeneration) {
        return yield* makePortabilityError(
          "unauthorized",
          "Linked account grant binding generation is stale; refresh link verification before launching.",
        );
      }

      if (!grant.allowedExecutionModes.includes("host")) {
        return yield* makePortabilityError(
          "unsupported_mode",
          "Linked account grant does not permit host execution.",
        );
      }

      return verification;
    },
  );

  const discloseExecutionLocation: LinkedHostExecutionRouter["Service"]["discloseExecutionLocation"] =
    Effect.fn("LinkedHostExecutionRouter.discloseExecutionLocation")(function* (input) {
      const nowMs = yield* Clock.currentTimeMillis;
      const maybeVerification = yield* ports.grants
        .verifyGrant({
          grantId: input.grantId,
          consumerEnvironmentId: input.consumerEnvironmentId,
        })
        .pipe(
          Effect.mapError((cause) =>
            redactPortabilityError(cause, {
              fallbackReason: "unauthorized",
              fallbackMessage: "Failed to verify linked account grant for disclosure.",
              ...(input.redactValues !== undefined ? { redactValues: input.redactValues } : {}),
            }),
          ),
        );

      if (Option.isNone(maybeVerification)) {
        return yield* makePortabilityError(
          "unauthorized",
          "Linked account grant is unavailable for this consumer environment.",
        );
      }

      const verification = maybeVerification.value;
      const { grant } = verification;
      if (grant.consumer.environmentId !== input.consumerEnvironmentId) {
        return yield* makePortabilityError(
          "unauthorized",
          "Linked account grant does not belong to this consumer environment.",
        );
      }

      const availableModes = resolveAvailableModes(verification, nowMs);
      const isHostSelected = input.selectedMode === "host";
      let resolvedWorkspacePath = normalizeOptionalWorkspacePath(input.workspacePath);

      if (
        isHostSelected &&
        availableModes.includes("host") &&
        input.projectId !== undefined &&
        resolvedWorkspacePath === undefined
      ) {
        const callerScopes = (input.callerScopes ?? grant.scopes).filter(isAuthGrantScope);
        const inspected = yield* ports.hostProjects
          .inspectProject({
            hostEnvironmentId: grant.hostEnvironmentId,
            projectId: input.projectId,
            callerScopes,
          })
          .pipe(Effect.orElseSucceed(() => undefined));
        if (inspected?.status === "ready") {
          resolvedWorkspacePath = normalizeOptionalWorkspacePath(inspected.project.workspacePath);
        }
      }

      const hostLabel = normalizeOptionalLabel(grant.hostLabel);
      const consumerLabel = normalizeOptionalLabel(input.consumerLabel);
      const executionEnvironmentLabel = isHostSelected ? hostLabel : consumerLabel;

      const unavailableDetails = availableModes.includes(input.selectedMode)
        ? undefined
        : buildUnavailableDisclosureDetails(
            verification,
            input.selectedMode,
            availableModes,
            nowMs,
            input.redactValues,
          );

      const disclosurePayload = {
        grantId: grant.grantId,
        selectedMode: input.selectedMode,
        availableModes: [...availableModes],
        hostEnvironmentId: grant.hostEnvironmentId,
        ...(hostLabel !== undefined ? { hostLabel } : {}),
        executionEnvironmentId: isHostSelected
          ? grant.hostEnvironmentId
          : input.consumerEnvironmentId,
        ...(executionEnvironmentLabel !== undefined ? { executionEnvironmentLabel } : {}),
        checkoutLocation: isHostSelected
          ? ("host_workspace" as const)
          : ("consumer_workspace" as const),
        ...(input.projectId !== undefined ? { projectId: input.projectId } : {}),
        ...(resolvedWorkspacePath !== undefined ? { workspacePath: resolvedWorkspacePath } : {}),
        modelExchangeFlowDescription: isHostSelected
          ? "Agent, tools, file edits, and thread history run on the account host; credentials remain on the host."
          : "Agent, tools, and workspace edits run in the consumer environment; only approved model prompts and tool results pass through the account host while credentials remain on the host.",
        credentialsRemainOnHost: true as const,
        ...(unavailableDetails !== undefined
          ? {
              unavailableReason: unavailableDetails.unavailableReason,
              alternatives: [...unavailableDetails.alternatives],
            }
          : { alternatives: [] }),
      };

      return yield* Effect.try({
        try: () => decodeDisclosureStrict(disclosurePayload),
        catch: (cause) =>
          redactPortabilityError(cause, {
            fallbackReason: "storage",
            fallbackMessage: "Failed to build execution location disclosure.",
            ...(input.redactValues !== undefined ? { redactValues: input.redactValues } : {}),
          }),
      });
    });

  const launchHostExecution: LinkedHostExecutionRouter["Service"]["launchHostExecution"] =
    Effect.fn("LinkedHostExecutionRouter.launchHostExecution")(function* (input) {
      const nowMs = yield* Clock.currentTimeMillis;
      const verification = yield* verifyActiveHostGrant(input, nowMs);
      const { grant } = verification;

      const hostPolicyScopes =
        input.hostPolicyScopes ?? verification.hostPolicyScopes ?? input.callerScopes;
      const peerScopes = input.peerScopes ?? verification.peerScopes ?? input.callerScopes;
      const effectiveScopes = intersectPortabilityScopes(
        input.callerScopes,
        hostPolicyScopes,
        peerScopes,
        grant.scopes,
      ).filter(isAuthGrantScope);

      const requiredScopes = input.requiredScopes ?? [AuthOrchestrationOperateScope];
      const missingScope = requiredScopes.find((scope) => !effectiveScopes.includes(scope));
      if (missingScope !== undefined) {
        return yield* makePortabilityError(
          "unauthorized",
          `Caller, host policy, or grant is missing required scope: ${missingScope}.`,
        );
      }

      const ceiling = strictestRuntimeMode(
        grant.maxRuntimeMode,
        input.hostMaxRuntimeMode ?? verification.hostMaxRuntimeMode,
        input.peerMaxRuntimeMode ?? verification.peerMaxRuntimeMode,
      );
      const requestedMode = input.requestedRuntimeMode ?? ceiling ?? "approval-required";
      const ceilingPolicy = input.ceilingPolicy ?? "clamp";

      let effectiveRuntimeMode: RuntimeMode = requestedMode;
      if (isRuntimeModeAbove(requestedMode, ceiling) && ceiling !== undefined) {
        if (ceilingPolicy === "reject") {
          return yield* makePortabilityError(
            "unauthorized",
            `Requested runtime mode ${requestedMode} exceeds the effective permission ceiling ${ceiling}.`,
          );
        }
        effectiveRuntimeMode = ceiling;
      }

      const threadOrigin = yield* buildThreadOrigin(
        input.consumerEnvironmentId,
        input.threadOrigin,
      );

      const projectInspection = yield* ports.hostProjects
        .inspectProject({
          hostEnvironmentId: grant.hostEnvironmentId,
          projectId: input.projectId,
          callerScopes: effectiveScopes,
        })
        .pipe(
          Effect.mapError((cause) =>
            redactPortabilityError(cause, {
              fallbackReason: "storage",
              fallbackMessage: "Failed to verify host project checkout.",
              ...(input.redactValues !== undefined ? { redactValues: input.redactValues } : {}),
            }),
          ),
        );

      if (projectInspection.status !== "ready") {
        const permittedProjects = yield* ports.hostProjects
          .listPermittedProjects({
            hostEnvironmentId: grant.hostEnvironmentId,
            callerScopes: effectiveScopes,
          })
          .pipe(Effect.orElseSucceed(() => []));

        const validatedPermitted = permittedProjects.flatMap((project) => {
          try {
            return [decodeHostProjectStrict(project)];
          } catch {
            return [];
          }
        });

        const checkoutReason =
          projectInspection.status === "access_denied"
            ? "project_access_denied"
            : projectInspection.status === "checkout_missing"
              ? "checkout_missing"
              : "project_not_found";

        return yield* buildCheckoutUnavailableOutcome({
          reason: checkoutReason,
          grant,
          requestedProjectId: input.projectId,
          permittedProjects: validatedPermitted,
          redactValues: input.redactValues,
        });
      }

      const confirmedProject = yield* Effect.try({
        try: () => decodeHostProjectStrict(projectInspection.project),
        catch: (cause) =>
          redactPortabilityError(cause, {
            fallbackReason: "storage",
            fallbackMessage: "Host project descriptor failed validation.",
            ...(input.redactValues !== undefined ? { redactValues: input.redactValues } : {}),
          }),
      });

      const launched = yield* ports.remoteLaunch
        .launchHostThread({
          grantId: grant.grantId,
          hostEnvironmentId: grant.hostEnvironmentId,
          hostInstanceId: grant.hostInstanceId,
          bindingGeneration: grant.bindingGeneration,
          projectId: confirmedProject.projectId,
          title: input.title,
          model: input.model,
          ...(input.modelOptions !== undefined ? { modelOptions: input.modelOptions } : {}),
          runtimeMode: effectiveRuntimeMode,
          interactionMode: input.interactionMode ?? "default",
          workspaceStrategy: input.workspaceStrategy ?? { type: "root" },
          ...(input.message !== undefined ? { message: input.message } : {}),
          ...(input.clientRequestId !== undefined
            ? { clientRequestId: input.clientRequestId }
            : {}),
          effectiveScopes,
          threadOrigin,
        })
        .pipe(
          Effect.mapError((cause) =>
            redactPortabilityError(cause, {
              fallbackReason: "storage",
              fallbackMessage: "Authorized host thread launch failed without switching accounts.",
              ...(input.redactValues !== undefined ? { redactValues: input.redactValues } : {}),
            }),
          ),
        );

      const hostLabel = normalizeOptionalLabel(grant.hostLabel);
      const workspacePath = normalizeOptionalWorkspacePath(confirmedProject.workspacePath);
      const resultPayload = {
        status: "launched" as const,
        grantId: grant.grantId,
        hostEnvironmentId: grant.hostEnvironmentId,
        ...(hostLabel !== undefined ? { hostLabel } : {}),
        hostInstanceId: grant.hostInstanceId,
        bindingGeneration: grant.bindingGeneration,
        projectId: confirmedProject.projectId,
        ...(workspacePath !== undefined ? { workspacePath } : {}),
        threadId: launched.threadId,
        ...(launched.runId !== undefined ? { runId: launched.runId } : {}),
        effectiveScopes,
        effectiveRuntimeMode,
        threadOrigin,
        credentialsRemainOnHost: true as const,
      };

      return yield* Effect.try({
        try: () => decodeLaunchResultStrict(resultPayload),
        catch: (cause) =>
          redactPortabilityError(cause, {
            fallbackReason: "storage",
            fallbackMessage: "Host execution launch result failed validation.",
            ...(input.redactValues !== undefined ? { redactValues: input.redactValues } : {}),
          }),
      });
    });

  return LinkedHostExecutionRouter.of({
    discloseExecutionLocation,
    launchHostExecution,
  });
});

export const layer = Layer.effect(LinkedHostExecutionRouter, make);
