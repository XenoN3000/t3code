import {
  IsoDateTime,
  RunId,
  type EnvironmentId,
  type ThreadId,
  type TurnId,
} from "@t3tools/contracts/baseSchemas";
import type { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  LinkedAccountGrantId,
  LinkedLocalModelRunAuthorization,
  PortabilityError,
  decodePortabilityPublicStrict,
  type LinkedProviderAccountGrant,
  type PortabilityErrorReason,
} from "@t3tools/contracts/providerPortability";
import type { ProviderSetupError } from "@t3tools/contracts/providerSetup";
import type {
  ProviderPortabilityLocalHostAuthInput,
  ProviderPortabilityLocalHostAuthResult,
} from "@t3tools/provider-core/server/portability";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Predicate from "effect/Predicate";
import * as Ref from "effect/Ref";
import * as Semaphore from "effect/Semaphore";
import * as Stream from "effect/Stream";
import * as SecureRandom from "effect/crypto/SecureRandom";

import { redactPortabilityError } from "./credentialPortability.ts";

export const DEFAULT_LOCAL_HOST_AUTH_RUN_TTL = Duration.minutes(15);
export const MAX_LOCAL_HOST_AUTH_RUN_TTL = Duration.hours(1);
export const DEFAULT_MAX_CONCURRENT_RUNS_PER_ACCOUNT = 2;
export const DEFAULT_MAX_STREAMING_BYTES = 1024 * 1024;
export const MAX_ALLOWED_STREAMING_BYTES = 16 * 1024 * 1024;

const MAX_ERROR_MESSAGE_LENGTH = 512;
const MAX_UNKNOWN_CHUNK_BYTES = 64 * 1024;

const utf8Encoder = new TextEncoder();
const decodeRunAuthorizationStrict = decodePortabilityPublicStrict(
  LinkedLocalModelRunAuthorization,
);

const FORBIDDEN_PAYLOAD_REQUEST_PATTERNS = [
  "credential",
  "credentials",
  "export_credential",
  "export_secret",
  "get_token",
  "refresh_token",
  "access_token",
  "api_key",
  "apikey",
  "private_key",
  "secret",
  "read_host_file",
  "host_files",
  "exec_shell",
  "shell_command",
];

const FORBIDDEN_PAYLOAD_BOOLEAN_FLAGS = [
  "requestCredentials",
  "includeCredentials",
  "exportCredentials",
  "exportSecrets",
  "returnToken",
  "returnApiKey",
  "exposeHostFiles",
  "executeOnHostShell",
] as const;

const FORBIDDEN_PAYLOAD_OVERRIDE_KEYS = [
  "destinationUrl",
  "targetUrl",
  "redirectUrl",
  "baseUrl",
  "headers",
  "forwardHeaders",
  "authorization",
] as const;

export type LocalHostAuthLinkState = "active" | "revoked" | "host_offline" | "identity_changed";

export type LocalHostAuthRunStatus =
  | "authorized"
  | "running"
  | "completed"
  | "cancelled"
  | "revoked"
  | "host_offline"
  | "expired"
  | "failed";

export type LocalHostAuthRequestKind =
  | "model_exchange"
  | "credential_export"
  | "token_request"
  | "secret_read"
  | "arbitrary_request";

export interface LocalHostAuthLocalWorkspaceContext {
  readonly workspaceRoot?: string | undefined;
  readonly localEdits?: ReadonlyArray<string> | undefined;
  readonly localToolCalls?: ReadonlyArray<string> | undefined;
  readonly historyStorage?: "consumer_local" | undefined;
}

export interface LocalHostAuthCheckGrantInput {
  readonly grantId: LinkedAccountGrantId;
  readonly consumerEnvironmentId: EnvironmentId;
}

export interface HostIdentityCheckInput {
  readonly grantId: LinkedAccountGrantId;
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly expectedBindingGeneration: number;
}

export interface HostIdentityCheckResult {
  readonly reachable: boolean;
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly bindingGeneration: number;
  readonly identityMatches: boolean;
  readonly reason?: string | undefined;
}

export interface HostCredentialRenewalInput {
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly bindingGeneration: number;
  readonly grantId: LinkedAccountGrantId;
  readonly reason: "token_expired" | "explicit_renewal";
}

export interface HostCredentialRenewalResult {
  readonly bindingGeneration: number;
  readonly renewedAt?: IsoDateTime | undefined;
}

export interface HostResolvedConfig<Config = unknown> {
  readonly config: Config;
  readonly hostConfiguredEndpointOrigin?: string | undefined;
}

export interface ResolveHostConfigInput {
  readonly grantId: LinkedAccountGrantId;
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly driver: ProviderDriverKind;
  readonly authMethodId?: string | undefined;
  readonly bindingGeneration: number;
}

export interface AuthorizeLocalHostRunInput {
  readonly grantId: LinkedAccountGrantId;
  readonly consumerEnvironmentId: EnvironmentId;
  readonly hostEnvironmentId?: EnvironmentId | undefined;
  readonly hostInstanceId: ProviderInstanceId;
  readonly bindingGeneration: number;
  readonly runId?: RunId | undefined;
  readonly threadId: ThreadId;
  readonly turnId?: TurnId | undefined;
  readonly driver: ProviderDriverKind;
  readonly authMethodId?: string | undefined;
  readonly approvedModel: string;
  readonly allowedModels?: ReadonlyArray<string> | undefined;
  readonly hostConfiguredEndpointOrigin?: string | undefined;
  readonly maxStreamingBytes?: number | undefined;
  readonly ttl?: Duration.Input | undefined;
  readonly allowArbitraryUrls?: boolean | undefined;
  readonly allowHeaderForwarding?: boolean | undefined;
  readonly allowOnwardDelegation?: boolean | undefined;
}

export interface LocalHostAuthExecutionRequest {
  readonly model: string;
  readonly requestKind?: LocalHostAuthRequestKind | undefined;
  readonly payload: unknown;
  readonly destinationUrl?: string | undefined;
  readonly targetUrl?: string | undefined;
  readonly endpointOrigin?: string | undefined;
  readonly redirectUrl?: string | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly forwardHeaders?: Readonly<Record<string, string>> | undefined;
  readonly localWorkspaceContext?: LocalHostAuthLocalWorkspaceContext | undefined;
}

export interface ExecuteAuthorizedStreamOptions {
  readonly renewBeforeExecute?: boolean | undefined;
}

export interface LocalHostAuthRunStatusSnapshot {
  readonly runId: RunId;
  readonly grantId: LinkedAccountGrantId;
  readonly hostEnvironmentId: EnvironmentId;
  readonly consumerEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly bindingGeneration: number;
  readonly status: LocalHostAuthRunStatus;
  readonly outcomeConfirmed: boolean;
  readonly billedRequestAttempted: boolean;
  readonly bytesStreamed: number;
  readonly cancelled: boolean;
  readonly lastError?: {
    readonly reason: PortabilityErrorReason;
    readonly message: string;
    readonly retryable: boolean;
  };
}

export interface RevokeGrantResult {
  readonly grantId: LinkedAccountGrantId;
  readonly interruptedRunIds: ReadonlyArray<RunId>;
  readonly status: "revoked";
}

export interface ReportRouteDropInput {
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly grantId?: LinkedAccountGrantId | undefined;
  readonly reason?: string | undefined;
}

export interface RouteDropResult {
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly affectedGrantIds: ReadonlyArray<LinkedAccountGrantId>;
  readonly unconfirmedRunIds: ReadonlyArray<RunId>;
}

export interface VerifyReconnectHostIdentityInput {
  readonly grantId: LinkedAccountGrantId;
  readonly consumerEnvironmentId: EnvironmentId;
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly expectedBindingGeneration: number;
}

export interface ReconciledRunSummary {
  readonly runId: RunId;
  readonly status: LocalHostAuthRunStatus;
  readonly outcomeConfirmed: boolean;
  readonly requiresUserDecision: boolean;
}

export interface ReconnectVerificationResult {
  readonly verified: true;
  readonly grantId: LinkedAccountGrantId;
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly bindingGeneration: number;
  readonly linkState: "active";
  readonly reconciledRuns: ReadonlyArray<ReconciledRunSummary>;
}

export interface LocalHostAuthServiceOptions {
  readonly maxConcurrentRunsPerAccount?: number | undefined;
  readonly defaultRunTtl?: Duration.Input | undefined;
  readonly maxRunTtl?: Duration.Input | undefined;
  readonly defaultMaxStreamingBytes?: number | undefined;
  readonly maxAllowedStreamingBytes?: number | undefined;
}

/** Injectable host-side ports required by `LocalHostAuthService`. */
export class LocalHostAuthPorts extends Context.Service<
  LocalHostAuthPorts,
  {
    readonly checkGrant: (
      input: LocalHostAuthCheckGrantInput,
    ) => Effect.Effect<LinkedProviderAccountGrant | null, PortabilityError>;
    readonly executeLocalHostAuth: (
      input: ProviderPortabilityLocalHostAuthInput<unknown>,
    ) => Effect.Effect<
      ProviderPortabilityLocalHostAuthResult,
      PortabilityError | ProviderSetupError
    >;
    readonly renewCredential?:
      | ((
          input: HostCredentialRenewalInput,
        ) => Effect.Effect<HostCredentialRenewalResult, PortabilityError>)
      | undefined;
    readonly checkHostIdentity?:
      | ((
          input: HostIdentityCheckInput,
        ) => Effect.Effect<HostIdentityCheckResult, PortabilityError>)
      | undefined;
    readonly resolveHostConfig?:
      | ((
          input: ResolveHostConfigInput,
        ) => Effect.Effect<HostResolvedConfig<unknown>, PortabilityError>)
      | undefined;
    readonly maxConcurrentRunsPerAccount?: number | undefined;
    readonly redactValues?: ReadonlyArray<string> | undefined;
  }
>()("t3/provider/portability/localHostAuthService/LocalHostAuthPorts") {}

/** Service enforcing run-bound authorization, isolation, and failure semantics for local execution. */
export class LocalHostAuthService extends Context.Service<
  LocalHostAuthService,
  {
    readonly authorizeRun: (
      input: AuthorizeLocalHostRunInput,
    ) => Effect.Effect<LinkedLocalModelRunAuthorization, PortabilityError>;
    readonly executeAuthorizedStream: (
      runAuthId: RunId,
      request: LocalHostAuthExecutionRequest,
      options?: ExecuteAuthorizedStreamOptions,
    ) => Stream.Stream<unknown, PortabilityError>;
    readonly cancelRun: (
      runAuthId: RunId,
      reason?: string,
    ) => Effect.Effect<LocalHostAuthRunStatusSnapshot, PortabilityError>;
    readonly revokeGrant: (
      grantId: LinkedAccountGrantId,
      reason?: string,
    ) => Effect.Effect<RevokeGrantResult, PortabilityError>;
    readonly revokeConsumer: (
      grantId: LinkedAccountGrantId,
      reason?: string,
    ) => Effect.Effect<RevokeGrantResult, PortabilityError>;
    readonly reportRouteDrop: (
      input: ReportRouteDropInput,
    ) => Effect.Effect<RouteDropResult, PortabilityError>;
    readonly verifyReconnectHostIdentity: (
      input: VerifyReconnectHostIdentityInput,
    ) => Effect.Effect<ReconnectVerificationResult, PortabilityError>;
    readonly coordinateCredentialRenewal: (
      input: HostCredentialRenewalInput,
    ) => Effect.Effect<HostCredentialRenewalResult, PortabilityError>;
    readonly getRunStatus: (
      runAuthId: RunId,
    ) => Effect.Effect<LocalHostAuthRunStatusSnapshot, PortabilityError>;
  }
>()("t3/provider/portability/localHostAuthService") {}

interface ActiveExecutionHandles {
  readonly abortController: AbortController;
  readonly interruptDeferred: Deferred.Deferred<never, PortabilityError>;
}

interface InternalRunRecord {
  readonly authorization: LinkedLocalModelRunAuthorization;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  readonly status: LocalHostAuthRunStatus;
  readonly outcomeConfirmed: boolean;
  readonly billedRequestAttempted: boolean;
  readonly bytesStreamed: number;
  readonly activeHandles: ActiveExecutionHandles | null;
  readonly lastError?: {
    readonly reason: PortabilityErrorReason;
    readonly message: string;
    readonly retryable: boolean;
  };
}

interface InFlightRenewalEntry {
  readonly deferred: Deferred.Deferred<HostCredentialRenewalResult, PortabilityError>;
}

interface InternalServiceState {
  readonly runs: Map<string, InternalRunRecord>;
  readonly linkStates: Map<string, LocalHostAuthLinkState>;
  readonly offlineHosts: Set<string>;
  readonly revokedGrants: Set<string>;
  readonly accountSemaphores: Map<string, Semaphore.Semaphore>;
  readonly inFlightRenewals: Map<string, InFlightRenewalEntry>;
  readonly completedRenewals: Map<string, HostCredentialRenewalResult>;
}

function makeError(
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

function formatIso(epochMs: number): IsoDateTime {
  return IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(epochMs)));
}

function parseIsoMs(iso: IsoDateTime): number | undefined {
  try {
    return DateTime.toEpochMillis(DateTime.makeUnsafe(iso));
  } catch {
    return undefined;
  }
}

function accountKey(hostEnvironmentId: EnvironmentId, hostInstanceId: ProviderInstanceId): string {
  return `${hostEnvironmentId}:${hostInstanceId}`;
}

function renewalKey(
  hostEnvironmentId: EnvironmentId,
  hostInstanceId: ProviderInstanceId,
  bindingGeneration: number,
): string {
  return `${hostEnvironmentId}:${hostInstanceId}:${bindingGeneration}`;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function measureChunkBytes(chunk: unknown): number {
  if (typeof chunk === "string") {
    return utf8Encoder.encode(chunk).byteLength;
  }
  if (chunk instanceof Uint8Array) {
    return chunk.byteLength;
  }
  try {
    const serialized = JSON.stringify(chunk);
    return serialized === undefined ? 0 : utf8Encoder.encode(serialized).byteLength;
  } catch {
    return MAX_UNKNOWN_CHUNK_BYTES;
  }
}

function toSnapshot(record: InternalRunRecord): LocalHostAuthRunStatusSnapshot {
  return {
    runId: record.authorization.runId,
    grantId: record.authorization.grantId,
    hostEnvironmentId: record.authorization.hostEnvironmentId,
    consumerEnvironmentId: record.authorization.consumerEnvironmentId,
    hostInstanceId: record.authorization.hostInstanceId,
    bindingGeneration: record.authorization.bindingGeneration,
    status: record.status,
    outcomeConfirmed: record.outcomeConfirmed,
    billedRequestAttempted: record.billedRequestAttempted,
    bytesStreamed: record.bytesStreamed,
    cancelled: record.authorization.cancelled,
    ...(record.lastError !== undefined ? { lastError: record.lastError } : {}),
  };
}

function mapPortabilityFailure(
  error: unknown,
  fallbackReason: PortabilityErrorReason,
  fallbackMessage: string,
  redactValues: ReadonlyArray<string>,
): PortabilityError {
  if (Predicate.isTagged(error, "PortabilityError")) {
    return redactPortabilityError(error, {
      fallbackReason,
      fallbackMessage,
      redactValues,
    });
  }
  return redactPortabilityError(error, {
    fallbackReason,
    fallbackMessage,
    redactValues,
  });
}

function validateGrantForLocalHostAuth(
  grant: LinkedProviderAccountGrant | null,
  expected: {
    readonly consumerEnvironmentId: EnvironmentId;
    readonly hostEnvironmentId?: EnvironmentId | undefined;
    readonly hostInstanceId: ProviderInstanceId;
    readonly bindingGeneration: number;
    readonly driver: ProviderDriverKind;
  },
  nowMs: number,
): PortabilityError | LinkedProviderAccountGrant {
  if (grant === null) {
    return makeError("unauthorized", "Linked account grant was not found.");
  }
  if (grant.allowOnwardDelegation !== false) {
    return makeError("unauthorized", "Onward delegation is forbidden for linked accounts.");
  }
  switch (grant.status) {
    case "active":
      break;
    case "revoked":
    case "pending_host_revocation":
      return makeError("grant_revoked", "Linked account grant has been revoked.");
    case "expired":
      return makeError("grant_expired", "Linked account grant has expired.");
    case "host_offline":
      return makeError("host_offline", "Account host is currently offline.", false);
    case "identity_changed":
      return makeError("identity_changed", "Account host identity has changed.", false);
    case "pending":
      return makeError("unauthorized", "Linked account grant is pending host approval.");
  }
  if (!grant.allowedExecutionModes.includes("local_host_auth")) {
    return makeError(
      "unsupported_mode",
      "Linked account grant does not authorize local_host_auth execution.",
    );
  }
  if (grant.consumer.environmentId !== expected.consumerEnvironmentId) {
    return makeError("unauthorized", "Grant consumer environment does not match caller.");
  }
  if (
    expected.hostEnvironmentId !== undefined &&
    grant.hostEnvironmentId !== expected.hostEnvironmentId
  ) {
    return makeError("unauthorized", "Grant host environment does not match request.");
  }
  if (grant.hostInstanceId !== expected.hostInstanceId) {
    return makeError("unauthorized", "Grant host provider instance does not match request.");
  }
  if (grant.driver !== expected.driver) {
    return makeError("unauthorized", "Grant provider driver does not match request.");
  }
  if (grant.bindingGeneration !== expected.bindingGeneration) {
    return makeError(
      "identity_changed",
      "Linked account binding generation changed; re-verification is required.",
    );
  }
  if (grant.expiresAt !== null) {
    const expiresAtMs = parseIsoMs(grant.expiresAt);
    if (expiresAtMs === undefined || expiresAtMs <= nowMs) {
      return makeError("grant_expired", "Linked account grant has expired.");
    }
  }
  return grant;
}

function inspectPayloadPolicyViolation(payload: unknown): PortabilityError | undefined {
  if (!isPlainRecord(payload)) return undefined;

  for (const overrideKey of FORBIDDEN_PAYLOAD_OVERRIDE_KEYS) {
    if (payload[overrideKey] !== undefined) {
      return makeError(
        "unauthorized",
        "Request payload cannot override destination URLs or forwarded headers.",
      );
    }
  }

  for (const flagKey of FORBIDDEN_PAYLOAD_BOOLEAN_FLAGS) {
    if (payload[flagKey] === true) {
      return makeError(
        "unauthorized",
        "Requests for long-lived credentials, tokens, or host tools are forbidden.",
      );
    }
  }

  for (const selectorKey of ["action", "operation", "type", "kind", "intent"] as const) {
    const rawValue = payload[selectorKey];
    if (typeof rawValue !== "string") continue;
    const normalized = rawValue.trim().toLowerCase();
    if (FORBIDDEN_PAYLOAD_REQUEST_PATTERNS.some((pattern) => normalized.includes(pattern))) {
      return makeError(
        "unauthorized",
        "Requests for long-lived credentials, tokens, or host tools are forbidden.",
      );
    }
  }

  return undefined;
}

function validateExecutionRequest(
  request: LocalHostAuthExecutionRequest,
  authorization: LinkedLocalModelRunAuthorization,
): PortabilityError | undefined {
  if (request.requestKind !== undefined && request.requestKind !== "model_exchange") {
    return makeError(
      "unauthorized",
      "Only model_exchange requests are permitted under run-bound local host authorization.",
    );
  }

  if (request.model.trim() !== authorization.approvedModel) {
    return makeError(
      "unauthorized",
      "Requested model does not match the approved model for this run authorization.",
    );
  }

  if (
    request.destinationUrl !== undefined ||
    request.targetUrl !== undefined ||
    request.redirectUrl !== undefined
  ) {
    return makeError(
      "unauthorized",
      "Arbitrary destination URLs and redirects are forbidden for local host authorization.",
    );
  }

  if (request.endpointOrigin !== undefined) {
    if (
      authorization.hostConfiguredEndpointOrigin === undefined ||
      request.endpointOrigin.trim() !== authorization.hostConfiguredEndpointOrigin
    ) {
      return makeError(
        "unauthorized",
        "Endpoint origin override does not match the host-configured destination.",
      );
    }
  }

  if (request.headers !== undefined || request.forwardHeaders !== undefined) {
    return makeError(
      "unauthorized",
      "Header forwarding is forbidden for local host authorization.",
    );
  }

  return inspectPayloadPolicyViolation(request.payload);
}

function normalizeEndpointOrigin(origin: string | undefined): string | undefined {
  if (origin === undefined) return undefined;
  const trimmed = origin.trim();
  if (trimmed.length === 0) return undefined;
  const parsed = new URL(trimmed);
  if (
    (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
    parsed.username ||
    parsed.password
  ) {
    throw new Error("Invalid endpoint origin");
  }
  return parsed.origin;
}

const makeLocalHostAuthService = Effect.fn("LocalHostAuthService.make")(function* (
  options?: LocalHostAuthServiceOptions,
) {
  const ports = yield* LocalHostAuthPorts;
  const random = yield* SecureRandom.SecureRandom;
  const redactValues = ports.redactValues ?? [];

  const maxConcurrentRunsPerAccount = Math.max(
    1,
    Math.floor(
      options?.maxConcurrentRunsPerAccount ??
        ports.maxConcurrentRunsPerAccount ??
        DEFAULT_MAX_CONCURRENT_RUNS_PER_ACCOUNT,
    ),
  );
  const defaultRunTtlMs = Math.max(
    1,
    Duration.toMillis(
      Duration.fromInputUnsafe(options?.defaultRunTtl ?? DEFAULT_LOCAL_HOST_AUTH_RUN_TTL),
    ),
  );
  const maxRunTtlMs = Math.max(
    defaultRunTtlMs,
    Duration.toMillis(Duration.fromInputUnsafe(options?.maxRunTtl ?? MAX_LOCAL_HOST_AUTH_RUN_TTL)),
  );
  const defaultMaxStreamingBytes = Math.max(
    1,
    Math.floor(options?.defaultMaxStreamingBytes ?? DEFAULT_MAX_STREAMING_BYTES),
  );
  const maxAllowedStreamingBytes = Math.max(
    defaultMaxStreamingBytes,
    Math.floor(options?.maxAllowedStreamingBytes ?? MAX_ALLOWED_STREAMING_BYTES),
  );

  const stateRef = yield* Ref.make<InternalServiceState>({
    runs: new Map(),
    linkStates: new Map(),
    offlineHosts: new Set(),
    revokedGrants: new Set(),
    accountSemaphores: new Map(),
    inFlightRenewals: new Map(),
    completedRenewals: new Map(),
  });

  const getAccountSemaphore = Effect.fnUntraced(function* (
    hostEnvironmentId: EnvironmentId,
    hostInstanceId: ProviderInstanceId,
  ) {
    const key = accountKey(hostEnvironmentId, hostInstanceId);
    const existing = (yield* Ref.get(stateRef)).accountSemaphores.get(key);
    if (existing !== undefined) {
      return existing;
    }
    const created = yield* Semaphore.make(maxConcurrentRunsPerAccount);
    return yield* Ref.modify(stateRef, (state) => {
      const current = state.accountSemaphores.get(key);
      if (current !== undefined) {
        return [current, state] as const;
      }
      const nextSemaphores = new Map(state.accountSemaphores);
      nextSemaphores.set(key, created);
      return [created, { ...state, accountSemaphores: nextSemaphores }] as const;
    });
  });

  const markLinkState = Effect.fnUntraced(function* (
    grantId: LinkedAccountGrantId,
    nextState: LocalHostAuthLinkState,
  ) {
    yield* Ref.update(stateRef, (state) => {
      const nextLinkStates = new Map(state.linkStates);
      nextLinkStates.set(grantId, nextState);
      const nextRevoked = new Set(state.revokedGrants);
      if (nextState === "revoked") {
        nextRevoked.add(grantId);
      }
      return {
        ...state,
        linkStates: nextLinkStates,
        revokedGrants: nextRevoked,
      };
    });
  });

  const assertLinkUsable = Effect.fnUntraced(function* (
    grantId: LinkedAccountGrantId,
    hostAccount?: {
      readonly hostEnvironmentId: EnvironmentId;
      readonly hostInstanceId: ProviderInstanceId;
    },
  ) {
    const state = yield* Ref.get(stateRef);
    if (state.revokedGrants.has(grantId)) {
      return yield* makeError("grant_revoked", "Linked account grant has been revoked.");
    }
    const linkState = state.linkStates.get(grantId);
    if (
      linkState === "host_offline" ||
      (hostAccount !== undefined &&
        state.offlineHosts.has(
          accountKey(hostAccount.hostEnvironmentId, hostAccount.hostInstanceId),
        ))
    ) {
      return yield* makeError(
        "host_offline",
        "Account host is offline; reconnect verification is required before starting linked work.",
        false,
      );
    }
    if (linkState === "identity_changed") {
      return yield* makeError(
        "identity_changed",
        "Account host identity changed; a new authorization is required.",
        false,
      );
    }
  });

  const verifyGrantAndIdentity = Effect.fnUntraced(function* (input: {
    readonly grantId: LinkedAccountGrantId;
    readonly consumerEnvironmentId: EnvironmentId;
    readonly hostEnvironmentId?: EnvironmentId | undefined;
    readonly hostInstanceId: ProviderInstanceId;
    readonly bindingGeneration: number;
    readonly driver: ProviderDriverKind;
    readonly nowMs: number;
  }) {
    yield* assertLinkUsable(
      input.grantId,
      input.hostEnvironmentId !== undefined
        ? {
            hostEnvironmentId: input.hostEnvironmentId,
            hostInstanceId: input.hostInstanceId,
          }
        : undefined,
    );

    const rawGrant = yield* ports
      .checkGrant({
        grantId: input.grantId,
        consumerEnvironmentId: input.consumerEnvironmentId,
      })
      .pipe(
        Effect.mapError((err) =>
          mapPortabilityFailure(
            err,
            "unauthorized",
            "Failed to verify linked account grant.",
            redactValues,
          ),
        ),
      );

    const checked = validateGrantForLocalHostAuth(rawGrant, input, input.nowMs);
    if (Predicate.isTagged(checked, "PortabilityError")) {
      if (checked.reason === "grant_revoked") {
        yield* markLinkState(input.grantId, "revoked");
      } else if (checked.reason === "host_offline") {
        yield* markLinkState(input.grantId, "host_offline");
      } else if (checked.reason === "identity_changed") {
        yield* markLinkState(input.grantId, "identity_changed");
      }
      return yield* checked;
    }

    yield* assertLinkUsable(checked.grantId, {
      hostEnvironmentId: checked.hostEnvironmentId,
      hostInstanceId: checked.hostInstanceId,
    });

    if (ports.checkHostIdentity !== undefined) {
      const identity = yield* ports
        .checkHostIdentity({
          grantId: checked.grantId,
          hostEnvironmentId: checked.hostEnvironmentId,
          hostInstanceId: checked.hostInstanceId,
          expectedBindingGeneration: checked.bindingGeneration,
        })
        .pipe(
          Effect.mapError((err) =>
            mapPortabilityFailure(
              err,
              "host_offline",
              "Failed to verify account host identity.",
              redactValues,
            ),
          ),
        );

      if (!identity.reachable) {
        yield* markLinkState(checked.grantId, "host_offline");
        return yield* makeError("host_offline", "Account host is unreachable.", false);
      }

      if (
        !identity.identityMatches ||
        identity.hostEnvironmentId !== checked.hostEnvironmentId ||
        identity.hostInstanceId !== checked.hostInstanceId ||
        identity.bindingGeneration !== checked.bindingGeneration
      ) {
        yield* markLinkState(checked.grantId, "identity_changed");
        return yield* makeError(
          "identity_changed",
          "Account host identity or binding generation no longer matches.",
          false,
        );
      }
    }

    return checked;
  });

  const interruptRunRecord = Effect.fnUntraced(function* (
    runAuthId: RunId,
    targetStatus: "cancelled" | "revoked" | "host_offline",
    error: PortabilityError,
    outcomeConfirmed: boolean,
  ) {
    const handles = yield* Ref.modify(stateRef, (state) => {
      const current = state.runs.get(runAuthId);
      if (!current) {
        return [null, state] as const;
      }
      if (
        current.status === "completed" ||
        current.status === "cancelled" ||
        current.status === "revoked" ||
        current.status === "host_offline" ||
        current.status === "expired" ||
        current.status === "failed"
      ) {
        return [null, state] as const;
      }

      const nextRuns = new Map(state.runs);
      nextRuns.set(runAuthId, {
        ...current,
        authorization: {
          ...current.authorization,
          cancelled: targetStatus === "cancelled" || targetStatus === "revoked",
        },
        status: targetStatus,
        outcomeConfirmed,
        activeHandles: null,
        lastError: {
          reason: error.reason,
          message: error.message,
          retryable: error.retryable,
        },
      });
      return [current.activeHandles, { ...state, runs: nextRuns }] as const;
    });

    if (handles !== null) {
      handles.abortController.abort(error);
      yield* Deferred.fail(handles.interruptDeferred, error).pipe(Effect.ignore);
    }
  });

  const authorizeRun = Effect.fn("LocalHostAuthService.authorizeRun")(function* (
    input: AuthorizeLocalHostRunInput,
  ) {
    if (input.allowArbitraryUrls === true) {
      return yield* makeError(
        "unauthorized",
        "Arbitrary destination URLs are forbidden for local host authorization.",
      );
    }
    if (input.allowHeaderForwarding === true) {
      return yield* makeError(
        "unauthorized",
        "Header forwarding is forbidden for local host authorization.",
      );
    }
    if (input.allowOnwardDelegation === true) {
      return yield* makeError(
        "unauthorized",
        "Onward delegation is forbidden for linked accounts.",
      );
    }

    const approvedModel = input.approvedModel.trim();
    if (approvedModel.length === 0) {
      return yield* makeError("unauthorized", "Approved model must be non-empty.");
    }
    if (
      input.allowedModels !== undefined &&
      !input.allowedModels.some((allowed) => allowed.trim() === approvedModel)
    ) {
      return yield* makeError(
        "unauthorized",
        "Requested model is not approved for local host authorization.",
      );
    }

    const nowMs = yield* Clock.currentTimeMillis;
    const grant = yield* verifyGrantAndIdentity({
      grantId: input.grantId,
      consumerEnvironmentId: input.consumerEnvironmentId,
      hostEnvironmentId: input.hostEnvironmentId,
      hostInstanceId: input.hostInstanceId,
      bindingGeneration: input.bindingGeneration,
      driver: input.driver,
      nowMs,
    });

    const requestedTtlMs =
      input.ttl !== undefined
        ? Duration.toMillis(Duration.fromInputUnsafe(input.ttl))
        : defaultRunTtlMs;
    if (!Number.isFinite(requestedTtlMs) || requestedTtlMs <= 0) {
      return yield* makeError("unauthorized", "Run authorization TTL must be positive.");
    }

    const boundedTtlMs = Math.min(requestedTtlMs, maxRunTtlMs);
    let expiresAtMs = nowMs + boundedTtlMs;
    if (grant.expiresAt !== null) {
      const grantExpiresMs = parseIsoMs(grant.expiresAt);
      if (grantExpiresMs !== undefined) {
        expiresAtMs = Math.min(expiresAtMs, grantExpiresMs);
      }
    }
    if (expiresAtMs <= nowMs) {
      return yield* makeError("grant_expired", "Linked account grant has expired.");
    }

    const requestedMaxBytes = input.maxStreamingBytes ?? defaultMaxStreamingBytes;
    if (
      !Number.isInteger(requestedMaxBytes) ||
      requestedMaxBytes <= 0 ||
      requestedMaxBytes > maxAllowedStreamingBytes
    ) {
      return yield* makeError(
        "limit_exceeded",
        "Requested maxStreamingBytes exceeds permitted bounds.",
      );
    }

    const resolvedConfig =
      ports.resolveHostConfig !== undefined
        ? yield* ports
            .resolveHostConfig({
              grantId: grant.grantId,
              hostEnvironmentId: grant.hostEnvironmentId,
              hostInstanceId: grant.hostInstanceId,
              driver: grant.driver,
              ...(input.authMethodId !== undefined ? { authMethodId: input.authMethodId } : {}),
              bindingGeneration: grant.bindingGeneration,
            })
            .pipe(
              Effect.mapError((err) =>
                mapPortabilityFailure(
                  err,
                  "storage",
                  "Failed to resolve host provider configuration.",
                  redactValues,
                ),
              ),
            )
        : undefined;

    const rawOrigin =
      resolvedConfig?.hostConfiguredEndpointOrigin ?? input.hostConfiguredEndpointOrigin;
    const normalizedOrigin = yield* Effect.try({
      try: () => normalizeEndpointOrigin(rawOrigin),
      catch: () =>
        makeError(
          "unauthorized",
          "Host endpoint origin must be a valid HTTP or HTTPS origin without credentials.",
        ),
    });

    const runId = input.runId ?? RunId.make(`lha-${yield* random.uuidV4()}`);
    const existing = (yield* Ref.get(stateRef)).runs.get(runId);
    if (existing !== undefined) {
      return yield* makeError(
        "unauthorized",
        "Run authorization identifier has already been issued.",
      );
    }

    const authorization = yield* Effect.try({
      try: () =>
        decodeRunAuthorizationStrict({
          grantId: grant.grantId,
          hostEnvironmentId: grant.hostEnvironmentId,
          consumerEnvironmentId: grant.consumer.environmentId,
          hostInstanceId: grant.hostInstanceId,
          bindingGeneration: grant.bindingGeneration,
          runId,
          threadId: input.threadId,
          ...(input.turnId !== undefined ? { turnId: input.turnId } : {}),
          driver: grant.driver,
          ...(input.authMethodId !== undefined ? { authMethodId: input.authMethodId } : {}),
          approvedModel,
          executionMode: "local_host_auth" as const,
          ...(normalizedOrigin !== undefined
            ? { hostConfiguredEndpointOrigin: normalizedOrigin }
            : {}),
          maxStreamingBytes: requestedMaxBytes,
          allowArbitraryUrls: false as const,
          allowHeaderForwarding: false as const,
          issuedAt: formatIso(nowMs),
          expiresAt: formatIso(expiresAtMs),
          cancelled: false,
        }),
      catch: () =>
        makeError("unauthorized", "Run authorization failed strict public schema validation."),
    });

    const record: InternalRunRecord = {
      authorization,
      issuedAtMs: nowMs,
      expiresAtMs,
      status: "authorized",
      outcomeConfirmed: false,
      billedRequestAttempted: false,
      bytesStreamed: 0,
      activeHandles: null,
    };

    const inserted = yield* Ref.modify(stateRef, (state) => {
      if (state.runs.has(runId)) {
        return [false, state] as const;
      }
      const nextRuns = new Map(state.runs);
      nextRuns.set(runId, record);
      return [true, { ...state, runs: nextRuns }] as const;
    });

    if (!inserted) {
      return yield* makeError(
        "unauthorized",
        "Run authorization identifier has already been issued.",
      );
    }

    return authorization;
  });

  const coordinateCredentialRenewal = Effect.fn("LocalHostAuthService.coordinateCredentialRenewal")(
    function* (input: HostCredentialRenewalInput) {
      if (ports.renewCredential === undefined) {
        return yield* makeError(
          "grant_expired",
          "Host credential renewal is unavailable for this account.",
          false,
        );
      }
      const renewPort = ports.renewCredential;

      yield* assertLinkUsable(input.grantId, {
        hostEnvironmentId: input.hostEnvironmentId,
        hostInstanceId: input.hostInstanceId,
      });

      const key = renewalKey(
        input.hostEnvironmentId,
        input.hostInstanceId,
        input.bindingGeneration,
      );

      const createdDeferred = yield* Deferred.make<HostCredentialRenewalResult, PortabilityError>();

      type RenewalAction =
        | { readonly kind: "cached"; readonly result: HostCredentialRenewalResult }
        | {
            readonly kind: "wait";
            readonly deferred: Deferred.Deferred<HostCredentialRenewalResult, PortabilityError>;
          }
        | {
            readonly kind: "leader";
            readonly deferred: Deferred.Deferred<HostCredentialRenewalResult, PortabilityError>;
          };

      const action = yield* Ref.modify(
        stateRef,
        (state): readonly [RenewalAction, InternalServiceState] => {
          const cached = state.completedRenewals.get(key);
          if (cached !== undefined) {
            return [{ kind: "cached", result: cached }, state];
          }
          const inFlight = state.inFlightRenewals.get(key);
          if (inFlight !== undefined) {
            return [{ kind: "wait", deferred: inFlight.deferred }, state];
          }
          const nextInFlight = new Map(state.inFlightRenewals);
          nextInFlight.set(key, { deferred: createdDeferred });
          return [
            { kind: "leader", deferred: createdDeferred },
            { ...state, inFlightRenewals: nextInFlight },
          ];
        },
      );

      if (action.kind === "cached") {
        return action.result;
      }
      if (action.kind === "wait") {
        return yield* Deferred.await(action.deferred);
      }

      const renewalExit = yield* renewPort(input).pipe(
        Effect.mapError((err) =>
          mapPortabilityFailure(
            err,
            "grant_expired",
            "Failed to renew host provider credential.",
            redactValues,
          ),
        ),
        Effect.exit,
      );

      if (Exit.isSuccess(renewalExit)) {
        const result = renewalExit.value;
        yield* Ref.update(stateRef, (state) => {
          const nextInFlight = new Map(state.inFlightRenewals);
          nextInFlight.delete(key);
          const nextCompleted = new Map(state.completedRenewals);
          nextCompleted.set(key, result);
          return {
            ...state,
            inFlightRenewals: nextInFlight,
            completedRenewals: nextCompleted,
          };
        });
        yield* Deferred.succeed(action.deferred, result).pipe(Effect.ignore);
        return result;
      }

      const failure = Cause.squash(renewalExit.cause);
      const redactedFailure = mapPortabilityFailure(
        failure,
        "grant_expired",
        "Failed to renew host provider credential.",
        redactValues,
      );
      yield* Ref.update(stateRef, (state) => {
        const nextInFlight = new Map(state.inFlightRenewals);
        nextInFlight.delete(key);
        return { ...state, inFlightRenewals: nextInFlight };
      });
      yield* Deferred.fail(action.deferred, redactedFailure).pipe(Effect.ignore);
      return yield* redactedFailure;
    },
  );

  const prepareAuthorizedStream = Effect.fn("LocalHostAuthService.executeAuthorizedStream")(
    function* (
      runAuthId: RunId,
      request: LocalHostAuthExecutionRequest,
      options?: ExecuteAuthorizedStreamOptions,
    ) {
      const initialRecord = (yield* Ref.get(stateRef)).runs.get(runAuthId);
      if (initialRecord === undefined) {
        return yield* makeError("unauthorized", "Unknown local model run authorization.");
      }

      if (initialRecord.status === "revoked") {
        return yield* makeError("grant_revoked", "Linked account grant has been revoked.");
      }
      if (initialRecord.status === "host_offline") {
        return yield* makeError(
          "host_offline",
          "Account host went offline during prior attempt; do not replay automatically.",
          false,
        );
      }
      if (initialRecord.status === "expired") {
        return yield* makeError("grant_expired", "Run authorization has expired.");
      }
      if (initialRecord.status !== "authorized") {
        return yield* makeError(
          "unauthorized",
          "Run authorization is no longer active and cannot be reused.",
        );
      }

      const nowMs = yield* Clock.currentTimeMillis;
      if (nowMs >= initialRecord.expiresAtMs) {
        yield* Ref.update(stateRef, (state) => {
          const current = state.runs.get(runAuthId);
          if (!current || current.status !== "authorized") return state;
          const nextRuns = new Map(state.runs);
          nextRuns.set(runAuthId, {
            ...current,
            status: "expired",
            outcomeConfirmed: true,
          });
          return { ...state, runs: nextRuns };
        });
        return yield* makeError("grant_expired", "Run authorization has expired.");
      }

      const policyError = validateExecutionRequest(request, initialRecord.authorization);
      if (policyError !== undefined) {
        return yield* policyError;
      }

      // Grant and host identity are rechecked at execution time before any host execution.
      yield* verifyGrantAndIdentity({
        grantId: initialRecord.authorization.grantId,
        consumerEnvironmentId: initialRecord.authorization.consumerEnvironmentId,
        hostEnvironmentId: initialRecord.authorization.hostEnvironmentId,
        hostInstanceId: initialRecord.authorization.hostInstanceId,
        bindingGeneration: initialRecord.authorization.bindingGeneration,
        driver: initialRecord.authorization.driver,
        nowMs,
      });

      const semaphore = yield* getAccountSemaphore(
        initialRecord.authorization.hostEnvironmentId,
        initialRecord.authorization.hostInstanceId,
      );

      const permitAcquired = yield* Effect.acquireRelease(
        semaphore.takeIfAvailable(1),
        (acquired) => (acquired ? Effect.asVoid(semaphore.release(1)) : Effect.void),
      );
      if (!permitAcquired) {
        return yield* makeError(
          "limit_exceeded",
          "Shared host account concurrency limit exceeded; no fallback account was used.",
          true,
        );
      }

      // oxlint-disable-next-line effecttsgo/abort-controller-in-effect -- External ProviderPortabilityLocalHostAuthInput.abortSignal must be aborted synchronously across fibers on cancelRun, revokeGrant, and reportRouteDrop.
      const abortController = new AbortController();
      const interruptDeferred = yield* Deferred.make<never, PortabilityError>();

      const claimed = yield* Ref.modify(stateRef, (state) => {
        const current = state.runs.get(runAuthId);
        if (!current || current.status !== "authorized") {
          return [false, state] as const;
        }
        const nextRuns = new Map(state.runs);
        nextRuns.set(runAuthId, {
          ...current,
          status: "running",
          activeHandles: { abortController, interruptDeferred },
        });
        return [true, { ...state, runs: nextRuns }] as const;
      });

      if (!claimed) {
        return yield* makeError("unauthorized", "Run authorization is no longer active.");
      }

      // Ensure abort & cleanup happen even if the consumer fiber interrupts before the inner stream starts.
      yield* Effect.addFinalizer((exit) =>
        Effect.gen(function* () {
          const current = (yield* Ref.get(stateRef)).runs.get(runAuthId);
          if (current !== undefined && current.status === "running") {
            const interrupted = Exit.isFailure(exit) && Cause.hasInterrupts(exit.cause);
            abortController.abort();
            yield* Ref.update(stateRef, (state) => {
              const latest = state.runs.get(runAuthId);
              if (!latest || latest.status !== "running") return state;
              const nextRuns = new Map(state.runs);
              nextRuns.set(runAuthId, {
                ...latest,
                status: interrupted ? "cancelled" : "failed",
                authorization: {
                  ...latest.authorization,
                  cancelled: interrupted ? true : latest.authorization.cancelled,
                },
                outcomeConfirmed: !interrupted,
                activeHandles: null,
              });
              return { ...state, runs: nextRuns };
            });
          }
        }),
      );

      let effectiveAuthorization = initialRecord.authorization;

      if (options?.renewBeforeExecute === true && ports.renewCredential !== undefined) {
        const renewed = yield* coordinateCredentialRenewal({
          hostEnvironmentId: effectiveAuthorization.hostEnvironmentId,
          hostInstanceId: effectiveAuthorization.hostInstanceId,
          bindingGeneration: effectiveAuthorization.bindingGeneration,
          grantId: effectiveAuthorization.grantId,
          reason: "explicit_renewal",
        });
        effectiveAuthorization = decodeRunAuthorizationStrict({
          ...effectiveAuthorization,
          bindingGeneration: renewed.bindingGeneration,
        });
      }

      const resolvedConfig =
        ports.resolveHostConfig !== undefined
          ? yield* ports
              .resolveHostConfig({
                grantId: effectiveAuthorization.grantId,
                hostEnvironmentId: effectiveAuthorization.hostEnvironmentId,
                hostInstanceId: effectiveAuthorization.hostInstanceId,
                driver: effectiveAuthorization.driver,
                ...(effectiveAuthorization.authMethodId !== undefined
                  ? { authMethodId: effectiveAuthorization.authMethodId }
                  : {}),
                bindingGeneration: effectiveAuthorization.bindingGeneration,
              })
              .pipe(
                Effect.mapError((err) =>
                  mapPortabilityFailure(
                    err,
                    "storage",
                    "Failed to resolve host provider configuration.",
                    redactValues,
                  ),
                ),
              )
          : { config: {} };

      // Workspace edits and local tools remain on the consumer; only the model payload transits the host.
      // Shares the enclosing LocalHostAuthService.executeAuthorizedStream span.
      const invokeAdapter = Effect.fnUntraced(function* (
        authForAttempt: LinkedLocalModelRunAuthorization,
      ) {
        yield* assertLinkUsable(authForAttempt.grantId, {
          hostEnvironmentId: authForAttempt.hostEnvironmentId,
          hostInstanceId: authForAttempt.hostInstanceId,
        });
        yield* Ref.update(stateRef, (state) => {
          const current = state.runs.get(runAuthId);
          if (!current) return state;
          const nextRuns = new Map(state.runs);
          nextRuns.set(runAuthId, {
            ...current,
            authorization: authForAttempt,
            billedRequestAttempted: true,
          });
          return { ...state, runs: nextRuns };
        });
        return yield* ports.executeLocalHostAuth({
          authorization: authForAttempt,
          config: resolvedConfig.config,
          payload: request.payload,
          abortSignal: abortController.signal,
        });
      });

      const firstExit = yield* invokeAdapter(effectiveAuthorization).pipe(Effect.exit);

      let adapterResult: ProviderPortabilityLocalHostAuthResult;
      if (Exit.isSuccess(firstExit)) {
        adapterResult = firstExit.value;
      } else {
        const squashed = Cause.squash(firstExit.cause);
        const mapped = mapPortabilityFailure(
          squashed,
          "host_offline",
          "Host local execution failed.",
          redactValues,
        );

        if (mapped.reason === "host_offline") {
          yield* markLinkState(effectiveAuthorization.grantId, "host_offline");
          const offlineError = makeError(
            "host_offline",
            "Account host became unreachable; run outcome is unconfirmed and will not be replayed automatically.",
            false,
          );
          yield* Ref.update(stateRef, (state) => {
            const current = state.runs.get(runAuthId);
            if (!current) return state;
            const nextRuns = new Map(state.runs);
            nextRuns.set(runAuthId, {
              ...current,
              status: "host_offline",
              outcomeConfirmed: false,
              activeHandles: null,
              lastError: {
                reason: offlineError.reason,
                message: offlineError.message,
                retryable: false,
              },
            });
            return { ...state, runs: nextRuns };
          });
          return yield* offlineError;
        }

        if (
          mapped.reason === "grant_expired" &&
          mapped.retryable &&
          ports.renewCredential !== undefined
        ) {
          const renewed = yield* coordinateCredentialRenewal({
            hostEnvironmentId: effectiveAuthorization.hostEnvironmentId,
            hostInstanceId: effectiveAuthorization.hostInstanceId,
            bindingGeneration: effectiveAuthorization.bindingGeneration,
            grantId: effectiveAuthorization.grantId,
            reason: "token_expired",
          });
          effectiveAuthorization = decodeRunAuthorizationStrict({
            ...effectiveAuthorization,
            bindingGeneration: renewed.bindingGeneration,
          });
          adapterResult = yield* invokeAdapter(effectiveAuthorization).pipe(
            Effect.mapError((err) =>
              mapPortabilityFailure(
                err,
                "host_offline",
                "Host local execution failed after credential renewal.",
                redactValues,
              ),
            ),
          );
        } else {
          return yield* mapped;
        }
      }

      if (!adapterResult.accepted) {
        return yield* makeError(
          "unauthorized",
          "Host adapter rejected local model run authorization.",
          false,
        );
      }

      const rawStream =
        adapterResult.stream !== undefined
          ? adapterResult.stream
          : adapterResult.output !== undefined
            ? Stream.succeed(adapterResult.output)
            : Stream.empty;

      const boundedStream = rawStream.pipe(
        Stream.mapError((err) =>
          mapPortabilityFailure(
            err,
            "host_offline",
            "Host local execution stream failed.",
            redactValues,
          ),
        ),
        Stream.mapEffect((chunk) =>
          Effect.gen(function* () {
            const chunkNowMs = yield* Clock.currentTimeMillis;
            if (chunkNowMs >= initialRecord.expiresAtMs) {
              const expiredError = makeError(
                "grant_expired",
                "Run authorization expired during streaming.",
                false,
              );
              abortController.abort(expiredError);
              return yield* expiredError;
            }

            const chunkBytes = measureChunkBytes(chunk);
            const withinBudget = yield* Ref.modify(stateRef, (state) => {
              const current = state.runs.get(runAuthId);
              if (!current) return [false, state] as const;
              const nextBytes = current.bytesStreamed + chunkBytes;
              if (nextBytes > effectiveAuthorization.maxStreamingBytes) {
                return [false, state] as const;
              }
              const nextRuns = new Map(state.runs);
              nextRuns.set(runAuthId, {
                ...current,
                bytesStreamed: nextBytes,
              });
              return [true, { ...state, runs: nextRuns }] as const;
            });

            if (!withinBudget) {
              const limitError = makeError(
                "limit_exceeded",
                "Local model stream exceeded approved maxStreamingBytes budget.",
                false,
              );
              abortController.abort(limitError);
              return yield* limitError;
            }

            return chunk;
          }),
        ),
      );

      const interruptSignalStream = Stream.fromEffect(Deferred.await(interruptDeferred));

      return Stream.merge(boundedStream, interruptSignalStream, {
        haltStrategy: "left",
      }).pipe(
        Stream.onExit((exit) =>
          Effect.gen(function* () {
            if (Exit.isSuccess(exit)) {
              yield* Ref.update(stateRef, (state) => {
                const current = state.runs.get(runAuthId);
                if (!current || current.status !== "running") return state;
                const nextRuns = new Map(state.runs);
                nextRuns.set(runAuthId, {
                  ...current,
                  status: "completed",
                  outcomeConfirmed: true,
                  activeHandles: null,
                });
                return { ...state, runs: nextRuns };
              });
              return;
            }

            const interrupted = Cause.hasInterruptsOnly(exit.cause);
            const squashed = Cause.squash(exit.cause);

            if (interrupted) {
              abortController.abort();
              yield* Ref.update(stateRef, (state) => {
                const current = state.runs.get(runAuthId);
                if (!current || current.status !== "running") return state;
                const nextRuns = new Map(state.runs);
                nextRuns.set(runAuthId, {
                  ...current,
                  status: "cancelled",
                  authorization: {
                    ...current.authorization,
                    cancelled: true,
                  },
                  outcomeConfirmed: false,
                  activeHandles: null,
                });
                return { ...state, runs: nextRuns };
              });
              return;
            }

            const redacted = mapPortabilityFailure(
              squashed,
              "host_offline",
              "Host local execution stream failed.",
              redactValues,
            );
            abortController.abort(redacted);

            if (redacted.reason === "host_offline") {
              yield* markLinkState(effectiveAuthorization.grantId, "host_offline");
            } else if (redacted.reason === "grant_revoked") {
              yield* markLinkState(effectiveAuthorization.grantId, "revoked");
            }

            const terminalStatus: LocalHostAuthRunStatus =
              redacted.reason === "host_offline"
                ? "host_offline"
                : redacted.reason === "grant_revoked"
                  ? "revoked"
                  : redacted.reason === "grant_expired"
                    ? "expired"
                    : "failed";

            yield* Ref.update(stateRef, (state) => {
              const current = state.runs.get(runAuthId);
              if (!current || current.status !== "running") return state;
              const nextRuns = new Map(state.runs);
              nextRuns.set(runAuthId, {
                ...current,
                status: terminalStatus,
                outcomeConfirmed: terminalStatus !== "host_offline",
                activeHandles: null,
                lastError: {
                  reason: redacted.reason,
                  message: redacted.message,
                  retryable: terminalStatus === "host_offline" ? false : redacted.retryable,
                },
              });
              return { ...state, runs: nextRuns };
            });
          }),
        ),
        Stream.mapError((err) =>
          err.reason === "host_offline" && err.retryable
            ? makeError("host_offline", err.message, false)
            : err,
        ),
      );
    },
  );

  const executeAuthorizedStream = (
    runAuthId: RunId,
    request: LocalHostAuthExecutionRequest,
    options?: ExecuteAuthorizedStreamOptions,
  ): Stream.Stream<unknown, PortabilityError> =>
    Stream.unwrap(prepareAuthorizedStream(runAuthId, request, options));

  const cancelRun = Effect.fn("LocalHostAuthService.cancelRun")(function* (
    runAuthId: RunId,
    reason?: string,
  ) {
    const existing = (yield* Ref.get(stateRef)).runs.get(runAuthId);
    if (existing === undefined) {
      return yield* makeError("unauthorized", "Unknown local model run authorization.");
    }

    const cancelError = makeError(
      "unauthorized",
      reason?.trim() || "Local model run authorization was cancelled.",
      false,
    );
    yield* interruptRunRecord(runAuthId, "cancelled", cancelError, false);

    const updated = (yield* Ref.get(stateRef)).runs.get(runAuthId);
    return toSnapshot(updated ?? existing);
  });

  const revokeGrant = Effect.fn("LocalHostAuthService.revokeGrant")(function* (
    grantId: LinkedAccountGrantId,
    reason?: string,
  ) {
    yield* markLinkState(grantId, "revoked");

    const revokeError = makeError(
      "grant_revoked",
      reason?.trim() || "Linked account grant was revoked by the host.",
      false,
    );

    const matchingRunIds = Array.from((yield* Ref.get(stateRef)).runs.values())
      .filter((record) => record.authorization.grantId === grantId)
      .map((record) => record.authorization.runId);

    const interruptedRunIds: Array<RunId> = [];
    for (const runId of matchingRunIds) {
      const before = (yield* Ref.get(stateRef)).runs.get(runId);
      if (before?.status === "running" || before?.status === "authorized") {
        interruptedRunIds.push(runId);
      }
      yield* interruptRunRecord(runId, "revoked", revokeError, true);
    }

    return {
      grantId,
      interruptedRunIds,
      status: "revoked" as const,
    };
  });

  const revokeConsumer = Effect.fn("LocalHostAuthService.revokeConsumer")(function* (
    grantId: LinkedAccountGrantId,
    reason?: string,
  ) {
    return yield* revokeGrant(grantId, reason);
  });

  const reportRouteDrop = Effect.fn("LocalHostAuthService.reportRouteDrop")(function* (
    input: ReportRouteDropInput,
  ) {
    const offlineError = makeError(
      "host_offline",
      input.reason?.trim() ||
        "Account host route dropped; run outcome is unconfirmed and will not be replayed automatically.",
      false,
    );

    const snapshot = yield* Ref.get(stateRef);
    const affectedGrants = new Set<LinkedAccountGrantId>();
    if (input.grantId !== undefined) {
      affectedGrants.add(input.grantId);
    }
    const affectedRuns: Array<RunId> = [];
    for (const record of snapshot.runs.values()) {
      const matchesHost =
        record.authorization.hostEnvironmentId === input.hostEnvironmentId &&
        record.authorization.hostInstanceId === input.hostInstanceId;
      const matchesGrant =
        input.grantId === undefined || record.authorization.grantId === input.grantId;
      if (matchesHost && matchesGrant) {
        affectedGrants.add(record.authorization.grantId);
        if (record.status === "running" || record.status === "authorized") {
          affectedRuns.push(record.authorization.runId);
        }
      }
    }

    yield* Ref.update(stateRef, (state) => {
      const nextLinkStates = new Map(state.linkStates);
      for (const grantId of affectedGrants) {
        if (state.linkStates.get(grantId) !== "revoked" && !state.revokedGrants.has(grantId)) {
          nextLinkStates.set(grantId, "host_offline");
        }
      }
      const nextOfflineHosts = new Set(state.offlineHosts);
      if (input.grantId === undefined) {
        nextOfflineHosts.add(accountKey(input.hostEnvironmentId, input.hostInstanceId));
      }
      return {
        ...state,
        linkStates: nextLinkStates,
        offlineHosts: nextOfflineHosts,
      };
    });

    for (const runId of affectedRuns) {
      yield* interruptRunRecord(runId, "host_offline", offlineError, false);
    }

    return {
      hostEnvironmentId: input.hostEnvironmentId,
      hostInstanceId: input.hostInstanceId,
      affectedGrantIds: Array.from(affectedGrants),
      unconfirmedRunIds: affectedRuns,
    };
  });

  const verifyReconnectHostIdentity = Effect.fn("LocalHostAuthService.verifyReconnectHostIdentity")(
    function* (input: VerifyReconnectHostIdentityInput) {
      const currentState = yield* Ref.get(stateRef);
      if (currentState.revokedGrants.has(input.grantId)) {
        return yield* makeError(
          "grant_revoked",
          "Revoked consumer remains blocked after host reconnect.",
          false,
        );
      }

      const nowMs = yield* Clock.currentTimeMillis;
      const rawGrant = yield* ports
        .checkGrant({
          grantId: input.grantId,
          consumerEnvironmentId: input.consumerEnvironmentId,
        })
        .pipe(
          Effect.mapError((err) =>
            mapPortabilityFailure(
              err,
              "unauthorized",
              "Failed to verify linked account grant on reconnect.",
              redactValues,
            ),
          ),
        );

      const grant = validateGrantForLocalHostAuth(
        rawGrant,
        {
          consumerEnvironmentId: input.consumerEnvironmentId,
          hostEnvironmentId: input.hostEnvironmentId,
          hostInstanceId: input.hostInstanceId,
          bindingGeneration: input.expectedBindingGeneration,
          driver: rawGrant?.driver ?? ("" as ProviderDriverKind),
        },
        nowMs,
      );

      if (Predicate.isTagged(grant, "PortabilityError")) {
        if (grant.reason === "grant_revoked") {
          yield* markLinkState(input.grantId, "revoked");
        } else if (grant.reason === "identity_changed") {
          yield* markLinkState(input.grantId, "identity_changed");
        } else if (grant.reason === "host_offline") {
          yield* markLinkState(input.grantId, "host_offline");
        }
        return yield* grant;
      }

      if (ports.checkHostIdentity !== undefined) {
        const identity = yield* ports
          .checkHostIdentity({
            grantId: grant.grantId,
            hostEnvironmentId: input.hostEnvironmentId,
            hostInstanceId: input.hostInstanceId,
            expectedBindingGeneration: input.expectedBindingGeneration,
          })
          .pipe(
            Effect.mapError((err) =>
              mapPortabilityFailure(
                err,
                "host_offline",
                "Failed to verify account host identity on reconnect.",
                redactValues,
              ),
            ),
          );

        if (!identity.reachable) {
          yield* markLinkState(grant.grantId, "host_offline");
          return yield* makeError("host_offline", "Account host is still offline.", false);
        }

        if (
          !identity.identityMatches ||
          identity.hostEnvironmentId !== input.hostEnvironmentId ||
          identity.hostInstanceId !== input.hostInstanceId ||
          identity.bindingGeneration !== input.expectedBindingGeneration ||
          identity.bindingGeneration !== grant.bindingGeneration
        ) {
          yield* markLinkState(grant.grantId, "identity_changed");
          return yield* makeError(
            "identity_changed",
            "Reconnected host identity or binding generation does not match original grant.",
            false,
          );
        }
      }

      yield* Ref.update(stateRef, (state) => {
        const nextLinkStates = new Map(state.linkStates);
        nextLinkStates.set(grant.grantId, "active");
        const nextOfflineHosts = new Set(state.offlineHosts);
        nextOfflineHosts.delete(accountKey(grant.hostEnvironmentId, grant.hostInstanceId));
        return {
          ...state,
          linkStates: nextLinkStates,
          offlineHosts: nextOfflineHosts,
        };
      });

      const runsSnapshot = (yield* Ref.get(stateRef)).runs;
      const reconciledRuns: Array<ReconciledRunSummary> = [];
      for (const record of runsSnapshot.values()) {
        if (record.authorization.grantId !== grant.grantId) continue;
        if (record.status === "host_offline" || !record.outcomeConfirmed) {
          reconciledRuns.push({
            runId: record.authorization.runId,
            status: record.status,
            outcomeConfirmed: record.outcomeConfirmed,
            requiresUserDecision: record.billedRequestAttempted && !record.outcomeConfirmed,
          });
        }
      }

      return {
        verified: true as const,
        grantId: grant.grantId,
        hostEnvironmentId: grant.hostEnvironmentId,
        hostInstanceId: grant.hostInstanceId,
        bindingGeneration: grant.bindingGeneration,
        linkState: "active" as const,
        reconciledRuns,
      };
    },
  );

  const getRunStatus = Effect.fn("LocalHostAuthService.getRunStatus")(function* (runAuthId: RunId) {
    const record = (yield* Ref.get(stateRef)).runs.get(runAuthId);
    if (record === undefined) {
      return yield* makeError("unauthorized", "Unknown local model run authorization.");
    }
    return toSnapshot(record);
  });

  return LocalHostAuthService.of({
    authorizeRun,
    executeAuthorizedStream,
    cancelRun,
    revokeGrant,
    revokeConsumer,
    reportRouteDrop,
    verifyReconnectHostIdentity,
    coordinateCredentialRenewal,
    getRunStatus,
  });
});

export const makeLayer = (options?: LocalHostAuthServiceOptions) =>
  Layer.effect(LocalHostAuthService, makeLocalHostAuthService(options));

export const layer = makeLayer();
