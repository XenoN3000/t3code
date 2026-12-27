import { EnvironmentId, ProjectId, RunId, ThreadId } from "@t3tools/contracts/baseSchemas";
import type { ExecutionEnvironmentCapabilities } from "@t3tools/contracts/environment";
import { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import { PeerLinkError } from "@t3tools/contracts/peerLink";
import {
  PortabilityError,
  PortabilityErrorReason,
  PortabilityFallbackAlternative,
  type LinkedAccountGrantId,
  type PortabilityErrorReason as PortabilityErrorReasonType,
} from "@t3tools/contracts/providerPortability";
import { isLocalLoopbackHost, isTailnetHost } from "@t3tools/shared/hostClassification";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Predicate from "effect/Predicate";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpBody from "effect/http/HttpBody";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientError from "effect/http/HttpClientError";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import type * as HttpClientResponse from "effect/http/HttpClientResponse";

import * as McpInvocationContext from "../../mcp/McpInvocationContext.ts";
import * as PeerLinks from "../../peer/PeerLinks.ts";
import {
  redactPortabilityError,
  sanitizePortabilityErrorMessage,
} from "./credentialPortability.ts";
import type {
  AuthorizedRemoteLaunchPort,
  AuthorizedRemoteLaunchRequest,
  AuthorizedRemoteLaunchResponse,
} from "./linkedHostExecutionRouter.ts";
import {
  supportsPortabilityProtocol,
  type PortabilityPeerProtocolVersion,
} from "./portabilityRpcFacade.ts";
import type {
  ExecuteSingleOwnerTransferFn,
  SingleOwnerTransferExecutionContext,
  SingleOwnerTransferExecutionResult,
} from "./singleOwnerTransfer.ts";
import type { ConfidentialRouteTransport } from "./transportSecurity.ts";

export const PORTABILITY_PEER_PROTOCOL_VERSION = 1 as const;
const PORTABILITY_PROTOCOL_HEADER = "x-t3-portability-protocol";
const DEFAULT_REQUEST_TIMEOUT = Duration.seconds(10);
const MAX_ERROR_MESSAGE_LENGTH = 512;
const REDACTED_PATH_MARKER = "[REDACTED_PATH]";
const UNIX_HOME_OR_SYSTEM_PATH_PATTERN =
  /(?:^|(?<=[\s"'(=]))(?:~\/|\/(?:Users|home|var|tmp|etc|opt|private|root)\/)[^\s"'),;]+/g;
const WINDOWS_PATH_PATTERN = /(?:^|(?<=[\s"'(=]))[A-Za-z]:\\[^\s"'),;]+/g;

export const PEER_PORTABILITY_ENDPOINTS = {
  remoteLaunch: "/api/peer-link/portability/launch-thread",
  revokeGrant: "/api/peer-link/portability/revoke-grant",
  singleOwnerTransfer: "/api/peer-link/portability/single-owner-transfer",
} as const;

export interface PeerLinksResolver {
  readonly resolve: (
    environmentId: EnvironmentId,
  ) => Effect.Effect<PeerLinks.ResolvedPeerLink, PeerLinkError>;
}

export interface PeerTransportAdapterOptions {
  readonly resolver: PeerLinksResolver;
  readonly httpClient?: HttpClient.HttpClient | undefined;
  readonly requestTimeout?: Duration.Input | undefined;
  readonly transport?: ConfidentialRouteTransport | undefined;
  readonly redactValues?: ReadonlyArray<string> | undefined;
  readonly requireExplicitPortabilityCapability?: boolean | undefined;
}

export interface PeerRemoteLaunchPortOptions extends PeerTransportAdapterOptions {
  readonly endpointPath?: string | undefined;
}

export interface PeerRevocationPortOptions extends PeerTransportAdapterOptions {
  readonly endpointPath?: string | undefined;
}

export interface PeerRevocationInput {
  readonly grantId: LinkedAccountGrantId;
  readonly hostEnvironmentId: EnvironmentId;
  readonly reason?: string | undefined;
}

export interface PeerRevocationResult {
  readonly hostReachable: boolean;
  readonly confirmed: boolean;
  readonly reason?: string | undefined;
}

export interface PeerRevocationPort {
  readonly revokeGrant: (
    input: PeerRevocationInput,
  ) => Effect.Effect<PeerRevocationResult, PortabilityError>;
}

export interface PeerSingleOwnerTransferPortOptions extends PeerTransportAdapterOptions {
  readonly endpointPath?: string | undefined;
}

const isPortabilityErrorReason = Schema.is(PortabilityErrorReason);

const RemoteLaunchWireResponseSchema = Schema.Struct({
  threadId: ThreadId,
  runId: Schema.optionalKey(Schema.NullOr(RunId)),
  hostEnvironmentId: Schema.optionalKey(EnvironmentId),
  hostInstanceId: Schema.optionalKey(ProviderInstanceId),
  projectId: Schema.optionalKey(ProjectId),
});

const RevocationWireResponseSchema = Schema.Struct({
  confirmed: Schema.Boolean,
  reason: Schema.optionalKey(Schema.String),
});

const SingleOwnerTransferWireResponseSchema = Schema.Union([
  Schema.Struct({
    status: Schema.Literal("transferred"),
    destinationInstanceId: Schema.optionalKey(ProviderInstanceId),
    destinationVerified: Schema.Boolean,
    sourceImpactApplied: Schema.optionalKey(Schema.Boolean),
  }),
  Schema.Struct({
    status: Schema.Literal("rejected_by_destination"),
    destinationInstanceId: Schema.optionalKey(ProviderInstanceId),
    message: Schema.optionalKey(Schema.String),
    retryable: Schema.optionalKey(Schema.Boolean),
    fallbackAlternatives: Schema.optionalKey(Schema.Array(PortabilityFallbackAlternative)),
  }),
  Schema.Struct({
    status: Schema.Literal("rejected_by_provider"),
    destinationInstanceId: Schema.optionalKey(ProviderInstanceId),
    sourceImpactApplied: Schema.optionalKey(Schema.Boolean),
    message: Schema.optionalKey(Schema.String),
    retryable: Schema.optionalKey(Schema.Boolean),
    fallbackAlternatives: Schema.optionalKey(Schema.Array(PortabilityFallbackAlternative)),
  }),
]);

const PeerWireErrorSchema = Schema.Struct({
  reason: Schema.optionalKey(Schema.String),
  code: Schema.optionalKey(Schema.String),
  message: Schema.optionalKey(Schema.String),
  retryable: Schema.optionalKey(Schema.Boolean),
  error: Schema.optionalKey(
    Schema.Struct({
      reason: Schema.optionalKey(Schema.String),
      code: Schema.optionalKey(Schema.String),
      message: Schema.optionalKey(Schema.String),
      retryable: Schema.optionalKey(Schema.Boolean),
    }),
  ),
});

const decodeRemoteLaunchWireResponse = Schema.decodeUnknownEffect(
  Schema.fromJsonString(RemoteLaunchWireResponseSchema),
);
const decodeRevocationWireResponse = Schema.decodeUnknownEffect(
  Schema.fromJsonString(RevocationWireResponseSchema),
);
const decodeTransferWireResponse = Schema.decodeUnknownEffect(
  Schema.fromJsonString(SingleOwnerTransferWireResponseSchema),
);
const decodePeerWireError = Schema.decodeUnknownOption(Schema.fromJsonString(PeerWireErrorSchema));

function makeError(
  reason: PortabilityErrorReasonType,
  message: string,
  retryable = false,
): PortabilityError {
  return new PortabilityError({
    reason,
    message: message.slice(0, MAX_ERROR_MESSAGE_LENGTH),
    retryable,
  });
}

function sanitizePeerMessage(
  rawMessage: string,
  redactValues: ReadonlyArray<string>,
  fallbackMessage: string,
): string {
  const withoutPaths = rawMessage
    .replace(UNIX_HOME_OR_SYSTEM_PATH_PATTERN, REDACTED_PATH_MARKER)
    .replace(WINDOWS_PATH_PATTERN, REDACTED_PATH_MARKER);
  return sanitizePortabilityErrorMessage(withoutPaths, redactValues, fallbackMessage);
}

function buildRedactValues(
  configured: ReadonlyArray<string> | undefined,
  token?: string,
): ReadonlyArray<string> {
  const values: Array<string> = [];
  if (configured !== undefined) {
    for (const entry of configured) {
      if (entry.trim().length >= 3) {
        values.push(entry);
      }
    }
  }
  if (token !== undefined && token.trim().length >= 3) {
    values.push(token);
  }
  return values;
}

function normalizeEndpointPath(rawPath: string | undefined, fallbackPath: string): string {
  const candidate = (rawPath ?? fallbackPath).trim();
  if (!candidate.startsWith("/") || candidate.includes("..") || candidate.includes("?")) {
    return fallbackPath;
  }
  return candidate;
}

function mapPeerLinkError(error: PeerLinkError): PortabilityError {
  switch (error.reason) {
    case "unreachable":
      return makeError("host_offline", error.message, true);
    case "incompatible":
    case "not_a_t3_environment":
      return makeError("handoff_unavailable", error.message);
    case "disabled":
      return makeError("unsupported_mode", error.message);
    case "expired":
      return makeError("grant_expired", error.message);
    case "unknown_link":
    case "pairing_rejected":
    case "self":
      return makeError("unauthorized", error.message);
    case "storage":
      return makeError("storage", "Peer link storage could not be accessed.");
  }
}

function validateTransportOverride(transport: ConfidentialRouteTransport): string | undefined {
  if (transport.transportHeader === "insecure" || transport.transportHeader === "unverified") {
    return "Peer portability route cannot use an insecure or unverified transport.";
  }
  if (
    transport.isLoopback === true &&
    transport.remoteAddress !== undefined &&
    !isLocalLoopbackHost(
      transport.remoteAddress.startsWith("::ffff:")
        ? transport.remoteAddress.slice("::ffff:".length)
        : transport.remoteAddress,
    )
  ) {
    return "Loopback transport claim does not match the peer address.";
  }
  if (transport.isTls === true && transport.peerVerified !== true) {
    return "TLS peer portability route requires verified peer identity.";
  }
  if (transport.relayVerified === true && transport.relayEncrypted !== true) {
    return "Relay peer portability route must be encrypted.";
  }
  const hasVerifiedChannel =
    transport.isLoopback === true ||
    (transport.isTls === true && transport.peerVerified === true) ||
    (transport.relayVerified === true && transport.relayEncrypted === true);
  if (!hasVerifiedChannel) {
    return "Peer portability route requires loopback, verified TLS, or encrypted verified relay.";
  }
  return undefined;
}

function verifyConfidentialPeerOrigin(
  rawUrl: string,
  transportOverride?: ConfidentialRouteTransport,
): Effect.Effect<string, PortabilityError> {
  const parsed = URL.parse(rawUrl);
  if (
    parsed === null ||
    (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
    parsed.username.length > 0 ||
    parsed.password.length > 0
  ) {
    return Effect.fail(
      makeError(
        "insecure_transport",
        "Peer portability requires an https, loopback, or Tailnet origin without embedded credentials.",
      ),
    );
  }

  if (
    parsed.protocol === "http:" &&
    !isLocalLoopbackHost(parsed.hostname) &&
    !isTailnetHost(parsed.hostname)
  ) {
    return Effect.fail(
      makeError(
        "insecure_transport",
        "Plain HTTP peer origin is rejected for portability operations outside loopback or Tailnet.",
      ),
    );
  }

  if (transportOverride !== undefined) {
    const failureMessage = validateTransportOverride(transportOverride);
    if (failureMessage !== undefined) {
      return Effect.fail(makeError("insecure_transport", failureMessage));
    }
  }

  return Effect.succeed(parsed.origin);
}

function verifyPeerCapabilities(
  capabilities: ExecutionEnvironmentCapabilities,
  requireExplicitPortabilityCapability: boolean,
): Effect.Effect<void, PortabilityError> {
  if (
    !Predicate.isObject(capabilities) ||
    capabilities.mcpModeLimitHeader !== true ||
    capabilities.linkFence !== true ||
    capabilities.peerLinks === false
  ) {
    return Effect.fail(
      makeError(
        "handoff_unavailable",
        "Linked peer does not advertise required fenced portability capabilities.",
      ),
    );
  }

  const record = capabilities as Readonly<Record<string, unknown>>;
  const rawPortabilityFlag = record.providerPortability;
  const rawProtocolVersion = record.portabilityProtocolVersion;

  if (rawPortabilityFlag === false) {
    return Effect.fail(
      makeError(
        "handoff_unavailable",
        "Linked peer indicates provider account portability is unsupported.",
      ),
    );
  }

  if (rawProtocolVersion !== undefined) {
    if (!supportsPortabilityProtocol(rawProtocolVersion as PortabilityPeerProtocolVersion)) {
      return Effect.fail(
        makeError(
          "handoff_unavailable",
          "Linked peer portability protocol version is unsupported.",
        ),
      );
    }
  } else if (requireExplicitPortabilityCapability && rawPortabilityFlag !== true) {
    return Effect.fail(
      makeError(
        "handoff_unavailable",
        "Linked peer does not advertise provider account portability support.",
      ),
    );
  }

  return Effect.void;
}

const resolveVerifiedPeer = Effect.fn("PeerTransportAdapters.resolveVerifiedPeer")(
  function* (input: {
    readonly targetEnvironmentId: EnvironmentId;
    readonly resolver: PeerLinksResolver;
    readonly transport?: ConfidentialRouteTransport | undefined;
    readonly requireExplicitPortabilityCapability: boolean;
    readonly redactValues: ReadonlyArray<string>;
  }) {
    const resolved = yield* input.resolver.resolve(input.targetEnvironmentId).pipe(
      Effect.mapError((error) =>
        redactPortabilityError(mapPeerLinkError(error), {
          redactValues: input.redactValues,
        }),
      ),
    );

    if (resolved.link.environmentId !== input.targetEnvironmentId) {
      return yield* makeError(
        "identity_changed",
        "Resolved peer identity did not match the target environment.",
      );
    }

    if (resolved.token.trim().length === 0) {
      return yield* makeError("unauthorized", "Peer link credential is missing.");
    }

    const origin = yield* verifyConfidentialPeerOrigin(resolved.url, input.transport);
    yield* verifyPeerCapabilities(
      resolved.capabilities,
      input.requireExplicitPortabilityCapability,
    );

    return {
      resolved,
      origin,
      redactValues: buildRedactValues(input.redactValues, resolved.token),
    };
  },
);

function executePeerPost(input: {
  readonly httpClient?: HttpClient.HttpClient | undefined;
  readonly url: string;
  readonly token: string;
  readonly body: unknown;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly timeout: Duration.Input;
}): Effect.Effect<
  HttpClientResponse.HttpClientResponse,
  HttpClientError.HttpClientError | { readonly _tag: "TimeoutError" }
> {
  const request = HttpClientRequest.post(input.url).pipe(
    HttpClientRequest.setHeaders({
      accept: "application/json",
      authorization: `Bearer ${input.token}`,
      [PORTABILITY_PROTOCOL_HEADER]: String(PORTABILITY_PEER_PROTOCOL_VERSION),
      ...input.headers,
    }),
    HttpClientRequest.setBody(HttpBody.text(JSON.stringify(input.body), "application/json")),
  );

  const run =
    input.httpClient !== undefined
      ? input.httpClient.execute(request)
      : Effect.gen(function* () {
          const client = yield* HttpClient.HttpClient;
          return yield* client.execute(request);
        }).pipe(
          // Never follow redirects so bearer tokens cannot be forwarded off-origin.
          Effect.provideService(FetchHttpClient.RequestInit, { redirect: "error" }),
          Effect.provide(FetchHttpClient.layer),
        );

  return run.pipe(Effect.timeout(input.timeout));
}

function hasUnsupportedProtocolHeader(response: HttpClientResponse.HttpClientResponse): boolean {
  const header = response.headers[PORTABILITY_PROTOCOL_HEADER];
  if (header === undefined) return false;
  return !supportsPortabilityProtocol(header);
}

function extractPeerError(input: {
  readonly status: number;
  readonly bodyText: string;
  readonly fallbackReason: PortabilityErrorReasonType;
  readonly fallbackMessage: string;
  readonly redactValues: ReadonlyArray<string>;
}): PortabilityError {
  if (input.status === 404 || input.status === 405 || input.status === 501) {
    return makeError(
      "handoff_unavailable",
      "Linked peer does not support this portability endpoint.",
    );
  }
  if (input.status === 401) {
    return makeError("unauthorized", "Linked peer rejected this environment's link credential.");
  }

  const parsed = decodePeerWireError(input.bodyText);
  if (parsed._tag === "Some") {
    const candidate = parsed.value;
    const rawReason =
      candidate.reason ?? candidate.error?.reason ?? candidate.code ?? candidate.error?.code;
    const reason =
      rawReason !== undefined && isPortabilityErrorReason(rawReason)
        ? rawReason
        : input.status >= 500
          ? "host_offline"
          : input.fallbackReason;
    const rawMessage = candidate.message ?? candidate.error?.message;
    const retryable = candidate.retryable ?? candidate.error?.retryable ?? input.status >= 500;
    const message =
      rawMessage !== undefined && rawMessage.trim().length > 0
        ? sanitizePeerMessage(rawMessage, input.redactValues, input.fallbackMessage)
        : input.fallbackMessage;
    return redactPortabilityError(makeError(reason, message, retryable), {
      redactValues: input.redactValues,
      fallbackReason: reason,
      fallbackMessage: input.fallbackMessage,
    });
  }

  if (input.status >= 500) {
    return makeError(
      "host_offline",
      "Linked peer returned a server error during portability operation.",
      true,
    );
  }

  return makeError(input.fallbackReason, input.fallbackMessage);
}

function mapTransportFailure(
  error: unknown,
  fallbackMessage: string,
  redactValues: ReadonlyArray<string>,
): PortabilityError {
  if (Predicate.isTagged(error, "PortabilityError")) {
    return redactPortabilityError(error, { redactValues, fallbackMessage });
  }
  if (Cause.isTimeoutError(error) || HttpClientError.isHttpClientError(error)) {
    return makeError("host_offline", fallbackMessage, true);
  }
  return redactPortabilityError(error, {
    fallbackReason: "storage",
    fallbackMessage,
    redactValues,
  });
}

function sanitizeFallbackAlternatives(
  alternatives: ReadonlyArray<PortabilityFallbackAlternative> | undefined,
  redactValues: ReadonlyArray<string>,
): ReadonlyArray<PortabilityFallbackAlternative> | undefined {
  if (alternatives === undefined) return undefined;
  return alternatives.map((item) => ({
    kind: item.kind,
    label: sanitizePeerMessage(item.label, redactValues, item.kind),
    ...(item.description !== undefined
      ? { description: sanitizePeerMessage(item.description, redactValues, item.label) }
      : {}),
    ...(item.supportedExecutionModes !== undefined
      ? { supportedExecutionModes: [...item.supportedExecutionModes] }
      : {}),
  }));
}

/**
 * Creates a fail-closed `AuthorizedRemoteLaunchPort` backed by a verified peer link.
 * Enforces confidential transport, peer capabilities, pinned execution identity, and
 * zero implicit file uploads, scrubbing any secrets from peer error responses.
 */
export function makePeerRemoteLaunchPort(
  options: PeerRemoteLaunchPortOptions,
): AuthorizedRemoteLaunchPort {
  const endpointPath = normalizeEndpointPath(
    options.endpointPath,
    PEER_PORTABILITY_ENDPOINTS.remoteLaunch,
  );
  const timeout = options.requestTimeout ?? DEFAULT_REQUEST_TIMEOUT;
  const requireExplicit = options.requireExplicitPortabilityCapability ?? false;

  const launchHostThread = Effect.fn("PeerTransportAdapters.launchHostThread")(function* (
    request: AuthorizedRemoteLaunchRequest,
  ): Effect.fn.Return<AuthorizedRemoteLaunchResponse, PortabilityError> {
    const baseRedactValues = buildRedactValues(options.redactValues);

    if (request.effectiveScopes.length === 0) {
      return yield* makeError(
        "unauthorized",
        "Remote host thread launch requires at least one effective scope.",
      );
    }

    const peer = yield* resolveVerifiedPeer({
      targetEnvironmentId: request.hostEnvironmentId,
      resolver: options.resolver,
      transport: options.transport,
      requireExplicitPortabilityCapability: requireExplicit,
      redactValues: baseRedactValues,
    });

    const payload = {
      grantId: request.grantId,
      hostEnvironmentId: request.hostEnvironmentId,
      hostInstanceId: request.hostInstanceId,
      bindingGeneration: request.bindingGeneration,
      projectId: request.projectId,
      title: request.title,
      model: request.model,
      ...(request.modelOptions !== undefined ? { modelOptions: request.modelOptions } : {}),
      effectiveRuntimeMode: request.runtimeMode,
      runtimeMode: request.runtimeMode,
      interactionMode: request.interactionMode,
      workspaceStrategy: request.workspaceStrategy,
      ...(request.message !== undefined ? { message: request.message } : {}),
      ...(request.clientRequestId !== undefined
        ? { clientRequestId: request.clientRequestId }
        : {}),
      effectiveScopes: request.effectiveScopes,
      threadOrigin: request.threadOrigin,
      implicitFileUploadsAllowed: false,
    };

    return yield* Effect.gen(function* () {
      const response = yield* executePeerPost({
        httpClient: options.httpClient,
        url: `${peer.origin}${endpointPath}`,
        token: peer.resolved.token,
        body: payload,
        headers: {
          [McpInvocationContext.MODE_LIMIT_HEADER]: `${request.runtimeMode}/${request.interactionMode}`,
        },
        timeout,
      });

      if (hasUnsupportedProtocolHeader(response)) {
        return yield* makeError(
          "handoff_unavailable",
          "Linked peer portability protocol version is unsupported.",
        );
      }

      const bodyText = yield* response.text;
      if (response.status < 200 || response.status >= 300) {
        return yield* extractPeerError({
          status: response.status,
          bodyText,
          fallbackReason: "handoff_unavailable",
          fallbackMessage: "Remote host thread launch failed on the linked peer.",
          redactValues: peer.redactValues,
        });
      }

      const decoded = yield* decodeRemoteLaunchWireResponse(bodyText).pipe(
        Effect.mapError(() =>
          makeError(
            "handoff_unavailable",
            "Linked peer returned an unexpected remote launch response.",
          ),
        ),
      );

      if (
        (decoded.hostEnvironmentId !== undefined &&
          decoded.hostEnvironmentId !== request.hostEnvironmentId) ||
        (decoded.hostInstanceId !== undefined &&
          decoded.hostInstanceId !== request.hostInstanceId) ||
        (decoded.projectId !== undefined && decoded.projectId !== request.projectId)
      ) {
        return yield* makeError(
          "identity_changed",
          "Linked peer response did not match the pinned host instance or project.",
        );
      }

      return {
        threadId: decoded.threadId,
        ...(decoded.runId !== undefined ? { runId: decoded.runId } : {}),
      };
    }).pipe(
      Effect.mapError((error) =>
        mapTransportFailure(
          error,
          "Linked host environment is offline or timed out during thread launch.",
          peer.redactValues,
        ),
      ),
    );
  });

  return { launchHostThread };
}

/**
 * Creates a fail-closed peer grant revocation port for online `unlinkAccount`.
 * Returns `{ hostReachable: false, confirmed: false }` whenever the peer is offline,
 * timed out, returns 5xx, or lacks portability support so local state transitions cleanly
 * to `"pending_host_revocation"` instead of dropping revocation.
 */
export function makePeerRevocationPort(options: PeerRevocationPortOptions): PeerRevocationPort {
  const endpointPath = normalizeEndpointPath(
    options.endpointPath,
    PEER_PORTABILITY_ENDPOINTS.revokeGrant,
  );
  const timeout = options.requestTimeout ?? DEFAULT_REQUEST_TIMEOUT;
  const requireExplicit = options.requireExplicitPortabilityCapability ?? false;

  const revokeGrant: PeerRevocationPort["revokeGrant"] = Effect.fn(
    "PeerTransportAdapters.revokeGrant",
  )(function* (input) {
    const baseRedactValues = buildRedactValues(options.redactValues);

    const resolvedResult = yield* Effect.result(options.resolver.resolve(input.hostEnvironmentId));
    if (Result.isFailure(resolvedResult)) {
      return { hostReachable: false, confirmed: false };
    }
    const resolved = resolvedResult.success;

    if (resolved.link.environmentId !== input.hostEnvironmentId) {
      return { hostReachable: false, confirmed: false };
    }

    if (resolved.token.trim().length === 0) {
      return yield* makeError("unauthorized", "Peer link credential is missing.");
    }

    const origin = yield* verifyConfidentialPeerOrigin(resolved.url, options.transport);
    const capabilityCheck = yield* Effect.result(
      verifyPeerCapabilities(resolved.capabilities, requireExplicit),
    );
    if (Result.isFailure(capabilityCheck)) {
      return { hostReachable: false, confirmed: false };
    }

    const redactValues = buildRedactValues(baseRedactValues, resolved.token);

    return yield* Effect.gen(function* () {
      const response = yield* executePeerPost({
        httpClient: options.httpClient,
        url: `${origin}${endpointPath}`,
        token: resolved.token,
        body: {
          grantId: input.grantId,
          hostEnvironmentId: input.hostEnvironmentId,
          ...(input.reason !== undefined ? { reason: input.reason } : {}),
        },
        timeout,
      });

      if (hasUnsupportedProtocolHeader(response)) {
        return { hostReachable: false, confirmed: false } satisfies PeerRevocationResult;
      }

      if (
        response.status === 404 ||
        response.status === 405 ||
        response.status === 501 ||
        response.status >= 500
      ) {
        return { hostReachable: false, confirmed: false } satisfies PeerRevocationResult;
      }

      const bodyText = yield* response.text;
      if (response.status === 401 || response.status === 403) {
        return yield* extractPeerError({
          status: response.status,
          bodyText,
          fallbackReason: "unauthorized",
          fallbackMessage: "Linked peer rejected grant revocation credentials.",
          redactValues,
        });
      }

      if (response.status < 200 || response.status >= 300) {
        return { hostReachable: false, confirmed: false } satisfies PeerRevocationResult;
      }

      const decoded = yield* decodeRevocationWireResponse(bodyText).pipe(
        Effect.orElseSucceed(() => undefined),
      );
      if (decoded === undefined) {
        return { hostReachable: false, confirmed: false } satisfies PeerRevocationResult;
      }

      return {
        hostReachable: true,
        confirmed: decoded.confirmed,
        ...(decoded.reason !== undefined
          ? {
              reason: sanitizePeerMessage(
                decoded.reason,
                redactValues,
                decoded.confirmed ? "Grant revoked on host." : "Host did not confirm revocation.",
              ),
            }
          : {}),
      } satisfies PeerRevocationResult;
    }).pipe(
      Effect.catchIf(
        (error) => Cause.isTimeoutError(error) || HttpClientError.isHttpClientError(error),
        () =>
          Effect.succeed({ hostReachable: false, confirmed: false } satisfies PeerRevocationResult),
      ),
      Effect.mapError((error) =>
        mapTransportFailure(
          error,
          "Linked host environment failed during grant revocation.",
          redactValues,
        ),
      ),
    );
  });

  return { revokeGrant };
}

/**
 * Creates a fail-closed `ExecuteSingleOwnerTransferFn` over verified peer links.
 * Rejects unverified routes, unsupported peers, expired reviews, and unverified
 * destinations without ever storing exclusive sessions in reusable archives.
 */
export function makePeerSingleOwnerTransferPort(
  options: PeerSingleOwnerTransferPortOptions,
): ExecuteSingleOwnerTransferFn<PortabilityError, never> {
  const endpointPath = normalizeEndpointPath(
    options.endpointPath,
    PEER_PORTABILITY_ENDPOINTS.singleOwnerTransfer,
  );
  const timeout = options.requestTimeout ?? DEFAULT_REQUEST_TIMEOUT;
  const requireExplicit = options.requireExplicitPortabilityCapability ?? false;

  return Effect.fn("PeerTransportAdapters.executeSingleOwnerTransfer")(function* (
    context: SingleOwnerTransferExecutionContext,
  ): Effect.fn.Return<SingleOwnerTransferExecutionResult, PortabilityError> {
    if (
      "acceptedSourceImpact" in context &&
      (context as { readonly acceptedSourceImpact?: unknown }).acceptedSourceImpact !== true
    ) {
      return yield* makeError(
        "unauthorized",
        "Single-owner transfer requires explicit source impact confirmation.",
      );
    }

    const nowMs = yield* Clock.currentTimeMillis;
    const expiresAtMs = Date.parse(context.review.expiresAt);
    if (!Number.isFinite(expiresAtMs) || nowMs >= expiresAtMs) {
      return yield* makeError(
        "review_expired",
        "Single-owner transfer review has expired before transport.",
        true,
      );
    }

    const baseRedactValues = buildRedactValues(options.redactValues);
    const peer = yield* resolveVerifiedPeer({
      targetEnvironmentId: context.review.destinationEnvironmentId,
      resolver: options.resolver,
      transport: options.transport,
      requireExplicitPortabilityCapability: requireExplicit,
      redactValues: baseRedactValues,
    });

    const payload = {
      transferId: context.review.transferId,
      sourceEnvironmentId: context.review.sourceEnvironmentId,
      destinationEnvironmentId: context.review.destinationEnvironmentId,
      sourceInstanceId: context.review.sourceInstanceId,
      ...(context.review.destinationInstanceId !== undefined
        ? { destinationInstanceId: context.review.destinationInstanceId }
        : {}),
      driver: context.review.driver,
      authMethodId: context.review.authMethodId,
      ...(context.review.identityHint !== undefined
        ? { identityHint: context.review.identityHint }
        : {}),
      sourceImpact: context.review.sourceImpact,
      confirmationDigest: context.review.confirmationDigest,
      expiresAt: context.review.expiresAt,
      acceptedSourceImpact: true as const,
      storeInReusableArchive: false as const,
    };

    return yield* Effect.gen(function* () {
      const response = yield* executePeerPost({
        httpClient: options.httpClient,
        url: `${peer.origin}${endpointPath}`,
        token: peer.resolved.token,
        body: payload,
        timeout,
      });

      if (hasUnsupportedProtocolHeader(response)) {
        return yield* makeError(
          "handoff_unavailable",
          "Destination peer portability protocol version is unsupported.",
        );
      }

      const bodyText = yield* response.text;
      const isTransferOutcomeStatus =
        (response.status >= 200 && response.status < 300) ||
        response.status === 409 ||
        response.status === 422;

      if (!isTransferOutcomeStatus) {
        return yield* extractPeerError({
          status: response.status,
          bodyText,
          fallbackReason: "handoff_unavailable",
          fallbackMessage: "Destination peer failed during single-owner transfer.",
          redactValues: peer.redactValues,
        });
      }

      const decoded = yield* decodeTransferWireResponse(bodyText).pipe(
        Effect.mapError(() =>
          makeError(
            "handoff_unavailable",
            "Destination peer returned an unexpected single-owner transfer response.",
          ),
        ),
      );

      const destinationInstanceId =
        decoded.destinationInstanceId ?? context.review.destinationInstanceId;

      if (decoded.status === "transferred") {
        if (!decoded.destinationVerified) {
          return {
            status: "rejected_by_destination" as const,
            ...(destinationInstanceId !== undefined ? { destinationInstanceId } : {}),
            message:
              "Destination did not verify the transferred account; source account was left unchanged.",
            retryable: true,
          } satisfies SingleOwnerTransferExecutionResult;
        }
        return {
          status: "transferred" as const,
          ...(destinationInstanceId !== undefined ? { destinationInstanceId } : {}),
          destinationVerified: true,
          ...(decoded.sourceImpactApplied !== undefined
            ? { sourceImpactApplied: decoded.sourceImpactApplied }
            : {}),
        } satisfies SingleOwnerTransferExecutionResult;
      }

      const fallbacks = sanitizeFallbackAlternatives(
        decoded.fallbackAlternatives,
        peer.redactValues,
      );

      if (decoded.status === "rejected_by_destination") {
        return {
          status: "rejected_by_destination" as const,
          ...(destinationInstanceId !== undefined ? { destinationInstanceId } : {}),
          ...(decoded.message !== undefined
            ? {
                message: sanitizePeerMessage(
                  decoded.message,
                  peer.redactValues,
                  "Destination rejected the single-owner transfer; source account was left unchanged.",
                ),
              }
            : {}),
          ...(decoded.retryable !== undefined ? { retryable: decoded.retryable } : {}),
          ...(fallbacks !== undefined ? { fallbackAlternatives: fallbacks } : {}),
        } satisfies SingleOwnerTransferExecutionResult;
      }

      return {
        status: "rejected_by_provider" as const,
        ...(destinationInstanceId !== undefined ? { destinationInstanceId } : {}),
        sourceImpactApplied: decoded.sourceImpactApplied ?? false,
        ...(decoded.message !== undefined
          ? {
              message: sanitizePeerMessage(
                decoded.message,
                peer.redactValues,
                "Provider rejected the single-owner transfer.",
              ),
            }
          : {}),
        ...(decoded.retryable !== undefined ? { retryable: decoded.retryable } : {}),
        ...(fallbacks !== undefined ? { fallbackAlternatives: fallbacks } : {}),
      } satisfies SingleOwnerTransferExecutionResult;
    }).pipe(
      Effect.mapError((error) =>
        mapTransportFailure(
          error,
          "Destination peer is offline or timed out during single-owner transfer.",
          peer.redactValues,
        ),
      ),
    );
  });
}
