import type {
  ProviderInstanceEnvironment,
  ProviderInstanceEnvironmentVariable,
} from "@t3tools/contracts/providerInstance";
import {
  PortabilityError,
  type LinkedExecutionMode,
  type LinkedLocalModelRunAuthorization,
  type PortabilityErrorReason,
} from "@t3tools/contracts/providerPortability";
import type { ClaudeSettings } from "@t3tools/contracts/settings";
import type {
  ProviderPortabilityHooks,
  ProviderPortabilityLocalHostAuthInput,
  ProviderPortabilityLocalHostAuthResult,
  ProviderPortabilityMethodDeclaration,
} from "@t3tools/provider-core/server/portability";
import { isLocalLoopbackHost } from "@t3tools/shared/hostClassification";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";

import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import { customClaudeApiEndpointHost } from "../Drivers/ClaudeSkills.ts";
import {
  redactPortabilityError,
  sanitizePortabilityErrorMessage,
} from "./credentialPortability.ts";

export const CLAUDE_LOCAL_ROUTER_AUTH_METHOD_ID = "apiKey" as const;
export const CLAUDE_LOCAL_ROUTER_ALLOWED_PATHS = ["/v1/messages"] as const;

const DEFAULT_ANTHROPIC_VERSION = "2023-06-01";
const MAX_ERROR_BODY_BYTES = 8 * 1024;
const REDACTED_MARKER = "[REDACTED]";
const SSE_EVENT_SEPARATOR = /(?:\r\n|\r(?!\n)|\n){2}/u;
const SEPARATOR_OVERLAP = 3;

const CONSUMER_URL_OVERRIDE_KEYS = [
  "url",
  "targetUrl",
  "baseUrl",
  "endpoint",
  "endpointOrigin",
  "origin",
] as const;

const FORBIDDEN_CONSUMER_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "anthropic-api-key",
  "host",
  "cookie",
  "set-cookie",
  "forwarded",
  "x-real-ip",
  "via",
  "cf-ray",
]);

const ADC_OR_CLOUD_ENV_VARS = new Set([
  "GOOGLE_APPLICATION_CREDENTIALS",
  "CLAUDE_CODE_USE_VERTEX",
  "CLAUDE_CODE_USE_BEDROCK",
  "CLAUDE_CODE_USE_FOUNDRY",
]);

const UnknownJson = Schema.fromJsonString(Schema.Unknown);
const encodeUnknownJson = Schema.encodeSync(UnknownJson);
const decodeUnknownJsonOption = Schema.decodeUnknownOption(UnknownJson);

export interface ClaudeLocalRouterSupportOptions {
  readonly authMethodId?: string | undefined;
}

export type ClaudeLocalRouterSupportFailureReason =
  | "instance_disabled"
  | "unsupported_auth_method"
  | "ambient_or_adc_unsupported"
  | "missing_router_origin"
  | "invalid_router_origin"
  | "insecure_router_origin"
  | "missing_host_api_key";

export type ClaudeLocalRouterSupportResult =
  | {
      readonly supported: true;
      readonly executionModes: readonly ["host", "local_host_auth"];
      readonly routerOrigin: string;
    }
  | {
      readonly supported: false;
      readonly executionModes: readonly ["host"];
      readonly reasonCode: ClaudeLocalRouterSupportFailureReason;
      readonly message: string;
    };

export interface ClaudeLocalRouterStreamChunk {
  readonly kind: "sse_event" | "text_chunk";
  readonly event?: string;
  readonly data: string;
  readonly json?: unknown;
  readonly byteLength: number;
}

export interface ClaudeLocalRouterHostExecutorOptions {
  readonly environment?: ProviderInstanceEnvironment | undefined;
  readonly resolveEnvironment?: (
    authorization: LinkedLocalModelRunAuthorization,
  ) => Effect.Effect<ProviderInstanceEnvironment | undefined, PortabilityError>;
  readonly authMethodId?: string | undefined;
  readonly anthropicVersion?: string | undefined;
  readonly fetch?: typeof globalThis.fetch | undefined;
}

export interface CreateClaudeLocalRouterMethodOptions {
  readonly baseMethod?: ProviderPortabilityMethodDeclaration<ClaudeSettings> | undefined;
  readonly resolveEnvironment: (
    authorization: LinkedLocalModelRunAuthorization,
  ) => Effect.Effect<ProviderInstanceEnvironment | undefined, PortabilityError>;
  readonly anthropicVersion?: string | undefined;
  readonly fetch?: typeof globalThis.fetch | undefined;
}

interface ResolvedInstanceSecrets {
  readonly apiKey?: string;
  readonly baseUrl?: string;
  readonly hasOauthToken: boolean;
  readonly hasAdcOrCloudBackend: boolean;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function readLiteralEnvString(variable: ProviderInstanceEnvironmentVariable): string | undefined {
  if (variable.valueRedacted === true || typeof variable.value !== "string") {
    return undefined;
  }
  const trimmed = variable.value.trim();
  if (trimmed.length === 0 || trimmed === SECRET_REDACTED || trimmed.includes(SECRET_REDACTED)) {
    return undefined;
  }
  return trimmed;
}

function isTruthyCloudFlag(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  return normalized.length > 0 && normalized !== "0" && normalized !== "false";
}

// Reads strictly from the instance's explicit environment list so ambient host process.env
// credentials and ADC files are never silently inherited.
function inspectInstanceEnvironment(
  environment: ProviderInstanceEnvironment | undefined,
): ResolvedInstanceSecrets {
  let apiKey: string | undefined;
  let baseUrl: string | undefined;
  let hasOauthToken = false;
  let hasAdcOrCloudBackend = false;

  for (const variable of environment ?? []) {
    if (variable.name === "ANTHROPIC_API_KEY") {
      apiKey = readLiteralEnvString(variable);
      continue;
    }
    if (variable.name === "ANTHROPIC_BASE_URL") {
      baseUrl = typeof variable.value === "string" ? variable.value.trim() || undefined : undefined;
      continue;
    }
    if (variable.name === "CLAUDE_CODE_OAUTH_TOKEN") {
      hasOauthToken = typeof variable.value === "string" ? variable.value.trim().length > 0 : true;
      continue;
    }
    if (ADC_OR_CLOUD_ENV_VARS.has(variable.name)) {
      hasAdcOrCloudBackend =
        typeof variable.value !== "string"
          ? true
          : variable.name === "GOOGLE_APPLICATION_CREDENTIALS"
            ? variable.value.trim().length > 0
            : isTruthyCloudFlag(variable.value);
    }
  }

  return {
    ...(apiKey !== undefined ? { apiKey } : {}),
    ...(baseUrl !== undefined ? { baseUrl } : {}),
    hasOauthToken,
    hasAdcOrCloudBackend,
  };
}

function validateRouterOrigin(rawBaseUrl: string | undefined):
  | { readonly ok: true; readonly origin: string }
  | {
      readonly ok: false;
      readonly reasonCode:
        | "missing_router_origin"
        | "invalid_router_origin"
        | "insecure_router_origin";
      readonly message: string;
    } {
  if (!rawBaseUrl) {
    return {
      ok: false,
      reasonCode: "missing_router_origin",
      message: "Claude local router execution requires an explicit instance ANTHROPIC_BASE_URL.",
    };
  }

  const parsed = URL.parse(rawBaseUrl);
  if (
    parsed === null ||
    (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.hostname === "" ||
    customClaudeApiEndpointHost(parsed.origin) === undefined
  ) {
    return {
      ok: false,
      reasonCode: "invalid_router_origin",
      message:
        "Claude local router execution requires a valid explicit custom router origin in ANTHROPIC_BASE_URL.",
    };
  }

  if (parsed.protocol === "http:" && !isLocalLoopbackHost(parsed.hostname)) {
    return {
      ok: false,
      reasonCode: "insecure_router_origin",
      message: "Plain HTTP router endpoints are restricted to loopback addresses.",
    };
  }

  return { ok: true, origin: parsed.origin };
}

/**
 * Determines whether a Claude provider instance qualifies for `local_host_auth` through an
 * explicit instance-scoped API key and custom router origin, rejecting CLI/OAuth and ADC/ambient env.
 */
export function resolveClaudeLocalRouterSupport(
  config: Pick<ClaudeSettings, "enabled"> | undefined,
  environment: ProviderInstanceEnvironment | undefined,
  options?: ClaudeLocalRouterSupportOptions,
): ClaudeLocalRouterSupportResult {
  if (config?.enabled === false) {
    return {
      supported: false,
      executionModes: ["host"],
      reasonCode: "instance_disabled",
      message: "Disabled Claude instances do not support local host authorization.",
    };
  }

  const methodId = options?.authMethodId?.trim();
  if (methodId !== undefined && methodId !== CLAUDE_LOCAL_ROUTER_AUTH_METHOD_ID) {
    return {
      supported: false,
      executionModes: ["host"],
      reasonCode: "unsupported_auth_method",
      message: "Only Claude explicit API-key instances support local host router execution.",
    };
  }

  const inspected = inspectInstanceEnvironment(environment);
  if (inspected.hasOauthToken) {
    return {
      supported: false,
      executionModes: ["host"],
      reasonCode: "unsupported_auth_method",
      message: "Claude CLI and OAuth sessions do not support local host router execution.",
    };
  }

  if (inspected.hasAdcOrCloudBackend) {
    return {
      supported: false,
      executionModes: ["host"],
      reasonCode: "ambient_or_adc_unsupported",
      message:
        "ADC and cloud-backend credentials are not supported for local host router execution.",
    };
  }

  const originResult = validateRouterOrigin(inspected.baseUrl);
  if (!originResult.ok) {
    return {
      supported: false,
      executionModes: ["host"],
      reasonCode: originResult.reasonCode,
      message: originResult.message,
    };
  }

  if (!inspected.apiKey) {
    return {
      supported: false,
      executionModes: ["host"],
      reasonCode: "missing_host_api_key",
      message: "Claude local router execution requires an explicit host-held ANTHROPIC_API_KEY.",
    };
  }

  return {
    supported: true,
    executionModes: ["host", "local_host_auth"],
    routerOrigin: originResult.origin,
  };
}

function mapSupportFailureReason(
  reasonCode: ClaudeLocalRouterSupportFailureReason,
): PortabilityErrorReason {
  switch (reasonCode) {
    case "insecure_router_origin":
      return "insecure_transport";
    case "instance_disabled":
    case "unsupported_auth_method":
    case "ambient_or_adc_unsupported":
      return "unsupported_mode";
    case "missing_router_origin":
    case "invalid_router_origin":
    case "missing_host_api_key":
      return "unauthorized";
  }
}

function redactLiteralSecret(value: string, secret: string): string {
  const trimmed = secret.trim();
  if (trimmed.length === 0) return value;
  return value.includes(trimmed) ? value.replaceAll(trimmed, REDACTED_MARKER) : value;
}

function isForbiddenConsumerHeaderName(name: string): boolean {
  const lower = name.trim().toLowerCase();
  return FORBIDDEN_CONSUMER_HEADERS.has(lower) || lower.startsWith("x-forwarded-");
}

function hasConsumerUrlOverride(record: Readonly<Record<string, unknown>>): boolean {
  return CONSUMER_URL_OVERRIDE_KEYS.some((key) => record[key] !== undefined);
}

const parseValidatedRouterPayload = Effect.fn(
  "ClaudeLocalRouterAdapter.parseValidatedRouterPayload",
)(function* (
  payload: unknown,
  authorization: LinkedLocalModelRunAuthorization,
): Effect.fn.Return<
  { readonly path: "/v1/messages"; readonly bodyJson: string },
  PortabilityError
> {
  if (!isPlainRecord(payload)) {
    return yield* new PortabilityError({
      reason: "unauthorized",
      message: "Local model request payload must be a JSON object.",
      retryable: false,
    });
  }

  if (hasConsumerUrlOverride(payload)) {
    return yield* new PortabilityError({
      reason: "unauthorized",
      message: "Consumer destination URL overrides are prohibited for local host authorization.",
      retryable: false,
    });
  }

  if (payload.headers !== undefined) {
    if (!isPlainRecord(payload.headers)) {
      return yield* new PortabilityError({
        reason: "unauthorized",
        message: "Consumer header forwarding is prohibited for local host authorization.",
        retryable: false,
      });
    }
    const headerNames = Object.keys(payload.headers);
    if (headerNames.some(isForbiddenConsumerHeaderName) || headerNames.length > 0) {
      return yield* new PortabilityError({
        reason: "unauthorized",
        message: "Consumer header forwarding is prohibited for local host authorization.",
        retryable: false,
      });
    }
  }

  if (payload.method !== undefined) {
    if (typeof payload.method !== "string" || payload.method.trim().toUpperCase() !== "POST") {
      return yield* new PortabilityError({
        reason: "unauthorized",
        message: "Only POST requests are permitted for Claude local router execution.",
        retryable: false,
      });
    }
  }

  const requestedPath =
    payload.path === undefined
      ? "/v1/messages"
      : typeof payload.path === "string"
        ? payload.path.trim()
        : "";
  if (requestedPath !== "/v1/messages") {
    return yield* new PortabilityError({
      reason: "unauthorized",
      message:
        "Only the allowlisted /v1/messages path is permitted for Claude local router execution.",
      retryable: false,
    });
  }

  let requestBody: Record<string, unknown>;
  if (payload.body !== undefined) {
    if (!isPlainRecord(payload.body)) {
      return yield* new PortabilityError({
        reason: "unauthorized",
        message: "Local model request body must be a JSON object.",
        retryable: false,
      });
    }
    if (hasConsumerUrlOverride(payload.body)) {
      return yield* new PortabilityError({
        reason: "unauthorized",
        message: "Consumer destination URL overrides are prohibited for local host authorization.",
        retryable: false,
      });
    }
    requestBody = { ...payload.body };
  } else {
    const { path: _path, method: _method, headers: _headers, ...rest } = payload;
    requestBody = rest;
  }

  const requestedModel = typeof requestBody.model === "string" ? requestBody.model.trim() : "";
  if (requestedModel.length === 0 || requestedModel !== authorization.approvedModel) {
    return yield* new PortabilityError({
      reason: "unauthorized",
      message: "Requested model does not match the run-bound approvedModel.",
      retryable: false,
    });
  }

  const outboundBody: Record<string, unknown> = {
    ...requestBody,
    model: authorization.approvedModel,
    stream: typeof requestBody.stream === "boolean" ? requestBody.stream : true,
  };

  const bodyJson = yield* Effect.try({
    try: () => encodeUnknownJson(outboundBody),
    catch: () =>
      new PortabilityError({
        reason: "unauthorized",
        message: "Local model request payload could not be serialized as JSON.",
        retryable: false,
      }),
  });

  return { path: "/v1/messages", bodyJson };
});

const validateAuthorizationForClaudeRouter = Effect.fn(
  "ClaudeLocalRouterAdapter.validateAuthorization",
)(function* (
  authorization: LinkedLocalModelRunAuthorization,
  options?: ClaudeLocalRouterHostExecutorOptions,
): Effect.fn.Return<void, PortabilityError> {
  if ((authorization.executionMode as string) !== "local_host_auth") {
    return yield* new PortabilityError({
      reason: "unsupported_mode",
      message: "Authorization executionMode must be local_host_auth.",
      retryable: false,
    });
  }

  if (authorization.driver !== "claudeAgent") {
    return yield* new PortabilityError({
      reason: "unsupported_mode",
      message: "Claude local router adapter only supports the claudeAgent driver.",
      retryable: false,
    });
  }

  const methodId = authorization.authMethodId?.trim();
  if (methodId !== undefined && methodId !== CLAUDE_LOCAL_ROUTER_AUTH_METHOD_ID) {
    return yield* new PortabilityError({
      reason: "unsupported_mode",
      message: "Claude local router adapter only supports explicit apiKey authorization.",
      retryable: false,
    });
  }

  const optionMethodId = options?.authMethodId?.trim();
  if (optionMethodId !== undefined && optionMethodId !== CLAUDE_LOCAL_ROUTER_AUTH_METHOD_ID) {
    return yield* new PortabilityError({
      reason: "unsupported_mode",
      message: "Claude local router adapter only supports explicit apiKey configuration.",
      retryable: false,
    });
  }

  if (
    (authorization.allowArbitraryUrls as boolean) !== false ||
    (authorization.allowHeaderForwarding as boolean) !== false
  ) {
    return yield* new PortabilityError({
      reason: "unauthorized",
      message: "Run authorization must forbid arbitrary URLs and header forwarding.",
      retryable: false,
    });
  }

  if (authorization.cancelled) {
    return yield* new PortabilityError({
      reason: "grant_revoked",
      message: "Local model run authorization has been cancelled.",
      retryable: false,
    });
  }

  const expiresAtMs = Date.parse(authorization.expiresAt);
  if (!Number.isFinite(expiresAtMs)) {
    return yield* new PortabilityError({
      reason: "unauthorized",
      message: "Local model run authorization has an invalid expiration timestamp.",
      retryable: false,
    });
  }

  const nowMs = yield* Clock.currentTimeMillis;
  if (nowMs >= expiresAtMs) {
    return yield* new PortabilityError({
      reason: "grant_expired",
      message: "Local model run authorization has expired.",
      retryable: false,
    });
  }

  if (authorization.approvedModel.trim().length === 0) {
    return yield* new PortabilityError({
      reason: "unauthorized",
      message: "Local model run authorization requires a non-empty approvedModel.",
      retryable: false,
    });
  }

  if (
    !Number.isSafeInteger(authorization.maxStreamingBytes) ||
    authorization.maxStreamingBytes <= 0
  ) {
    return yield* new PortabilityError({
      reason: "limit_exceeded",
      message: "Local model run authorization has an invalid maxStreamingBytes limit.",
      retryable: false,
    });
  }
});

function parseSseEventChunk(
  rawEvent: string,
  byteLength: number,
  hostApiKey: string,
): ClaudeLocalRouterStreamChunk | undefined {
  const lines = rawEvent.split(/\r\n|\r|\n/u);
  let event: string | undefined;
  const dataLines: Array<string> = [];

  for (const line of lines) {
    if (line.startsWith(":") || line.trim().length === 0) continue;
    if (line === "event" || line.startsWith("event:")) {
      const value = line.slice("event".length).replace(/^:/u, "").trim();
      if (value.length > 0) {
        event = redactLiteralSecret(value, hostApiKey);
      }
    } else if (line.startsWith("data:")) {
      dataLines.push(line.slice("data:".length).trimStart());
    }
  }

  if (dataLines.length === 0 && event === undefined) {
    return undefined;
  }

  const data = redactLiteralSecret(dataLines.join("\n"), hostApiKey);
  const decodedJson = Option.getOrUndefined(decodeUnknownJsonOption(data));
  return {
    kind: "sse_event",
    ...(event !== undefined ? { event } : {}),
    data,
    ...(decodedJson !== undefined ? { json: decodedJson } : {}),
    byteLength,
  };
}

function mapFetchFailure(cause: unknown, hostApiKey: string, aborted: boolean): PortabilityError {
  if (aborted) {
    return new PortabilityError({
      reason: "grant_revoked",
      message: "Local model run was cancelled.",
      retryable: false,
    });
  }
  const causeRecord = isPlainRecord(cause) ? cause : undefined;
  const nestedCause =
    causeRecord && isPlainRecord(causeRecord.cause) ? causeRecord.cause : undefined;
  const combinedMessage = [
    cause instanceof Error ? cause.message : "",
    typeof nestedCause?.message === "string" ? nestedCause.message : "",
  ]
    .filter((part) => part.length > 0)
    .join(" ");

  if (/redirect/i.test(combinedMessage)) {
    return new PortabilityError({
      reason: "unauthorized",
      message: "Upstream router redirect responses are prohibited.",
      retryable: false,
    });
  }

  return redactPortabilityError(cause, {
    fallbackReason: "host_offline",
    fallbackMessage: "Upstream Claude router could not be reached.",
    redactValues: [hostApiKey],
  });
}

function mapHttpErrorStatus(status: number): PortabilityErrorReason {
  if (status === 401 || status === 403) return "unauthorized";
  if (status === 429) return "limit_exceeded";
  if (status >= 502 && status <= 504) return "host_offline";
  return "unauthorized";
}

async function readBoundedResponseText(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<string> {
  if (body === null) return "";
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let totalBytes = 0;
  let text = "";
  try {
    while (totalBytes < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      const remaining = maxBytes - totalBytes;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      totalBytes += slice.byteLength;
      text += decoder.decode(slice, { stream: true });
      if (value.byteLength > remaining) break;
    }
    text += decoder.decode();
    return text;
  } finally {
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}

async function* iterateRouterResponseChunks(options: {
  readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  readonly isSse: boolean;
  readonly maxStreamingBytes: number;
  readonly hostApiKey: string;
  readonly upstreamAbortController: AbortController;
  readonly consumerAbortSignal?: AbortSignal | undefined;
}): AsyncGenerator<ClaudeLocalRouterStreamChunk> {
  const decoder = new TextDecoder();
  const byteEncoder = new TextEncoder();
  let totalWireBytes = 0;

  const assertNotCancelled = () => {
    if (options.consumerAbortSignal?.aborted || options.upstreamAbortController.signal.aborted) {
      throw new PortabilityError({
        reason: "grant_revoked",
        message: "Local model run was cancelled.",
        retryable: false,
      });
    }
  };

  const assertWithinBudget = (addedBytes: number) => {
    totalWireBytes += addedBytes;
    if (totalWireBytes > options.maxStreamingBytes) {
      options.upstreamAbortController.abort();
      throw new PortabilityError({
        reason: "limit_exceeded",
        message: sanitizePortabilityErrorMessage(
          `Local model stream exceeded maxStreamingBytes (${options.maxStreamingBytes}).`,
          [options.hostApiKey],
        ),
        retryable: false,
      });
    }
  };

  if (options.isSse) {
    let eventParts: Array<string> = [];
    let unscanned = "";

    while (true) {
      assertNotCancelled();
      let result: { readonly done: boolean; readonly value?: Uint8Array | undefined };
      try {
        result = await options.reader.read();
      } catch (cause) {
        assertNotCancelled();
        throw mapFetchFailure(cause, options.hostApiKey, false);
      }
      assertNotCancelled();

      if (result.done || !result.value) {
        const trailing = eventParts.join("") + unscanned + decoder.decode();
        if (trailing.trim().length > 0) {
          const parsed = parseSseEventChunk(
            trailing,
            byteEncoder.encode(trailing).byteLength,
            options.hostApiKey,
          );
          if (parsed) yield parsed;
        }
        return;
      }

      assertWithinBudget(result.value.byteLength);
      let text = unscanned + decoder.decode(result.value, { stream: true });
      let separator = SSE_EVENT_SEPARATOR.exec(text);
      while (separator !== null) {
        eventParts.push(text.slice(0, separator.index));
        const rawEvent = eventParts.join("");
        eventParts = [];
        text = text.slice(separator.index + separator[0].length);
        const parsed = parseSseEventChunk(
          rawEvent,
          byteEncoder.encode(rawEvent).byteLength,
          options.hostApiKey,
        );
        if (parsed) yield parsed;
        separator = SSE_EVENT_SEPARATOR.exec(text);
      }
      const scannedLength = Math.max(0, text.length - SEPARATOR_OVERLAP);
      eventParts.push(text.slice(0, scannedLength));
      unscanned = text.slice(scannedLength);
    }
  }

  // Hold back at most secret.length - 1 characters so a secret split across chunks is still scrubbed.
  const overlapChars = Math.max(0, options.hostApiKey.length - 1);
  let pendingText = "";

  while (true) {
    assertNotCancelled();
    let result: { readonly done: boolean; readonly value?: Uint8Array | undefined };
    try {
      result = await options.reader.read();
    } catch (cause) {
      assertNotCancelled();
      throw mapFetchFailure(cause, options.hostApiKey, false);
    }
    assertNotCancelled();

    if (result.done || !result.value) {
      const finalText = redactLiteralSecret(pendingText + decoder.decode(), options.hostApiKey);
      if (finalText.length > 0) {
        yield {
          kind: "text_chunk",
          data: finalText,
          byteLength: byteEncoder.encode(finalText).byteLength,
        };
      }
      return;
    }

    assertWithinBudget(result.value.byteLength);
    pendingText += decoder.decode(result.value, { stream: true });
    if (pendingText.length > overlapChars) {
      const safeEmitLength = pendingText.length - overlapChars;
      const scrubbed = redactLiteralSecret(pendingText, options.hostApiKey);
      const emitText = scrubbed.slice(0, Math.min(safeEmitLength, scrubbed.length));
      pendingText = scrubbed.slice(emitText.length);
      if (emitText.length > 0) {
        yield {
          kind: "text_chunk",
          data: emitText,
          byteLength: byteEncoder.encode(emitText).byteLength,
        };
      }
    }
  }
}

function buildRouterResponseStream(options: {
  readonly response: Response;
  readonly maxStreamingBytes: number;
  readonly hostApiKey: string;
  readonly upstreamAbortController: AbortController;
  readonly consumerAbortSignal?: AbortSignal | undefined;
}): Stream.Stream<ClaudeLocalRouterStreamChunk, PortabilityError> {
  const body = options.response.body;
  if (body === null) {
    return Stream.empty;
  }

  const mediaType = (options.response.headers.get("content-type") ?? "")
    .split(";", 1)[0]!
    .trim()
    .toLowerCase();
  const isSse = mediaType === "text/event-stream";

  return Stream.unwrap(
    Effect.acquireRelease(
      Effect.sync(() => {
        const reader = body.getReader();
        const onConsumerAbort = () => {
          options.upstreamAbortController.abort();
          void reader.cancel().catch(() => undefined);
        };
        if (options.consumerAbortSignal) {
          if (options.consumerAbortSignal.aborted) {
            onConsumerAbort();
          } else {
            options.consumerAbortSignal.addEventListener("abort", onConsumerAbort, { once: true });
          }
        }
        return { reader, onConsumerAbort };
      }),
      ({ reader, onConsumerAbort }) =>
        Effect.promise(async () => {
          options.consumerAbortSignal?.removeEventListener("abort", onConsumerAbort);
          options.upstreamAbortController.abort();
          await reader.cancel().catch(() => undefined);
          reader.releaseLock();
        }),
    ).pipe(
      Effect.map(({ reader }) =>
        Stream.fromAsyncIterable(
          iterateRouterResponseChunks({
            reader,
            isSse,
            maxStreamingBytes: options.maxStreamingBytes,
            hostApiKey: options.hostApiKey,
            upstreamAbortController: options.upstreamAbortController,
            consumerAbortSignal: options.consumerAbortSignal,
          }),
          (cause) =>
            isPortabilityError(cause)
              ? redactPortabilityError(cause, { redactValues: [options.hostApiKey] })
              : mapFetchFailure(
                  cause,
                  options.hostApiKey,
                  options.consumerAbortSignal?.aborted === true,
                ),
        ),
      ),
    ),
  );
}

const isPortabilityError = Schema.is(PortabilityError);

function createUpstreamAbortBridge(consumerAbortSignal: AbortSignal | undefined): {
  readonly controller: AbortController;
  readonly cleanup: () => void;
} {
  const controller = new AbortController();
  const onAbort = () => {
    controller.abort();
  };
  consumerAbortSignal?.addEventListener("abort", onAbort, { once: true });
  return {
    controller,
    cleanup: () => {
      consumerAbortSignal?.removeEventListener("abort", onAbort);
    },
  };
}

/**
 * Executes a single run-bound Claude Messages API request against the host's configured
 * `ANTHROPIC_BASE_URL` router origin, injecting the host-only `ANTHROPIC_API_KEY` solely on the
 * outbound host-to-router request and scrubbing any secret leakage from streams and errors.
 */
export const executeClaudeLocalRouterModelRequest = Effect.fn(
  "ClaudeLocalRouterAdapter.executeModelRequest",
)(function* (
  input: ProviderPortabilityLocalHostAuthInput<ClaudeSettings>,
  options?: ClaudeLocalRouterHostExecutorOptions,
): Effect.fn.Return<ProviderPortabilityLocalHostAuthResult, PortabilityError> {
  yield* validateAuthorizationForClaudeRouter(input.authorization, options);

  const environment = options?.resolveEnvironment
    ? yield* options.resolveEnvironment(input.authorization)
    : options?.environment;

  const support = resolveClaudeLocalRouterSupport(input.config, environment, {
    authMethodId: options?.authMethodId ?? input.authorization.authMethodId,
  });
  if (!support.supported) {
    return yield* new PortabilityError({
      reason: mapSupportFailureReason(support.reasonCode),
      message: support.message,
      retryable: false,
    });
  }

  if (input.authorization.hostConfiguredEndpointOrigin !== undefined) {
    const authorizedOrigin = URL.parse(input.authorization.hostConfiguredEndpointOrigin)?.origin;
    if (authorizedOrigin !== support.routerOrigin) {
      return yield* new PortabilityError({
        reason: "unauthorized",
        message: "Authorization endpoint origin does not match host-configured router origin.",
        retryable: false,
      });
    }
  }

  const hostApiKey = inspectInstanceEnvironment(environment).apiKey;
  if (!hostApiKey) {
    return yield* new PortabilityError({
      reason: "unauthorized",
      message: "Claude local router execution requires an explicit host-held ANTHROPIC_API_KEY.",
      retryable: false,
    });
  }

  const validatedRequest = yield* parseValidatedRouterPayload(input.payload, input.authorization);

  if (input.abortSignal?.aborted) {
    return yield* new PortabilityError({
      reason: "grant_revoked",
      message: "Local model run was cancelled.",
      retryable: false,
    });
  }

  const { controller: upstreamAbortController, cleanup: cleanupPreStreamAbort } =
    createUpstreamAbortBridge(input.abortSignal);

  const targetUrl = new URL(validatedRequest.path, support.routerOrigin).toString();
  const fetchImpl = options?.fetch ?? globalThis.fetch;

  const response = yield* Effect.tryPromise({
    try: () =>
      fetchImpl(targetUrl, {
        method: "POST",
        redirect: "manual",
        signal: upstreamAbortController.signal,
        headers: {
          "content-type": "application/json",
          accept: "text/event-stream",
          "anthropic-version": options?.anthropicVersion ?? DEFAULT_ANTHROPIC_VERSION,
          "x-api-key": hostApiKey,
        },
        body: validatedRequest.bodyJson,
      }),
    catch: (cause) => mapFetchFailure(cause, hostApiKey, input.abortSignal?.aborted === true),
  }).pipe(Effect.ensuring(Effect.sync(cleanupPreStreamAbort)));

  if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
    yield* Effect.promise(
      () => response.body?.cancel().catch(() => undefined) ?? Promise.resolve(),
    );
    return yield* new PortabilityError({
      reason: "unauthorized",
      message: `Upstream router redirect responses are prohibited (HTTP ${response.status}).`,
      retryable: false,
    });
  }

  if (!response.ok) {
    const rawErrorText = yield* Effect.promise(() =>
      readBoundedResponseText(
        response.body,
        Math.min(MAX_ERROR_BODY_BYTES, input.authorization.maxStreamingBytes),
      ),
    );
    const sanitizedDetail = sanitizePortabilityErrorMessage(
      rawErrorText,
      [hostApiKey],
      `Upstream router rejected request (HTTP ${response.status}).`,
    );
    return yield* new PortabilityError({
      reason: mapHttpErrorStatus(response.status),
      message: sanitizePortabilityErrorMessage(
        `Upstream router failed (HTTP ${response.status}): ${sanitizedDetail}`,
        [hostApiKey],
      ),
      retryable: false,
    });
  }

  const stream = buildRouterResponseStream({
    response,
    maxStreamingBytes: input.authorization.maxStreamingBytes,
    hostApiKey,
    upstreamAbortController,
    consumerAbortSignal: input.abortSignal,
  });

  return {
    accepted: true,
    stream,
  };
});

/**
 * Builds the `ProviderPortabilityHooks.executeLocalHostAuth` hook for Claude Code's explicit
 * API-key router configuration (`ANTHROPIC_BASE_URL` + host-held `ANTHROPIC_API_KEY`).
 */
export function makeClaudeLocalRouterHostExecutor(
  options?: ClaudeLocalRouterHostExecutorOptions,
): NonNullable<ProviderPortabilityHooks<ClaudeSettings>["executeLocalHostAuth"]> {
  return (input) => executeClaudeLocalRouterModelRequest(input, options);
}

/**
 * Opt-in portability method builder for `ClaudeDriver` once Task 5.5 wires host run-bound
 * authorization (`LocalHostAuthService`) into the runtime.
 */
export function createClaudeLocalRouterMethod(
  options: CreateClaudeLocalRouterMethodOptions,
): ProviderPortabilityMethodDeclaration<ClaudeSettings> {
  const existingModes = options.baseMethod?.executionModes ?? ["host"];
  const executionModes: ReadonlyArray<LinkedExecutionMode> = existingModes.includes(
    "local_host_auth",
  )
    ? existingModes
    : [...existingModes, "local_host_auth"];

  return {
    ...(options.baseMethod ?? {
      methodId: CLAUDE_LOCAL_ROUTER_AUTH_METHOD_ID,
      label: "Claude API key",
      credentialOwner: "env" as const,
      credentialExportable: true,
      singleOwnerTransferSupported: false,
      disposition: "independent_reusable" as const,
    }),
    executionModes,
    executeLocalHostAuth: makeClaudeLocalRouterHostExecutor({
      resolveEnvironment: options.resolveEnvironment,
      authMethodId: CLAUDE_LOCAL_ROUTER_AUTH_METHOD_ID,
      ...(options.anthropicVersion !== undefined
        ? { anthropicVersion: options.anthropicVersion }
        : {}),
      ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
    }),
  };
}
