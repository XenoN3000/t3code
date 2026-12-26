import {
  IsoDateTime,
  TrimmedNonEmptyString,
  type AuthSessionId,
  type EnvironmentId,
} from "@t3tools/contracts/baseSchemas";
import {
  ArchiveDigest,
  FORBIDDEN_PORTABILITY_SECRET_KEYS,
  PortabilityArchiveEnvelope,
  PortabilityArchiveHeader,
  PortabilityError,
  PortabilityOperationId,
  PortabilityReviewId,
  PortabilityTransferId,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS,
  T3_ACCOUNTS_MAX_PASSWORD_LENGTH,
  T3_ACCOUNTS_MIN_PASSWORD_LENGTH,
  type PortabilityErrorReason,
} from "@t3tools/contracts/providerPortability";
import { isLocalLoopbackHost } from "@t3tools/shared/hostClassification";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import * as SecureRandom from "effect/crypto/SecureRandom";

import {
  computeArchiveDigest,
  decodeArchiveBytes,
  decodeArchiveEnvelopeJson,
  encodeArchiveBytes,
} from "./archiveCodec.ts";
import { sanitizePortabilityErrorMessage } from "./credentialPortability.ts";

export const DEFAULT_PASSWORD_SESSION_TTL = Duration.minutes(5);
export const DEFAULT_ENCRYPTED_TRANSFER_TTL = Duration.minutes(5);
export const DEFAULT_MAX_PASSWORD_SESSIONS_PER_CALLER = 4;
export const DEFAULT_MAX_PASSWORD_SESSIONS_PER_ENVIRONMENT = 16;
export const DEFAULT_MAX_TOTAL_PASSWORD_SESSIONS = 64;

const MAX_ARCHIVE_BASE64_CHARS = Math.ceil(T3_ACCOUNTS_MAX_ARCHIVE_BYTES / 3) * 4 + 64;
const MAX_ERROR_MESSAGE_LENGTH = 512;
const BASE64_OR_URL_PATTERN = /^[A-Za-z0-9+/_-]+={0,2}$/;

const FORWARDING_HEADER_NAMES = new Set([
  "x-forwarded-for",
  "x-forwarded-proto",
  "x-forwarded-host",
  "x-forwarded-port",
  "forwarded",
  "x-real-ip",
  "cf-ray",
  "via",
]);

const FORBIDDEN_SECRET_KEY_LOOKUP = new Set(
  FORBIDDEN_PORTABILITY_SECRET_KEYS.map((key) => key.toLowerCase()),
);

const utf8Encoder = new TextEncoder();
const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });

export const PortabilityPasswordSessionId = TrimmedNonEmptyString.check(
  Schema.isMaxLength(128),
).pipe(Schema.brand("PortabilityPasswordSessionId"));
export type PortabilityPasswordSessionId = typeof PortabilityPasswordSessionId.Type;

export type PortabilityRouteSensitivity = "configuration_only" | "secret_bearing";

export type PortabilityRouteOperation =
  | "configuration_inspection"
  | "password_entry"
  | "credential_export"
  | "encrypted_upload"
  | "encrypted_download";

export interface ConfidentialRouteTransport {
  readonly scheme?: string | undefined;
  readonly isLoopback?: boolean | undefined;
  readonly remoteAddress?: string | undefined;
  readonly isTls?: boolean | undefined;
  readonly peerVerified?: boolean | undefined;
  readonly verifiedPeerIdentity?: string | undefined;
  readonly relayVerified?: boolean | undefined;
  readonly relayEncrypted?: boolean | undefined;
  readonly verifiedRelayIdentity?: string | undefined;
  readonly trustedProxyVerified?: boolean | undefined;
  readonly transportHeader?: string | undefined;
  readonly headers?:
    | Readonly<Record<string, string | ReadonlyArray<string> | undefined>>
    | undefined;
}

export interface AssertConfidentialRouteInput {
  readonly transport: ConfidentialRouteTransport;
  readonly operation?: PortabilityRouteOperation | undefined;
  readonly sensitivity?: PortabilityRouteSensitivity | undefined;
}

export interface VerifiedRouteResult {
  readonly verified: true;
  readonly sensitivity: PortabilityRouteSensitivity;
  readonly channel: "configuration_only" | "loopback" | "verified_tls" | "verified_relay";
}

export type PortabilityPasswordOperationKind = "export" | "inspect";

export type PasswordSessionStatus = "open" | "submitted" | "consumed" | "cancelled" | "expired";

export interface PasswordSessionHandle {
  readonly passwordSessionId: PortabilityPasswordSessionId;
  readonly sessionId: AuthSessionId;
  readonly environmentId: EnvironmentId;
  readonly operationKind: PortabilityPasswordOperationKind;
  readonly reviewId?: PortabilityReviewId | undefined;
  readonly operationId?: PortabilityOperationId | undefined;
  readonly status: PasswordSessionStatus;
  readonly createdAt: IsoDateTime;
  readonly expiresAt: IsoDateTime;
}

export interface OpenPasswordSessionInput {
  readonly sessionId: AuthSessionId;
  readonly operationKind: PortabilityPasswordOperationKind;
  readonly environmentId: EnvironmentId;
  readonly reviewId?: PortabilityReviewId | undefined;
  readonly operationId?: PortabilityOperationId | undefined;
  readonly transport?: ConfidentialRouteTransport | undefined;
}

export interface SubmitPasswordInput {
  readonly passwordSessionId: PortabilityPasswordSessionId;
  readonly sessionId: AuthSessionId;
  readonly environmentId?: EnvironmentId | undefined;
  readonly password: string | Redacted.Redacted<string>;
  readonly transport?: ConfidentialRouteTransport | undefined;
}

export interface ConsumePasswordInput {
  readonly passwordSessionId: PortabilityPasswordSessionId;
  readonly sessionId: AuthSessionId;
  readonly environmentId?: EnvironmentId | undefined;
  readonly operationKind?: PortabilityPasswordOperationKind | undefined;
}

export interface CancelPasswordSessionInput {
  readonly passwordSessionId: PortabilityPasswordSessionId;
  readonly sessionId: AuthSessionId;
  readonly environmentId?: EnvironmentId | undefined;
}

export type EncryptedTransferKind = "upload" | "download";

export type EncryptedTransferStatus = "staged" | "consumed" | "cancelled" | "expired";

export interface EncryptedTransferHandle {
  readonly transferId: PortabilityTransferId;
  readonly kind: EncryptedTransferKind;
  readonly sessionId: AuthSessionId;
  readonly environmentId: EnvironmentId;
  readonly digest: ArchiveDigest;
  readonly byteLength: number;
  readonly header: PortabilityArchiveHeader;
  readonly status: EncryptedTransferStatus;
  readonly createdAt: IsoDateTime;
  readonly expiresAt: IsoDateTime;
}

export interface StageEncryptedUploadInput {
  readonly sessionId: AuthSessionId;
  readonly environmentId: EnvironmentId;
  readonly archiveBytes?: Uint8Array | undefined;
  readonly archiveBytesBase64?: string | undefined;
  readonly envelope?: PortabilityArchiveEnvelope | string | undefined;
  readonly transport?: ConfidentialRouteTransport | undefined;
}

export interface ReadStagedEncryptedUploadInput {
  readonly transferId: PortabilityTransferId;
  readonly sessionId: AuthSessionId;
  readonly environmentId?: EnvironmentId | undefined;
}

export interface PrepareEncryptedDownloadInput {
  readonly sessionId: AuthSessionId;
  readonly environmentId: EnvironmentId;
  readonly archiveBytes?: Uint8Array | undefined;
  readonly envelope?: PortabilityArchiveEnvelope | string | undefined;
  readonly transport?: ConfidentialRouteTransport | undefined;
}

export interface ConsumeEncryptedDownloadInput {
  readonly transferId: PortabilityTransferId;
  readonly sessionId: AuthSessionId;
  readonly environmentId?: EnvironmentId | undefined;
  readonly transport?: ConfidentialRouteTransport | undefined;
}

export interface CancelEncryptedTransferInput {
  readonly transferId: PortabilityTransferId;
  readonly sessionId: AuthSessionId;
  readonly environmentId?: EnvironmentId | undefined;
}

export interface StagedEncryptedArchiveResult {
  readonly handle: EncryptedTransferHandle;
  readonly archiveBytes: Uint8Array;
}

export interface PortabilityTransportGuardOptions {
  readonly passwordSessionTtl?: Duration.Input | undefined;
  readonly transferTtl?: Duration.Input | undefined;
  readonly maxPasswordSessionsPerCaller?: number | undefined;
  readonly maxPasswordSessionsPerEnvironment?: number | undefined;
  readonly maxTotalPasswordSessions?: number | undefined;
  readonly maxConcurrentOperations?: number | undefined;
}

interface PasswordSessionRecord {
  readonly handle: PasswordSessionHandle;
  readonly expiresAtMs: number;
  passwordBytes: Uint8Array | undefined;
}

interface EncryptedTransferRecord {
  readonly handle: EncryptedTransferHandle;
  readonly expiresAtMs: number;
  archiveBuffer: Uint8Array | undefined;
}

function makePortabilityError(
  reason: PortabilityErrorReason,
  message: string,
  retryable = false,
  redactValues: ReadonlyArray<string> = [],
): PortabilityError {
  return new PortabilityError({
    reason,
    message: sanitizePortabilityErrorMessage(message, redactValues, message).slice(
      0,
      MAX_ERROR_MESSAGE_LENGTH,
    ),
    retryable,
  });
}

function zeroBytes(bytes: Uint8Array | undefined): void {
  if (bytes !== undefined) {
    bytes.fill(0);
  }
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let mismatch = 0;
  for (let index = 0; index < a.length; index += 1) {
    mismatch |= a.charCodeAt(index) ^ b.charCodeAt(index);
  }
  return mismatch === 0;
}

function isLoopbackRemoteAddress(remoteAddress: string): boolean {
  const trimmed = remoteAddress.trim().toLowerCase();
  if (trimmed.length === 0) return false;
  const unwrapped = trimmed.startsWith("::ffff:") ? trimmed.slice("::ffff:".length) : trimmed;
  return isLocalLoopbackHost(unwrapped);
}

function normalizeScheme(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const normalized = value.trim().toLowerCase().replace(/:+$/, "");
  return normalized.length > 0 ? normalized : undefined;
}

function readHeaderValues(
  headers: Readonly<Record<string, string | ReadonlyArray<string> | undefined>> | undefined,
): {
  readonly hasForwardingHeaders: boolean;
  readonly forwardedProto: string | undefined;
} {
  if (headers === undefined) {
    return { hasForwardingHeaders: false, forwardedProto: undefined };
  }
  let hasForwardingHeaders = false;
  let forwardedProto: string | undefined;

  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.trim().toLowerCase();
    if (!FORWARDING_HEADER_NAMES.has(key) || rawValue === undefined) continue;
    const text = Array.isArray(rawValue) ? rawValue.join(",") : String(rawValue);
    if (text.trim().length === 0) continue;
    hasForwardingHeaders = true;

    if (key === "x-forwarded-proto") {
      forwardedProto = text.split(",")[0]?.trim().toLowerCase();
    } else if (key === "forwarded" && forwardedProto === undefined) {
      const match = /\bproto=([a-z0-9]+)/i.exec(text);
      if (match?.[1] !== undefined) {
        forwardedProto = match[1].toLowerCase();
      }
    }
  }

  return { hasForwardingHeaders, forwardedProto };
}

function evaluateConfidentialRoute(
  input: AssertConfidentialRouteInput,
):
  | { readonly ok: true; readonly result: VerifiedRouteResult }
  | { readonly ok: false; readonly message: string } {
  const isSecretOp =
    input.operation === "password_entry" ||
    input.operation === "credential_export" ||
    input.operation === "encrypted_upload" ||
    input.operation === "encrypted_download";

  const sensitivity: PortabilityRouteSensitivity =
    isSecretOp || input.sensitivity !== "configuration_only"
      ? "secret_bearing"
      : "configuration_only";

  if (sensitivity === "configuration_only") {
    return {
      ok: true,
      result: {
        verified: true,
        sensitivity,
        channel: "configuration_only",
      },
    };
  }

  const transport = input.transport;
  const scheme = normalizeScheme(transport.scheme);
  const transportHeader = normalizeScheme(transport.transportHeader);

  if (transportHeader === "insecure" || transportHeader === "unverified") {
    return {
      ok: false,
      message: "Secret-bearing portability routes cannot use an insecure or unverified transport.",
    };
  }

  if (
    scheme !== undefined &&
    scheme !== "http" &&
    scheme !== "https" &&
    scheme !== "ws" &&
    scheme !== "wss"
  ) {
    return {
      ok: false,
      message: "Secret-bearing portability operations require HTTP(S) or WS(S) transport.",
    };
  }

  const { hasForwardingHeaders, forwardedProto } = readHeaderValues(transport.headers);
  const relayEncrypted = transport.isTls === true || transport.relayEncrypted === true;
  const relayIdentityValid =
    transport.verifiedRelayIdentity === undefined ||
    transport.verifiedRelayIdentity.trim().length > 0;
  const peerIdentityValid =
    transport.verifiedPeerIdentity === undefined ||
    transport.verifiedPeerIdentity.trim().length > 0;

  if (hasForwardingHeaders) {
    const trustedForwarder =
      transport.trustedProxyVerified === true ||
      (transport.relayVerified === true && relayEncrypted && relayIdentityValid);
    if (!trustedForwarder) {
      return {
        ok: false,
        message: "Forwarded transport headers require verified proxy or encrypted relay trust.",
      };
    }
    if (forwardedProto !== undefined && forwardedProto !== "https" && forwardedProto !== "wss") {
      return {
        ok: false,
        message: "Forwarded proxy protocol must be confidential (HTTPS or WSS).",
      };
    }
  }

  const remoteLooksLoopback =
    transport.remoteAddress !== undefined && isLoopbackRemoteAddress(transport.remoteAddress);
  if (
    transport.isLoopback === true &&
    transport.remoteAddress !== undefined &&
    !remoteLooksLoopback
  ) {
    return {
      ok: false,
      message: "Loopback route claim does not match the peer address.",
    };
  }

  const isVerifiedLoopback =
    transport.isLoopback === true || (transport.isLoopback === undefined && remoteLooksLoopback);

  if (isVerifiedLoopback && !hasForwardingHeaders) {
    if ((transportHeader === "http" || transportHeader === "ws") && transport.isTls === true) {
      return {
        ok: false,
        message: "Transport header indicates plaintext protocol on a TLS route.",
      };
    }
    return {
      ok: true,
      result: {
        verified: true,
        sensitivity,
        channel: "loopback",
      },
    };
  }

  if (transportHeader === "http" || transportHeader === "ws") {
    return {
      ok: false,
      message: "Secret-bearing portability operations reject plaintext non-loopback routes.",
    };
  }

  if (
    transport.trustedProxyVerified === true &&
    hasForwardingHeaders &&
    (forwardedProto === "https" || forwardedProto === "wss") &&
    (isVerifiedLoopback || transport.isTls === true)
  ) {
    if (transport.relayVerified === true && relayIdentityValid) {
      return {
        ok: true,
        result: {
          verified: true,
          sensitivity,
          channel: "verified_relay",
        },
      };
    }
    if (transport.peerVerified === true && peerIdentityValid) {
      return {
        ok: true,
        result: {
          verified: true,
          sensitivity,
          channel: "verified_tls",
        },
      };
    }
  }

  if (scheme === "http" || scheme === "ws") {
    const trustedTerminatedProxy =
      transport.trustedProxyVerified === true &&
      (forwardedProto === "https" || forwardedProto === "wss") &&
      (isVerifiedLoopback || transport.isTls === true) &&
      ((transport.peerVerified === true && peerIdentityValid) ||
        (transport.relayVerified === true && relayIdentityValid));
    if (!trustedTerminatedProxy) {
      return {
        ok: false,
        message: "Secret-bearing portability operations reject plaintext non-loopback routes.",
      };
    }
  }

  if ((scheme === "https" || scheme === "wss") && transport.isTls === false) {
    return {
      ok: false,
      message: "Confidential scheme claimed without an active TLS session.",
    };
  }

  if (transport.relayVerified === true) {
    if (!relayEncrypted) {
      return {
        ok: false,
        message: "Relay route must be encrypted for secret-bearing portability operations.",
      };
    }
    if (!relayIdentityValid) {
      return {
        ok: false,
        message: "Relay route requires a valid verified relay identity.",
      };
    }
    return {
      ok: true,
      result: {
        verified: true,
        sensitivity,
        channel: "verified_relay",
      },
    };
  }

  if (transport.isTls === true) {
    if (transport.peerVerified !== true || !peerIdentityValid) {
      return {
        ok: false,
        message: "TLS route requires verified peer or endpoint identity.",
      };
    }
    return {
      ok: true,
      result: {
        verified: true,
        sensitivity,
        channel: "verified_tls",
      },
    };
  }

  return {
    ok: false,
    message:
      "Secret-bearing portability operations require loopback, verified TLS, or a verified encrypted relay.",
  };
}

function decodeStrictArchiveBase64(base64Input: string): Effect.Effect<Buffer, PortabilityError> {
  if (typeof base64Input !== "string") {
    return Effect.fail(
      makePortabilityError("invalid_archive", "Encrypted archive base64 payload must be a string."),
    );
  }
  const trimmed = base64Input.trim();
  if (trimmed.length === 0) {
    return Effect.fail(
      makePortabilityError("invalid_archive", "Encrypted archive base64 payload cannot be empty."),
    );
  }
  if (trimmed.length > MAX_ARCHIVE_BASE64_CHARS) {
    return Effect.fail(
      makePortabilityError("limit_exceeded", "Encrypted archive payload exceeds maximum size."),
    );
  }
  if (!BASE64_OR_URL_PATTERN.test(trimmed)) {
    return Effect.fail(
      makePortabilityError("invalid_archive", "Encrypted archive base64 payload is malformed."),
    );
  }

  const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  if (normalized.length % 4 === 1) {
    return Effect.fail(
      makePortabilityError("invalid_archive", "Encrypted archive base64 payload is malformed."),
    );
  }
  const padded =
    normalized.length % 4 === 0 ? normalized : normalized + "=".repeat(4 - (normalized.length % 4));
  const paddingChars = padded.endsWith("==") ? 2 : padded.endsWith("=") ? 1 : 0;
  const decodedLength = (padded.length / 4) * 3 - paddingChars;
  if (decodedLength <= 0 || decodedLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
    return Effect.fail(
      makePortabilityError(
        decodedLength <= 0 ? "invalid_archive" : "limit_exceeded",
        decodedLength <= 0
          ? "Encrypted archive payload is empty."
          : "Encrypted archive exceeds maximum allowed byte size.",
      ),
    );
  }

  const decoded = Buffer.from(padded, "base64");
  if (decoded.byteLength !== decodedLength || decoded.toString("base64") !== padded) {
    decoded.fill(0);
    return Effect.fail(
      makePortabilityError("invalid_archive", "Encrypted archive base64 payload is malformed."),
    );
  }
  return Effect.succeed(decoded);
}

function validatePasswordCandidate(
  password: string | Redacted.Redacted<string>,
): Effect.Effect<string, PortabilityError> {
  const raw = Redacted.isRedacted(password) ? Redacted.value(password) : password;
  if (typeof raw !== "string") {
    return Effect.fail(
      makePortabilityError("unauthorized", "Password must be provided as a string."),
    );
  }
  if (raw.length > T3_ACCOUNTS_MAX_PASSWORD_LENGTH) {
    return Effect.fail(
      makePortabilityError(
        "limit_exceeded",
        `Password exceeds the maximum length of ${T3_ACCOUNTS_MAX_PASSWORD_LENGTH} characters.`,
      ),
    );
  }
  if (raw.trim().length < T3_ACCOUNTS_MIN_PASSWORD_LENGTH) {
    return Effect.fail(
      makePortabilityError(
        "unauthorized",
        `Password must be at least ${T3_ACCOUNTS_MIN_PASSWORD_LENGTH} characters.`,
      ),
    );
  }
  return Effect.succeed(raw);
}

function prunePasswordSessions(
  records: ReadonlyMap<string, PasswordSessionRecord>,
  nowMs: number,
  maxHistory: number,
): Map<string, PasswordSessionRecord> {
  const next = new Map<string, PasswordSessionRecord>();
  const terminalKeys: Array<string> = [];

  for (const [id, record] of records) {
    const isActive = record.handle.status === "open" || record.handle.status === "submitted";
    if (isActive && nowMs >= record.expiresAtMs) {
      zeroBytes(record.passwordBytes);
      next.set(id, {
        ...record,
        handle: { ...record.handle, status: "expired" },
        passwordBytes: undefined,
      });
      terminalKeys.push(id);
    } else {
      next.set(id, record);
      if (!isActive) {
        terminalKeys.push(id);
      }
    }
  }

  let excess = terminalKeys.length - maxHistory;
  for (const key of terminalKeys) {
    if (excess <= 0) break;
    const evicted = next.get(key);
    zeroBytes(evicted?.passwordBytes);
    next.delete(key);
    excess -= 1;
  }

  return next;
}

function pruneEncryptedTransfers(
  records: ReadonlyMap<string, EncryptedTransferRecord>,
  nowMs: number,
  maxHistory: number,
): Map<string, EncryptedTransferRecord> {
  const next = new Map<string, EncryptedTransferRecord>();
  const terminalKeys: Array<string> = [];

  for (const [id, record] of records) {
    if (record.handle.status === "staged" && nowMs >= record.expiresAtMs) {
      zeroBytes(record.archiveBuffer);
      next.set(id, {
        ...record,
        handle: { ...record.handle, status: "expired" },
        archiveBuffer: undefined,
      });
      terminalKeys.push(id);
    } else {
      next.set(id, record);
      if (record.handle.status !== "staged") {
        terminalKeys.push(id);
      }
    }
  }

  let excess = terminalKeys.length - maxHistory;
  for (const key of terminalKeys) {
    if (excess <= 0) break;
    const evicted = next.get(key);
    zeroBytes(evicted?.archiveBuffer);
    next.delete(key);
    excess -= 1;
  }

  return next;
}

function buildBase64Alignments(raw: string): ReadonlyArray<string> {
  const rawBytes = utf8Encoder.encode(raw);
  if (rawBytes.byteLength < 8) return [];
  const variants: Array<string> = [];
  for (const prefixLen of [0, 1, 2] as const) {
    const paddedInput = Buffer.concat([Buffer.alloc(prefixLen, 0), Buffer.from(rawBytes)]);
    const fullGroupsChars = Math.floor(paddedInput.byteLength / 3) * 4;
    const startChar = prefixLen === 0 ? 0 : prefixLen + 1;
    const slice = paddedInput.toString("base64").slice(startChar, fullGroupsChars);
    if (slice.length >= 8) {
      variants.push(slice);
    }
  }
  return variants;
}

function checkTextForMarkers(
  text: string,
  encodedMarkers: ReadonlyArray<{
    readonly raw: string;
    readonly base64Variants: ReadonlyArray<string>;
  }>,
  label: string,
): void {
  const normalizedBase64Text = text.replace(/-/g, "+").replace(/_/g, "/");
  for (let index = 0; index < encodedMarkers.length; index += 1) {
    const marker = encodedMarkers[index]!;
    if (text.includes(marker.raw)) {
      throw new Error(`Detected secret marker #${index + 1} in ${label}.`);
    }
    for (const variant of marker.base64Variants) {
      if (normalizedBase64Text.includes(variant)) {
        throw new Error(`Detected encoded secret marker #${index + 1} in ${label}.`);
      }
    }
  }
}

/**
 * Recursively inspects logs, trace spans/attributes, and error payloads for synthetic secret
 * markers or forbidden secret-bearing keys, failing without echoing the secret material.
 */
export function assertNoSecretMarkers(
  target: unknown,
  markers: ReadonlyArray<string> = [],
  label = "payload",
): void {
  const encodedMarkers = markers
    .map((raw) => raw.trim())
    .filter((raw) => raw.length > 0)
    .map((raw) => ({
      raw,
      base64Variants: buildBase64Alignments(raw),
    }));

  const visited = new WeakSet<object>();

  const visit = (node: unknown, path: string): void => {
    if (node === null || node === undefined) return;
    if (typeof node === "string") {
      checkTextForMarkers(node, encodedMarkers, `${label} (${path})`);
      return;
    }
    if (typeof node === "number" || typeof node === "boolean" || typeof node === "bigint") {
      return;
    }
    if (Redacted.isRedacted(node)) {
      throw new Error(`Detected unredacted Redacted wrapper in ${label} (${path}).`);
    }
    if (node instanceof Uint8Array) {
      const asBase64 = Buffer.from(node).toString("base64");
      checkTextForMarkers(asBase64, encodedMarkers, `${label} (${path})`);
      try {
        const asUtf8 = new TextDecoder("utf-8", { fatal: false }).decode(node);
        checkTextForMarkers(asUtf8, encodedMarkers, `${label} (${path})`);
      } catch {
        // Ignore non-decodable byte views.
      }
      return;
    }
    if (typeof node !== "object") return;
    if (visited.has(node)) return;
    visited.add(node);

    if (node instanceof Error) {
      checkTextForMarkers(node.name, encodedMarkers, `${label} (${path}.name)`);
      checkTextForMarkers(node.message, encodedMarkers, `${label} (${path}.message)`);
      if (node.stack !== undefined) {
        checkTextForMarkers(node.stack, encodedMarkers, `${label} (${path}.stack)`);
      }
      const errorWithCause = node as Error & { readonly cause?: unknown };
      if (errorWithCause.cause !== undefined) {
        visit(errorWithCause.cause, `${path}.cause`);
      }
    }

    if (Array.isArray(node)) {
      for (let index = 0; index < node.length; index += 1) {
        visit(node[index], `${path}[${index}]`);
      }
      return;
    }

    if (node instanceof Map) {
      for (const [key, value] of node.entries()) {
        if (typeof key === "string") {
          checkTextForMarkers(key, encodedMarkers, `${label} (${path}[key])`);
          if (FORBIDDEN_SECRET_KEY_LOOKUP.has(key.toLowerCase())) {
            throw new Error(`Detected forbidden secret attribute key in ${label} (${path}).`);
          }
        }
        visit(value, `${path}[${String(key)}]`);
      }
      return;
    }

    if (node instanceof Set) {
      let idx = 0;
      for (const value of node.values()) {
        visit(value, `${path}{${idx}}`);
        idx += 1;
      }
      return;
    }

    for (const [key, value] of Object.entries(node)) {
      checkTextForMarkers(key, encodedMarkers, `${label} (${path}.${key})`);
      if (FORBIDDEN_SECRET_KEY_LOOKUP.has(key.toLowerCase())) {
        throw new Error(`Detected forbidden secret key in ${label} (${path}.${key}).`);
      }
      visit(value, `${path}.${key}`);
    }
  };

  visit(target, "$");
}

export class PortabilityTransportGuard extends Context.Service<
  PortabilityTransportGuard,
  {
    readonly assertConfidentialRoute: (
      input: AssertConfidentialRouteInput,
    ) => Effect.Effect<VerifiedRouteResult, PortabilityError>;
    readonly openPasswordSession: (
      input: OpenPasswordSessionInput,
    ) => Effect.Effect<PasswordSessionHandle, PortabilityError>;
    readonly submitPassword: (
      input: SubmitPasswordInput,
    ) => Effect.Effect<PasswordSessionHandle, PortabilityError>;
    readonly consumePassword: (
      input: ConsumePasswordInput,
    ) => Effect.Effect<Redacted.Redacted<string>, PortabilityError>;
    readonly cancelPasswordSession: (
      input: CancelPasswordSessionInput,
    ) => Effect.Effect<PasswordSessionHandle, PortabilityError>;
    readonly stageEncryptedUpload: (
      input: StageEncryptedUploadInput,
    ) => Effect.Effect<EncryptedTransferHandle, PortabilityError>;
    readonly readStagedEncryptedUpload: (
      input: ReadStagedEncryptedUploadInput,
    ) => Effect.Effect<StagedEncryptedArchiveResult, PortabilityError>;
    readonly prepareEncryptedDownload: (
      input: PrepareEncryptedDownloadInput,
    ) => Effect.Effect<EncryptedTransferHandle, PortabilityError>;
    readonly consumeEncryptedDownload: (
      input: ConsumeEncryptedDownloadInput,
    ) => Effect.Effect<StagedEncryptedArchiveResult, PortabilityError>;
    readonly cancelEncryptedTransfer: (
      input: CancelEncryptedTransferInput,
    ) => Effect.Effect<EncryptedTransferHandle, PortabilityError>;
    readonly activeCounts: Effect.Effect<{
      readonly passwordSessions: number;
      readonly stagedTransfers: number;
    }>;
  }
>()("t3/provider/portability/transportSecurity/PortabilityTransportGuard") {}

export const makePortabilityTransportGuard = Effect.fn("PortabilityTransportGuard.make")(function* (
  options?: PortabilityTransportGuardOptions,
) {
  const random = yield* SecureRandom.SecureRandom;

  const passwordSessionTtlMs = Math.max(
    1,
    Duration.toMillis(
      Duration.fromInputUnsafe(options?.passwordSessionTtl ?? DEFAULT_PASSWORD_SESSION_TTL),
    ),
  );
  const transferTtlMs = Math.max(
    1,
    Duration.toMillis(
      Duration.fromInputUnsafe(options?.transferTtl ?? DEFAULT_ENCRYPTED_TRANSFER_TTL),
    ),
  );
  const maxPasswordSessionsPerCaller = Math.max(
    1,
    Math.floor(options?.maxPasswordSessionsPerCaller ?? DEFAULT_MAX_PASSWORD_SESSIONS_PER_CALLER),
  );
  const maxPasswordSessionsPerEnvironment = Math.max(
    maxPasswordSessionsPerCaller,
    Math.floor(
      options?.maxPasswordSessionsPerEnvironment ?? DEFAULT_MAX_PASSWORD_SESSIONS_PER_ENVIRONMENT,
    ),
  );
  const maxTotalPasswordSessions = Math.max(
    maxPasswordSessionsPerEnvironment,
    Math.floor(options?.maxTotalPasswordSessions ?? DEFAULT_MAX_TOTAL_PASSWORD_SESSIONS),
  );
  const maxConcurrentOperations = Math.max(
    1,
    Math.floor(options?.maxConcurrentOperations ?? T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS),
  );
  const maxHistoryRecords = Math.max(maxTotalPasswordSessions, 128);

  const passwordSessionsRef = yield* Ref.make(new Map<string, PasswordSessionRecord>());
  const transfersRef = yield* Ref.make(new Map<string, EncryptedTransferRecord>());
  const transferSemaphore = yield* Semaphore.make(maxConcurrentOperations);

  yield* Effect.addFinalizer(() =>
    Effect.gen(function* () {
      const sessions = yield* Ref.getAndSet(passwordSessionsRef, new Map());
      for (const record of sessions.values()) {
        zeroBytes(record.passwordBytes);
      }
      const transfers = yield* Ref.getAndSet(transfersRef, new Map());
      for (const record of transfers.values()) {
        zeroBytes(record.archiveBuffer);
      }
    }),
  );

  const assertConfidentialRoute: PortabilityTransportGuard["Service"]["assertConfidentialRoute"] =
    Effect.fn("PortabilityTransportGuard.assertConfidentialRoute")(function* (input) {
      const evaluation = evaluateConfidentialRoute(input);
      if (!evaluation.ok) {
        yield* Effect.annotateCurrentSpan({
          operation: input.operation ?? "unspecified",
          outcome: "rejected",
          reason: "insecure_transport",
        });
        yield* Effect.logWarning("Portability transport rejected: insecure_transport");
        return yield* makePortabilityError("insecure_transport", evaluation.message);
      }

      yield* Effect.annotateCurrentSpan({
        operation: input.operation ?? "unspecified",
        sensitivity: evaluation.result.sensitivity,
        channel: evaluation.result.channel,
        outcome: "verified",
      });
      return evaluation.result;
    });

  const openPasswordSession: PortabilityTransportGuard["Service"]["openPasswordSession"] =
    Effect.fn("PortabilityTransportGuard.openPasswordSession")(function* (input) {
      if (input.transport !== undefined) {
        yield* assertConfidentialRoute({
          operation: "password_entry",
          transport: input.transport,
        });
      }

      const sessionIdText = input.sessionId.trim();
      const environmentIdText = input.environmentId.trim();
      if (sessionIdText.length === 0 || environmentIdText.length === 0) {
        return yield* makePortabilityError(
          "unauthorized",
          "Authenticated session and environment bindings are required.",
        );
      }

      const nowMs = yield* Clock.currentTimeMillis;
      const expiresAtMs = nowMs + passwordSessionTtlMs;
      const passwordSessionId = PortabilityPasswordSessionId.make(`pws-${yield* random.uuidV4()}`);
      const createdAt = IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(nowMs)));
      const expiresAt = IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(expiresAtMs)));

      const handle: PasswordSessionHandle = {
        passwordSessionId,
        sessionId: input.sessionId,
        environmentId: input.environmentId,
        operationKind: input.operationKind,
        ...(input.reviewId !== undefined ? { reviewId: input.reviewId } : {}),
        ...(input.operationId !== undefined ? { operationId: input.operationId } : {}),
        status: "open",
        createdAt,
        expiresAt,
      };

      const inserted = yield* Ref.modify(
        passwordSessionsRef,
        (current): readonly [boolean, Map<string, PasswordSessionRecord>] => {
          const pruned = prunePasswordSessions(current, nowMs, maxHistoryRecords);
          let totalActive = 0;
          let envActive = 0;
          let callerActive = 0;
          for (const record of pruned.values()) {
            if (record.handle.status !== "open" && record.handle.status !== "submitted") {
              continue;
            }
            totalActive += 1;
            if (constantTimeEqual(record.handle.environmentId, input.environmentId)) {
              envActive += 1;
              if (constantTimeEqual(record.handle.sessionId, input.sessionId)) {
                callerActive += 1;
              }
            }
          }
          if (
            callerActive >= maxPasswordSessionsPerCaller ||
            envActive >= maxPasswordSessionsPerEnvironment ||
            totalActive >= maxTotalPasswordSessions
          ) {
            return [false, pruned];
          }
          pruned.set(passwordSessionId, {
            handle,
            expiresAtMs,
            passwordBytes: undefined,
          });
          return [true, pruned];
        },
      );

      if (!inserted) {
        return yield* makePortabilityError(
          "limit_exceeded",
          "Too many active password entry sessions; complete or cancel an existing session first.",
          true,
        );
      }

      yield* Effect.annotateCurrentSpan({
        environmentId: input.environmentId,
        operationKind: input.operationKind,
        status: handle.status,
      });
      return handle;
    });

  const submitPassword: PortabilityTransportGuard["Service"]["submitPassword"] = Effect.fn(
    "PortabilityTransportGuard.submitPassword",
  )(function* (input) {
    if (input.transport !== undefined) {
      yield* assertConfidentialRoute({
        operation: "password_entry",
        transport: input.transport,
      });
    }

    const rawPassword = yield* validatePasswordCandidate(input.password);
    const nowMs = yield* Clock.currentTimeMillis;
    const encodedPassword = utf8Encoder.encode(rawPassword);

    type SubmitResult =
      | { readonly kind: "ok"; readonly handle: PasswordSessionHandle }
      | { readonly kind: "error"; readonly error: PortabilityError };

    const result = yield* Ref.modify(
      passwordSessionsRef,
      (current): readonly [SubmitResult, Map<string, PasswordSessionRecord>] => {
        const next = new Map(current);
        const existing = next.get(input.passwordSessionId);
        if (existing === undefined) {
          return [
            {
              kind: "error",
              error: makePortabilityError("stale_review", "Password entry session was not found."),
            },
            next,
          ];
        }
        if (
          !constantTimeEqual(existing.handle.sessionId, input.sessionId) ||
          (input.environmentId !== undefined &&
            !constantTimeEqual(existing.handle.environmentId, input.environmentId))
        ) {
          return [
            {
              kind: "error",
              error: makePortabilityError(
                "unauthorized",
                "Caller is not authorized to submit a password for this session.",
              ),
            },
            next,
          ];
        }
        if (existing.handle.status === "cancelled") {
          return [
            {
              kind: "error",
              error: makePortabilityError(
                "review_cancelled",
                "Password entry session was cancelled.",
              ),
            },
            next,
          ];
        }
        if (existing.handle.status === "consumed") {
          return [
            {
              kind: "error",
              error: makePortabilityError(
                "stale_review",
                "Password entry session has already been consumed.",
              ),
            },
            next,
          ];
        }
        if (existing.handle.status === "expired" || nowMs >= existing.expiresAtMs) {
          zeroBytes(existing.passwordBytes);
          next.set(input.passwordSessionId, {
            ...existing,
            handle: { ...existing.handle, status: "expired" },
            passwordBytes: undefined,
          });
          return [
            {
              kind: "error",
              error: makePortabilityError(
                "review_expired",
                "Password entry session has expired.",
                true,
              ),
            },
            next,
          ];
        }
        if (existing.handle.status !== "open") {
          return [
            {
              kind: "error",
              error: makePortabilityError(
                "stale_review",
                "Password has already been submitted for this session.",
              ),
            },
            next,
          ];
        }

        const updatedHandle: PasswordSessionHandle = {
          ...existing.handle,
          status: "submitted",
        };
        next.set(input.passwordSessionId, {
          ...existing,
          handle: updatedHandle,
          passwordBytes: encodedPassword,
        });
        return [{ kind: "ok", handle: updatedHandle }, next];
      },
    );

    if (result.kind === "error") {
      zeroBytes(encodedPassword);
      return yield* result.error;
    }

    yield* Effect.annotateCurrentSpan({
      environmentId: result.handle.environmentId,
      operationKind: result.handle.operationKind,
      status: result.handle.status,
    });
    return result.handle;
  });

  const consumePassword: PortabilityTransportGuard["Service"]["consumePassword"] = Effect.fn(
    "PortabilityTransportGuard.consumePassword",
  )(function* (input) {
    const nowMs = yield* Clock.currentTimeMillis;

    type ConsumeResult =
      | {
          readonly kind: "ok";
          readonly passwordBytes: Uint8Array;
          readonly handle: PasswordSessionHandle;
        }
      | { readonly kind: "error"; readonly error: PortabilityError };

    const result = yield* Ref.modify(
      passwordSessionsRef,
      (current): readonly [ConsumeResult, Map<string, PasswordSessionRecord>] => {
        const next = new Map(current);
        const existing = next.get(input.passwordSessionId);
        if (existing === undefined) {
          return [
            {
              kind: "error",
              error: makePortabilityError("stale_review", "Password entry session was not found."),
            },
            next,
          ];
        }
        if (
          !constantTimeEqual(existing.handle.sessionId, input.sessionId) ||
          (input.environmentId !== undefined &&
            !constantTimeEqual(existing.handle.environmentId, input.environmentId)) ||
          (input.operationKind !== undefined &&
            existing.handle.operationKind !== input.operationKind)
        ) {
          return [
            {
              kind: "error",
              error: makePortabilityError(
                "unauthorized",
                "Caller is not authorized to consume this password session.",
              ),
            },
            next,
          ];
        }
        if (existing.handle.status === "cancelled") {
          return [
            {
              kind: "error",
              error: makePortabilityError(
                "review_cancelled",
                "Password entry session was cancelled.",
              ),
            },
            next,
          ];
        }
        if (existing.handle.status === "consumed") {
          return [
            {
              kind: "error",
              error: makePortabilityError(
                "stale_review",
                "Password entry session has already been consumed.",
              ),
            },
            next,
          ];
        }
        if (existing.handle.status === "expired" || nowMs >= existing.expiresAtMs) {
          zeroBytes(existing.passwordBytes);
          next.set(input.passwordSessionId, {
            ...existing,
            handle: { ...existing.handle, status: "expired" },
            passwordBytes: undefined,
          });
          return [
            {
              kind: "error",
              error: makePortabilityError(
                "review_expired",
                "Password entry session has expired.",
                true,
              ),
            },
            next,
          ];
        }
        if (existing.handle.status !== "submitted" || existing.passwordBytes === undefined) {
          return [
            {
              kind: "error",
              error: makePortabilityError(
                "stale_review",
                "Password entry session does not hold a submitted password.",
              ),
            },
            next,
          ];
        }

        const bytesToRead = existing.passwordBytes;
        const updatedHandle: PasswordSessionHandle = {
          ...existing.handle,
          status: "consumed",
        };
        next.set(input.passwordSessionId, {
          ...existing,
          handle: updatedHandle,
          passwordBytes: undefined,
        });
        return [
          {
            kind: "ok",
            passwordBytes: bytesToRead,
            handle: updatedHandle,
          },
          prunePasswordSessions(next, nowMs, maxHistoryRecords),
        ];
      },
    );

    if (result.kind === "error") {
      return yield* result.error;
    }

    const passwordText = yield* Effect.ensuring(
      Effect.try({
        try: () => utf8FatalDecoder.decode(result.passwordBytes),
        catch: () =>
          makePortabilityError("invalid_archive", "Stored password encoding is invalid."),
      }),
      Effect.sync(() => {
        zeroBytes(result.passwordBytes);
      }),
    );

    yield* Effect.annotateCurrentSpan({
      environmentId: result.handle.environmentId,
      operationKind: result.handle.operationKind,
      status: result.handle.status,
    });
    return Redacted.make(passwordText);
  });

  const cancelPasswordSession: PortabilityTransportGuard["Service"]["cancelPasswordSession"] =
    Effect.fn("PortabilityTransportGuard.cancelPasswordSession")(function* (input) {
      const nowMs = yield* Clock.currentTimeMillis;

      type CancelResult =
        | { readonly kind: "ok"; readonly handle: PasswordSessionHandle }
        | { readonly kind: "error"; readonly error: PortabilityError };

      const result = yield* Ref.modify(
        passwordSessionsRef,
        (current): readonly [CancelResult, Map<string, PasswordSessionRecord>] => {
          const next = new Map(current);
          const existing = next.get(input.passwordSessionId);
          if (existing === undefined) {
            return [
              {
                kind: "error",
                error: makePortabilityError(
                  "stale_review",
                  "Password entry session was not found.",
                ),
              },
              next,
            ];
          }
          if (
            !constantTimeEqual(existing.handle.sessionId, input.sessionId) ||
            (input.environmentId !== undefined &&
              !constantTimeEqual(existing.handle.environmentId, input.environmentId))
          ) {
            return [
              {
                kind: "error",
                error: makePortabilityError(
                  "unauthorized",
                  "Caller is not authorized to cancel this password session.",
                ),
              },
              next,
            ];
          }
          if (existing.handle.status === "cancelled") {
            return [
              {
                kind: "error",
                error: makePortabilityError(
                  "review_cancelled",
                  "Password entry session has already been cancelled.",
                ),
              },
              next,
            ];
          }
          if (existing.handle.status === "consumed") {
            return [
              {
                kind: "error",
                error: makePortabilityError(
                  "stale_review",
                  "Password entry session has already been consumed.",
                ),
              },
              next,
            ];
          }
          if (existing.handle.status === "expired" || nowMs >= existing.expiresAtMs) {
            zeroBytes(existing.passwordBytes);
            next.set(input.passwordSessionId, {
              ...existing,
              handle: { ...existing.handle, status: "expired" },
              passwordBytes: undefined,
            });
            return [
              {
                kind: "error",
                error: makePortabilityError(
                  "review_expired",
                  "Password entry session has expired.",
                  true,
                ),
              },
              next,
            ];
          }

          zeroBytes(existing.passwordBytes);
          const updatedHandle: PasswordSessionHandle = {
            ...existing.handle,
            status: "cancelled",
          };
          next.set(input.passwordSessionId, {
            ...existing,
            handle: updatedHandle,
            passwordBytes: undefined,
          });
          return [
            { kind: "ok", handle: updatedHandle },
            prunePasswordSessions(next, nowMs, maxHistoryRecords),
          ];
        },
      );

      if (result.kind === "error") {
        return yield* result.error;
      }

      yield* Effect.annotateCurrentSpan({
        environmentId: result.handle.environmentId,
        operationKind: result.handle.operationKind,
        status: result.handle.status,
      });
      return result.handle;
    });

  const stageTransferRecord = Effect.fn("PortabilityTransportGuard.stageTransferRecord")(
    function* (input: {
      readonly kind: EncryptedTransferKind;
      readonly sessionId: AuthSessionId;
      readonly environmentId: EnvironmentId;
      readonly archiveBytes?: Uint8Array | undefined;
      readonly archiveBytesBase64?: string | undefined;
      readonly envelope?: PortabilityArchiveEnvelope | string | undefined;
    }) {
      const sessionIdText = input.sessionId.trim();
      const environmentIdText = input.environmentId.trim();
      if (sessionIdText.length === 0 || environmentIdText.length === 0) {
        return yield* makePortabilityError(
          "unauthorized",
          "Authenticated session and environment bindings are required.",
        );
      }

      const sourceCount =
        (input.archiveBytes !== undefined ? 1 : 0) +
        (input.archiveBytesBase64 !== undefined ? 1 : 0) +
        (input.envelope !== undefined ? 1 : 0);
      if (sourceCount !== 1) {
        return yield* makePortabilityError(
          "invalid_archive",
          "Encrypted transfer requires exactly one archive payload representation.",
        );
      }

      const prepared = yield* transferSemaphore.withPermits(1)(
        Effect.gen(function* () {
          let ownedBuffer: Buffer | undefined;

          const cleanupOwned = () =>
            Effect.sync(() => {
              zeroBytes(ownedBuffer);
            });

          return yield* Effect.gen(function* () {
            if (input.archiveBytes !== undefined) {
              if (!(input.archiveBytes instanceof Uint8Array)) {
                return yield* makePortabilityError(
                  "invalid_archive",
                  "Encrypted archive input must be binary bytes.",
                );
              }
              if (input.archiveBytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
                return yield* makePortabilityError(
                  "limit_exceeded",
                  "Encrypted archive exceeds maximum allowed byte size.",
                );
              }
              ownedBuffer = Buffer.from(input.archiveBytes);
            } else if (input.archiveBytesBase64 !== undefined) {
              ownedBuffer = yield* decodeStrictArchiveBase64(input.archiveBytesBase64);
            } else if (input.envelope !== undefined) {
              const decodedEnvelope = yield* decodeArchiveEnvelopeJson(input.envelope);
              ownedBuffer = yield* encodeArchiveBytes(decodedEnvelope);
            }

            if (ownedBuffer === undefined) {
              return yield* makePortabilityError(
                "invalid_archive",
                "Encrypted archive input is missing.",
              );
            }

            const frame = yield* decodeArchiveBytes(ownedBuffer);
            const digest = computeArchiveDigest(ownedBuffer);
            return {
              buffer: ownedBuffer,
              header: frame.header,
              digest,
              byteLength: ownedBuffer.byteLength,
            };
          }).pipe(Effect.onError(cleanupOwned));
        }),
      );

      const nowMs = yield* Clock.currentTimeMillis;
      const expiresAtMs = nowMs + transferTtlMs;
      const transferId = PortabilityTransferId.make(
        `${input.kind === "upload" ? "up" : "dl"}-${yield* random.uuidV4()}`,
      );
      const createdAt = IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(nowMs)));
      const expiresAt = IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(expiresAtMs)));

      const handle: EncryptedTransferHandle = {
        transferId,
        kind: input.kind,
        sessionId: input.sessionId,
        environmentId: input.environmentId,
        digest: prepared.digest,
        byteLength: prepared.byteLength,
        header: prepared.header,
        status: "staged",
        createdAt,
        expiresAt,
      };

      const inserted = yield* Ref.modify(
        transfersRef,
        (current): readonly [boolean, Map<string, EncryptedTransferRecord>] => {
          const pruned = pruneEncryptedTransfers(current, nowMs, maxHistoryRecords);
          let activeTransfers = 0;
          for (const record of pruned.values()) {
            if (record.handle.status === "staged") {
              activeTransfers += 1;
            }
          }
          if (activeTransfers >= maxConcurrentOperations) {
            return [false, pruned];
          }
          pruned.set(transferId, {
            handle,
            expiresAtMs,
            archiveBuffer: prepared.buffer,
          });
          return [true, pruned];
        },
      );

      if (!inserted) {
        zeroBytes(prepared.buffer);
        return yield* makePortabilityError(
          "limit_exceeded",
          "Maximum concurrent encrypted archive transfers reached.",
          true,
        );
      }

      yield* Effect.annotateCurrentSpan({
        environmentId: input.environmentId,
        kind: input.kind,
        byteLength: handle.byteLength,
        status: handle.status,
      });
      return handle;
    },
  );

  const consumeTransferRecord = Effect.fn("PortabilityTransportGuard.consumeTransferRecord")(
    function* (input: {
      readonly expectedKind: EncryptedTransferKind;
      readonly transferId: PortabilityTransferId;
      readonly sessionId: AuthSessionId;
      readonly environmentId?: EnvironmentId | undefined;
    }) {
      const nowMs = yield* Clock.currentTimeMillis;

      type ClaimResult =
        | {
            readonly kind: "ok";
            readonly handle: EncryptedTransferHandle;
            readonly buffer: Uint8Array;
          }
        | { readonly kind: "error"; readonly error: PortabilityError };

      const claimed = yield* transferSemaphore.withPermits(1)(
        Ref.modify(
          transfersRef,
          (current): readonly [ClaimResult, Map<string, EncryptedTransferRecord>] => {
            const next = new Map(current);
            const existing = next.get(input.transferId);
            if (existing === undefined || existing.handle.kind !== input.expectedKind) {
              return [
                {
                  kind: "error",
                  error: makePortabilityError(
                    "stale_review",
                    "Encrypted transfer token was not found.",
                  ),
                },
                next,
              ];
            }
            if (
              !constantTimeEqual(existing.handle.sessionId, input.sessionId) ||
              (input.environmentId !== undefined &&
                !constantTimeEqual(existing.handle.environmentId, input.environmentId))
            ) {
              return [
                {
                  kind: "error",
                  error: makePortabilityError(
                    "unauthorized",
                    "Caller is not authorized to access this encrypted transfer.",
                  ),
                },
                next,
              ];
            }
            if (existing.handle.status === "cancelled") {
              return [
                {
                  kind: "error",
                  error: makePortabilityError(
                    "review_cancelled",
                    "Encrypted transfer has been cancelled.",
                  ),
                },
                next,
              ];
            }
            if (existing.handle.status === "consumed") {
              return [
                {
                  kind: "error",
                  error: makePortabilityError(
                    "stale_review",
                    "Encrypted transfer token has already been consumed.",
                  ),
                },
                next,
              ];
            }
            if (existing.handle.status === "expired" || nowMs >= existing.expiresAtMs) {
              zeroBytes(existing.archiveBuffer);
              next.set(input.transferId, {
                ...existing,
                handle: { ...existing.handle, status: "expired" },
                archiveBuffer: undefined,
              });
              return [
                {
                  kind: "error",
                  error: makePortabilityError(
                    "review_expired",
                    "Encrypted transfer has expired.",
                    true,
                  ),
                },
                next,
              ];
            }
            if (existing.archiveBuffer === undefined) {
              return [
                {
                  kind: "error",
                  error: makePortabilityError(
                    "stale_review",
                    "Encrypted transfer payload is no longer available.",
                  ),
                },
                next,
              ];
            }

            const copy = Buffer.from(existing.archiveBuffer);
            zeroBytes(existing.archiveBuffer);
            const consumedHandle: EncryptedTransferHandle = {
              ...existing.handle,
              status: "consumed",
            };
            next.set(input.transferId, {
              ...existing,
              handle: consumedHandle,
              archiveBuffer: undefined,
            });
            return [
              {
                kind: "ok",
                handle: consumedHandle,
                buffer: copy,
              },
              pruneEncryptedTransfers(next, nowMs, maxHistoryRecords),
            ];
          },
        ),
      );

      if (claimed.kind === "error") {
        return yield* claimed.error;
      }

      yield* Effect.annotateCurrentSpan({
        environmentId: claimed.handle.environmentId,
        kind: claimed.handle.kind,
        byteLength: claimed.handle.byteLength,
        status: claimed.handle.status,
      });
      return {
        handle: claimed.handle,
        archiveBytes: claimed.buffer,
      } satisfies StagedEncryptedArchiveResult;
    },
  );

  const stageEncryptedUpload: PortabilityTransportGuard["Service"]["stageEncryptedUpload"] =
    Effect.fn("PortabilityTransportGuard.stageEncryptedUpload")(function* (input) {
      if (input.transport !== undefined) {
        yield* assertConfidentialRoute({
          operation: "encrypted_upload",
          transport: input.transport,
        });
      }
      return yield* stageTransferRecord({
        kind: "upload",
        sessionId: input.sessionId,
        environmentId: input.environmentId,
        archiveBytes: input.archiveBytes,
        archiveBytesBase64: input.archiveBytesBase64,
        envelope: input.envelope,
      });
    });

  const readStagedEncryptedUpload: PortabilityTransportGuard["Service"]["readStagedEncryptedUpload"] =
    Effect.fn("PortabilityTransportGuard.readStagedEncryptedUpload")(function* (input) {
      return yield* consumeTransferRecord({
        expectedKind: "upload",
        transferId: input.transferId,
        sessionId: input.sessionId,
        environmentId: input.environmentId,
      });
    });

  const prepareEncryptedDownload: PortabilityTransportGuard["Service"]["prepareEncryptedDownload"] =
    Effect.fn("PortabilityTransportGuard.prepareEncryptedDownload")(function* (input) {
      if (input.transport !== undefined) {
        yield* assertConfidentialRoute({
          operation: "encrypted_download",
          transport: input.transport,
        });
      }
      return yield* stageTransferRecord({
        kind: "download",
        sessionId: input.sessionId,
        environmentId: input.environmentId,
        archiveBytes: input.archiveBytes,
        envelope: input.envelope,
      });
    });

  const consumeEncryptedDownload: PortabilityTransportGuard["Service"]["consumeEncryptedDownload"] =
    Effect.fn("PortabilityTransportGuard.consumeEncryptedDownload")(function* (input) {
      if (input.transport !== undefined) {
        yield* assertConfidentialRoute({
          operation: "encrypted_download",
          transport: input.transport,
        });
      }
      return yield* consumeTransferRecord({
        expectedKind: "download",
        transferId: input.transferId,
        sessionId: input.sessionId,
        environmentId: input.environmentId,
      });
    });

  const cancelEncryptedTransfer: PortabilityTransportGuard["Service"]["cancelEncryptedTransfer"] =
    Effect.fn("PortabilityTransportGuard.cancelEncryptedTransfer")(function* (input) {
      const nowMs = yield* Clock.currentTimeMillis;

      type CancelResult =
        | { readonly kind: "ok"; readonly handle: EncryptedTransferHandle }
        | { readonly kind: "error"; readonly error: PortabilityError };

      const result = yield* Ref.modify(
        transfersRef,
        (current): readonly [CancelResult, Map<string, EncryptedTransferRecord>] => {
          const next = new Map(current);
          const existing = next.get(input.transferId);
          if (existing === undefined) {
            return [
              {
                kind: "error",
                error: makePortabilityError(
                  "stale_review",
                  "Encrypted transfer token was not found.",
                ),
              },
              next,
            ];
          }
          if (
            !constantTimeEqual(existing.handle.sessionId, input.sessionId) ||
            (input.environmentId !== undefined &&
              !constantTimeEqual(existing.handle.environmentId, input.environmentId))
          ) {
            return [
              {
                kind: "error",
                error: makePortabilityError(
                  "unauthorized",
                  "Caller is not authorized to cancel this encrypted transfer.",
                ),
              },
              next,
            ];
          }
          if (existing.handle.status === "cancelled") {
            return [
              {
                kind: "error",
                error: makePortabilityError(
                  "review_cancelled",
                  "Encrypted transfer has already been cancelled.",
                ),
              },
              next,
            ];
          }
          if (existing.handle.status === "consumed") {
            return [
              {
                kind: "error",
                error: makePortabilityError(
                  "stale_review",
                  "Encrypted transfer has already been consumed.",
                ),
              },
              next,
            ];
          }
          if (existing.handle.status === "expired" || nowMs >= existing.expiresAtMs) {
            zeroBytes(existing.archiveBuffer);
            next.set(input.transferId, {
              ...existing,
              handle: { ...existing.handle, status: "expired" },
              archiveBuffer: undefined,
            });
            return [
              {
                kind: "error",
                error: makePortabilityError(
                  "review_expired",
                  "Encrypted transfer has expired.",
                  true,
                ),
              },
              next,
            ];
          }

          zeroBytes(existing.archiveBuffer);
          const cancelledHandle: EncryptedTransferHandle = {
            ...existing.handle,
            status: "cancelled",
          };
          next.set(input.transferId, {
            ...existing,
            handle: cancelledHandle,
            archiveBuffer: undefined,
          });
          return [
            { kind: "ok", handle: cancelledHandle },
            pruneEncryptedTransfers(next, nowMs, maxHistoryRecords),
          ];
        },
      );

      if (result.kind === "error") {
        return yield* result.error;
      }

      yield* Effect.annotateCurrentSpan({
        environmentId: result.handle.environmentId,
        kind: result.handle.kind,
        status: result.handle.status,
      });
      return result.handle;
    });

  const activeCounts: PortabilityTransportGuard["Service"]["activeCounts"] = Effect.gen(
    function* () {
      const nowMs = yield* Clock.currentTimeMillis;
      const passwordSessions = yield* Ref.modify(passwordSessionsRef, (current) => {
        const pruned = prunePasswordSessions(current, nowMs, maxHistoryRecords);
        let count = 0;
        for (const record of pruned.values()) {
          if (record.handle.status === "open" || record.handle.status === "submitted") {
            count += 1;
          }
        }
        return [count, pruned] as const;
      });
      const stagedTransfers = yield* Ref.modify(transfersRef, (current) => {
        const pruned = pruneEncryptedTransfers(current, nowMs, maxHistoryRecords);
        let count = 0;
        for (const record of pruned.values()) {
          if (record.handle.status === "staged") {
            count += 1;
          }
        }
        return [count, pruned] as const;
      });
      return { passwordSessions, stagedTransfers };
    },
  );

  return PortabilityTransportGuard.of({
    assertConfidentialRoute,
    openPasswordSession,
    submitPassword,
    consumePassword,
    cancelPasswordSession,
    stageEncryptedUpload,
    readStagedEncryptedUpload,
    prepareEncryptedDownload,
    consumeEncryptedDownload,
    cancelEncryptedTransfer,
    activeCounts,
  });
});

export const layer = Layer.effect(PortabilityTransportGuard, makePortabilityTransportGuard());
