import { IsoDateTime, type EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  ArchiveDigest,
  PORTABILITY_STRICT_PARSE_OPTIONS,
  PortabilityError,
  PortabilityFallbackAlternative,
  PortabilityHandoffConfirmInput,
  PortabilityHandoffOutcome,
  PortabilityHandoffPrepareInput,
  PortabilityHandoffReview,
  PortabilityIdentityHint,
  PortabilityReasonDetail,
  PortabilityRedactedError,
  PortabilitySourceImpactDisclosure,
  PortabilityTransferId,
  decodePortabilityPublicStrict,
  type PortabilityErrorReason,
  type PortabilityFallbackAlternativeKind,
} from "@t3tools/contracts/providerPortability";
import {
  resolveMethodPortability,
  type PortabilityDriverDescriptor,
  type ProviderPortabilityTransferInput,
} from "@t3tools/provider-core/server/portability";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Digest from "effect/crypto/Digest";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";

import {
  redactPortabilityError,
  sanitizePortabilityErrorMessage,
} from "./credentialPortability.ts";

const DEFAULT_SINGLE_OWNER_TRANSFER_TTL = Duration.minutes(15);
const DEFAULT_MAX_PENDING_SINGLE_OWNER_TRANSFERS = 64;

const MAX_ERROR_MESSAGE_LENGTH = 512;
const REDACTED_PATH_MARKER = "[REDACTED_PATH]";
const UNIX_HOME_OR_SYSTEM_PATH_PATTERN =
  /(?:^|(?<=[\s"'(=]))(?:~\/|\/(?:Users|home|var|tmp|etc|opt|private|root)\/)[^\s"'),;]+/g;
const WINDOWS_PATH_PATTERN = /(?:^|(?<=[\s"'(=]))[A-Za-z]:\\[^\s"'),;]+/g;

const decodePrepareInput = Schema.decodeUnknownEffect(PortabilityHandoffPrepareInput);
const decodeConfirmInput = Schema.decodeUnknownEffect(PortabilityHandoffConfirmInput);
const decodeReviewStrict = decodePortabilityPublicStrict(PortabilityHandoffReview);
const decodeOutcomeStrict = decodePortabilityPublicStrict(PortabilityHandoffOutcome);
const decodeSourceImpactStrict = decodePortabilityPublicStrict(PortabilitySourceImpactDisclosure);
const decodeIdentityHintStrict = decodePortabilityPublicStrict(PortabilityIdentityHint);
const decodeFallbackAlternativeStrict = decodePortabilityPublicStrict(
  PortabilityFallbackAlternative,
);
const decodeReasonDetailStrict = decodePortabilityPublicStrict(PortabilityReasonDetail);

export interface SingleOwnerTransferOptions {
  readonly ttl?: Duration.Input | undefined;
  readonly maxPendingTransfers?: number | undefined;
}

export interface PrepareSingleOwnerTransferInput<Config = unknown, R = never> {
  readonly handoff: PortabilityHandoffPrepareInput;
  readonly driver: PortabilityDriverDescriptor<Config, R>;
  readonly config: Config;
  readonly ownerKey: string;
  readonly identityHint?: PortabilityIdentityHint | undefined;
  readonly redactValues?: ReadonlyArray<string> | undefined;
}

export interface SingleOwnerTransferExecutionContext {
  readonly review: PortabilityHandoffReview;
  readonly ownerKey: string;
}

export type SingleOwnerTransferExecutionResult =
  | {
      readonly status: "transferred";
      readonly destinationInstanceId?: ProviderInstanceId | undefined;
      readonly destinationVerified: boolean;
      readonly sourceImpactApplied?: boolean | undefined;
    }
  | {
      readonly status: "rejected_by_destination";
      readonly destinationInstanceId?: ProviderInstanceId | undefined;
      readonly error?: unknown;
      readonly message?: string | undefined;
      readonly retryable?: boolean | undefined;
      readonly fallbackAlternatives?: ReadonlyArray<PortabilityFallbackAlternative> | undefined;
    }
  | {
      readonly status: "rejected_by_provider";
      readonly destinationInstanceId?: ProviderInstanceId | undefined;
      readonly sourceImpactApplied?: boolean | undefined;
      readonly error?: unknown;
      readonly message?: string | undefined;
      readonly retryable?: boolean | undefined;
      readonly fallbackAlternatives?: ReadonlyArray<PortabilityFallbackAlternative> | undefined;
    };

export type ExecuteSingleOwnerTransferFn<E = never, R = never> = (
  context: SingleOwnerTransferExecutionContext,
) => Effect.Effect<SingleOwnerTransferExecutionResult, E, R>;

export interface ConfirmSingleOwnerTransferOptions {
  readonly redactValues?: ReadonlyArray<string> | undefined;
}

export interface ExplainUnavailableSingleOwnerTransferInput<Config = unknown, R = never> {
  readonly driver: PortabilityDriverDescriptor<Config, R>;
  readonly authMethodId: string;
  readonly sourceInstanceId: ProviderInstanceId;
  readonly destinationInstanceId?: ProviderInstanceId | undefined;
  readonly transferId?: PortabilityTransferId | undefined;
}

export interface UnavailableSingleOwnerTransferExplanation {
  readonly code: "handoff_unavailable";
  readonly message: string;
  readonly reasons: ReadonlyArray<PortabilityReasonDetail>;
  readonly fallbackAlternatives: ReadonlyArray<PortabilityFallbackAlternative>;
}

type TransferRecordStatus = "pending" | "in_flight" | "consumed" | "cancelled" | "expired";

interface TransferRecord {
  readonly transferId: PortabilityTransferId;
  readonly ownerKey: string;
  readonly review: PortabilityHandoffReview;
  readonly expiresAtMs: number;
  readonly redactValues: ReadonlyArray<string>;
  readonly status: TransferRecordStatus;
}

const DEFAULT_FALLBACK_ALTERNATIVES: ReadonlyArray<PortabilityFallbackAlternative> = [
  {
    kind: "link_account",
    label: "Link host account instead",
    description: "Grant remote or local-host-auth access without moving the host login.",
    supportedExecutionModes: ["host"],
  },
  {
    kind: "sign_in",
    label: "Sign in on destination",
    description: "Authenticate directly on the destination environment.",
  },
  {
    kind: "config_only_import",
    label: "Import safe configuration only",
    description: "Copy non-secret settings and model preferences without credentials.",
  },
];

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

function sanitizeTransferMessage(
  rawMessage: string,
  redactValues: ReadonlyArray<string> = [],
  fallbackMessage: string,
): string {
  const withoutPaths = rawMessage
    .replace(UNIX_HOME_OR_SYSTEM_PATH_PATTERN, REDACTED_PATH_MARKER)
    .replace(WINDOWS_PATH_PATTERN, REDACTED_PATH_MARKER);
  return sanitizePortabilityErrorMessage(withoutPaths, redactValues, fallbackMessage);
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let mismatch = 0;
  for (let index = 0; index < a.length; index += 1) {
    mismatch |= a.charCodeAt(index) ^ b.charCodeAt(index);
  }
  return mismatch === 0;
}

function buildSafeFallbackAlternatives(
  preferred: ReadonlyArray<PortabilityFallbackAlternative> = [],
  includeDefaults = true,
): Array<PortabilityFallbackAlternative> {
  const byKind = new Map<PortabilityFallbackAlternativeKind, PortabilityFallbackAlternative>();
  for (const candidate of preferred) {
    if (candidate.kind === "single_owner_handoff") continue;
    try {
      const sanitized = decodeFallbackAlternativeStrict({
        kind: candidate.kind,
        label: sanitizeTransferMessage(candidate.label, [], candidate.kind),
        ...(candidate.description !== undefined
          ? {
              description: sanitizeTransferMessage(candidate.description, [], candidate.label),
            }
          : {}),
        ...(candidate.supportedExecutionModes !== undefined
          ? { supportedExecutionModes: [...candidate.supportedExecutionModes] }
          : {}),
      });
      if (!byKind.has(sanitized.kind)) {
        byKind.set(sanitized.kind, sanitized);
      }
    } catch {
      continue;
    }
  }
  if (includeDefaults) {
    for (const fallback of DEFAULT_FALLBACK_ALTERNATIVES) {
      if (!byKind.has(fallback.kind)) {
        byKind.set(fallback.kind, fallback);
      }
    }
  }
  return [...byKind.values()];
}

/**
 * Explains why no provider-approved single-owner transfer exists for a driver/auth method
 * and provides safe redacted fallback alternatives (`link_account`, `sign_in`, `config_only_import`).
 */
export function explainUnavailableSingleOwnerTransfer<Config = unknown, R = never>(
  driver: PortabilityDriverDescriptor<Config, R>,
  authMethodId: string,
): UnavailableSingleOwnerTransferExplanation {
  const method = resolveMethodPortability(driver, authMethodId);
  const driverLabel = driver.metadata.displayName.trim() || driver.driverKind;
  const methodLabel = method.label.trim() || authMethodId.trim() || "unknown";

  let rawMessage: string;
  if (!method.declared) {
    rawMessage = `No provider-approved single-owner transfer exists for ${driverLabel} (${methodLabel}). Link the host account, sign in on destination, or import safe configuration only.`;
  } else if (method.credentialExportable) {
    rawMessage = `${driverLabel} (${methodLabel}) uses independent reusable credentials rather than a single-owner transfer. Export via encrypted archive, link the host account, or sign in on destination.`;
  } else if (method.singleOwnerTransferSupported && !method.hooks.prepareSingleOwnerTransfer) {
    rawMessage = `${driverLabel} (${methodLabel}) does not expose an approved single-owner transfer handler on this host. Link the host account, sign in on destination, or import safe configuration only.`;
  } else {
    rawMessage = `No provider-approved single-owner transfer exists for ${driverLabel} (${methodLabel}). Link the host account, sign in directly on destination, or import safe configuration only.`;
  }

  const reasons: Array<PortabilityReasonDetail> = [];
  for (const reason of method.reasons) {
    try {
      reasons.push(
        decodeReasonDetailStrict({
          code: reason.code,
          message: sanitizeTransferMessage(
            reason.message,
            [],
            "Single-owner transfer is unavailable for this provider method.",
          ),
          severity: reason.severity,
        }),
      );
    } catch {
      continue;
    }
  }

  if (reasons.length === 0) {
    reasons.push(
      decodeReasonDetailStrict({
        code:
          method.credentialOwner === "provider" || method.credentialOwner === "external"
            ? "provider_external_login"
            : "undeclared_driver_default",
        message: sanitizeTransferMessage(
          rawMessage,
          [],
          "Single-owner transfer is unavailable for this provider method.",
        ),
        severity: "info",
      }),
    );
  }

  return {
    code: "handoff_unavailable",
    message: sanitizeTransferMessage(
      rawMessage,
      [],
      "No provider-approved single-owner transfer exists for this provider method.",
    ),
    reasons,
    fallbackAlternatives: buildSafeFallbackAlternatives(method.fallbackAlternatives, true),
  };
}

function canonicalConfirmationPayload(input: {
  readonly transferId: PortabilityTransferId;
  readonly sourceEnvironmentId: EnvironmentId;
  readonly destinationEnvironmentId: EnvironmentId;
  readonly sourceInstanceId: ProviderInstanceId;
  readonly destinationInstanceId?: ProviderInstanceId | undefined;
  readonly driverKind: string;
  readonly authMethodId: string;
  readonly sourceImpact: PortabilitySourceImpactDisclosure;
  readonly ownerKey: string;
  readonly expiresAt: IsoDateTime;
}): string {
  return JSON.stringify({
    authMethodId: input.authMethodId,
    destinationEnvironmentId: input.destinationEnvironmentId,
    destinationInstanceId: input.destinationInstanceId ?? null,
    driverKind: input.driverKind,
    expiresAt: input.expiresAt,
    ownerKey: input.ownerKey,
    sourceEnvironmentId: input.sourceEnvironmentId,
    sourceImpact: {
      impactKind: input.sourceImpact.impactKind,
      requiresSourceReauthAfterTransfer: input.sourceImpact.requiresSourceReauthAfterTransfer,
      sourceEnvironmentId: input.sourceImpact.sourceEnvironmentId,
      sourceInstanceId: input.sourceImpact.sourceInstanceId,
      summary: input.sourceImpact.summary,
    },
    sourceInstanceId: input.sourceInstanceId,
    transferId: input.transferId,
  });
}

function pruneRecords(
  records: ReadonlyMap<string, TransferRecord>,
  nowMs: number,
  maxHistoryRecords: number,
): Map<string, TransferRecord> {
  const next = new Map<string, TransferRecord>();
  const historicalKeys: Array<string> = [];

  for (const [id, record] of records) {
    const updated =
      record.status === "pending" && nowMs >= record.expiresAtMs
        ? { ...record, status: "expired" as const }
        : record;
    next.set(id, updated);
    if (updated.status !== "pending" && updated.status !== "in_flight") {
      historicalKeys.push(id);
    }
  }

  let excess = historicalKeys.length - maxHistoryRecords;
  for (const key of historicalKeys) {
    if (excess <= 0) break;
    next.delete(key);
    excess -= 1;
  }

  return next;
}

function countActiveRecords(records: ReadonlyMap<string, TransferRecord>): number {
  let count = 0;
  for (const record of records.values()) {
    if (record.status === "pending" || record.status === "in_flight") {
      count += 1;
    }
  }
  return count;
}

function buildRedactedErrorPayload(input: {
  readonly code: string;
  readonly error?: unknown;
  readonly message?: string | undefined;
  readonly fallbackReason: PortabilityErrorReason;
  readonly fallbackMessage: string;
  readonly retryable?: boolean | undefined;
  readonly redactValues: ReadonlyArray<string>;
  readonly remediation?: PortabilityFallbackAlternative | undefined;
}): PortabilityRedactedError {
  let rawMessage = input.message;
  let retryable = input.retryable ?? false;

  if (input.error !== undefined) {
    const redacted = redactPortabilityError(input.error, {
      fallbackReason: input.fallbackReason,
      fallbackMessage: input.message ?? input.fallbackMessage,
      redactValues: input.redactValues,
    });
    rawMessage = redacted.message;
    retryable = input.retryable ?? redacted.retryable;
  }

  const sanitizedMessage = sanitizeTransferMessage(
    rawMessage ?? input.fallbackMessage,
    input.redactValues,
    input.fallbackMessage,
  );

  return {
    code: input.code.slice(0, 128) || input.fallbackReason,
    message: sanitizedMessage,
    retryable,
    ...(input.remediation !== undefined ? { remediation: input.remediation } : {}),
  };
}

export class SingleOwnerTransfer extends Context.Service<
  SingleOwnerTransfer,
  {
    readonly prepare: <Config = unknown, R = never>(
      input: PrepareSingleOwnerTransferInput<Config, R>,
    ) => Effect.Effect<PortabilityHandoffReview, PortabilityError, R>;
    readonly confirm: <E = never, R = never>(
      input: PortabilityHandoffConfirmInput,
      ownerKey: string,
      executeTransfer: ExecuteSingleOwnerTransferFn<E, R>,
      options?: ConfirmSingleOwnerTransferOptions,
    ) => Effect.Effect<PortabilityHandoffOutcome, PortabilityError, R>;
    readonly cancel: (
      transferId: PortabilityTransferId,
      ownerKey: string,
    ) => Effect.Effect<PortabilityHandoffOutcome, PortabilityError>;
    readonly explainUnavailable: <Config = unknown, R = never>(
      input: ExplainUnavailableSingleOwnerTransferInput<Config, R>,
    ) => Effect.Effect<PortabilityHandoffOutcome, PortabilityError>;
    readonly pendingCount: Effect.Effect<number>;
  }
>()("t3/provider/portability/singleOwnerTransfer") {}

export const makeSingleOwnerTransfer = Effect.fn("SingleOwnerTransfer.make")(function* (
  options?: SingleOwnerTransferOptions,
) {
  const digest = yield* Digest.Digest;
  const random = yield* SecureRandom.SecureRandom;

  const ttlMs = Math.max(
    1,
    Duration.toMillis(Duration.fromInputUnsafe(options?.ttl ?? DEFAULT_SINGLE_OWNER_TRANSFER_TTL)),
  );
  const maxPendingTransfers = Math.max(
    1,
    Math.floor(options?.maxPendingTransfers ?? DEFAULT_MAX_PENDING_SINGLE_OWNER_TRANSFERS),
  );
  const maxHistoryRecords = Math.max(maxPendingTransfers, 64);
  const recordsRef = yield* Ref.make(new Map<string, TransferRecord>());

  yield* Effect.addFinalizer(() => Ref.set(recordsRef, new Map<string, TransferRecord>()));

  const buildOutcome = (
    rawOutcome: unknown,
    fallbackReason: PortabilityErrorReason,
    fallbackMessage: string,
  ): Effect.Effect<PortabilityHandoffOutcome, PortabilityError> =>
    Effect.try({
      try: () => decodeOutcomeStrict(rawOutcome),
      catch: () => makeError(fallbackReason, fallbackMessage),
    });

  const prepare: SingleOwnerTransfer["Service"]["prepare"] = Effect.fn(
    "SingleOwnerTransfer.prepare",
  )(function* <Config = unknown, R = never>(
    input: PrepareSingleOwnerTransferInput<Config, R>,
  ): Effect.fn.Return<PortabilityHandoffReview, PortabilityError, R> {
    const handoff = yield* decodePrepareInput(input.handoff, PORTABILITY_STRICT_PARSE_OPTIONS).pipe(
      Effect.mapError(() =>
        makeError("handoff_unavailable", "Single-owner transfer prepare input is invalid."),
      ),
    );

    const ownerKey = input.ownerKey.trim();
    if (ownerKey.length === 0) {
      return yield* makeError(
        "unauthorized",
        "Caller binding is required to prepare a single-owner transfer.",
      );
    }

    const redactValues = input.redactValues ?? [];
    const method = resolveMethodPortability(input.driver, handoff.authMethodId);
    if (
      !method.declared ||
      !method.singleOwnerTransferSupported ||
      !method.hooks.prepareSingleOwnerTransfer
    ) {
      const explanation = explainUnavailableSingleOwnerTransfer(input.driver, handoff.authMethodId);
      return yield* makeError("handoff_unavailable", explanation.message);
    }

    const preCheckNowMs = yield* Clock.currentTimeMillis;
    const hasCapacity = yield* Ref.modify(recordsRef, (current) => {
      const pruned = pruneRecords(current, preCheckNowMs, maxHistoryRecords);
      return [countActiveRecords(pruned) < maxPendingTransfers, pruned] as const;
    });
    if (!hasCapacity) {
      return yield* makeError(
        "limit_exceeded",
        "Too many pending single-owner transfer reviews; cancel or complete an active review first.",
        true,
      );
    }

    const validatedIdentityHint =
      input.identityHint !== undefined
        ? yield* Effect.try({
            try: () => decodeIdentityHintStrict(input.identityHint),
            catch: () =>
              makeError(
                "handoff_unavailable",
                "Identity hint contains forbidden or invalid fields.",
              ),
          })
        : undefined;

    const hookInput: ProviderPortabilityTransferInput<Config> = {
      sourceEnvironmentId: handoff.sourceEnvironmentId,
      destinationEnvironmentId: handoff.destinationEnvironmentId,
      sourceInstanceId: handoff.sourceInstanceId,
      ...(handoff.destinationInstanceId !== undefined
        ? { destinationInstanceId: handoff.destinationInstanceId }
        : {}),
      methodId: method.methodId,
      config: input.config,
    };

    const rawSourceImpact = yield* method.hooks.prepareSingleOwnerTransfer(hookInput).pipe(
      Effect.mapError((err) => {
        const redacted = redactPortabilityError(err, {
          fallbackReason: "handoff_unavailable",
          fallbackMessage: "Single-owner transfer preparation failed.",
          redactValues,
        });
        return makeError(
          redacted.reason,
          sanitizeTransferMessage(
            redacted.message,
            redactValues,
            "Single-owner transfer preparation failed.",
          ),
          redacted.retryable,
        );
      }),
    );

    const decodedSourceImpact = yield* Effect.try({
      try: () => decodeSourceImpactStrict(rawSourceImpact),
      catch: () =>
        makeError(
          "handoff_unavailable",
          "Provider hook returned an invalid source-impact disclosure.",
        ),
    });

    if (
      decodedSourceImpact.sourceInstanceId !== handoff.sourceInstanceId ||
      decodedSourceImpact.sourceEnvironmentId !== handoff.sourceEnvironmentId
    ) {
      return yield* makeError(
        "handoff_unavailable",
        "Provider hook source-impact disclosure did not match the requested source account.",
      );
    }

    const sourceImpact: PortabilitySourceImpactDisclosure = yield* Effect.try({
      try: () =>
        decodeSourceImpactStrict({
          ...decodedSourceImpact,
          summary: sanitizeTransferMessage(
            decodedSourceImpact.summary,
            redactValues,
            "Single-owner transfer requires source account impact review.",
          ),
        }),
      catch: () =>
        makeError("handoff_unavailable", "Provider hook source-impact summary failed validation."),
    });

    const transferId = PortabilityTransferId.make(`xfer-${yield* random.uuidV4()}`);
    const issuedAtMs = yield* Clock.currentTimeMillis;
    const expiresAtMs = issuedAtMs + ttlMs;
    const expiresAt = IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(expiresAtMs)));

    const digestPayload = canonicalConfirmationPayload({
      transferId,
      sourceEnvironmentId: handoff.sourceEnvironmentId,
      destinationEnvironmentId: handoff.destinationEnvironmentId,
      sourceInstanceId: handoff.sourceInstanceId,
      ...(handoff.destinationInstanceId !== undefined
        ? { destinationInstanceId: handoff.destinationInstanceId }
        : {}),
      driverKind: input.driver.driverKind,
      authMethodId: method.methodId,
      sourceImpact,
      ownerKey,
      expiresAt,
    });

    const confirmationDigest = ArchiveDigest.make(
      yield* digest.digestHex(Digest.sha256, new TextEncoder().encode(digestPayload)),
    );

    const alternatives = buildSafeFallbackAlternatives(method.fallbackAlternatives, true);

    const review = yield* Effect.try({
      try: () =>
        decodeReviewStrict({
          transferId,
          sourceEnvironmentId: handoff.sourceEnvironmentId,
          destinationEnvironmentId: handoff.destinationEnvironmentId,
          sourceInstanceId: handoff.sourceInstanceId,
          ...(handoff.destinationInstanceId !== undefined
            ? { destinationInstanceId: handoff.destinationInstanceId }
            : {}),
          driver: input.driver.driverKind,
          authMethodId: method.methodId,
          ...(validatedIdentityHint !== undefined ? { identityHint: validatedIdentityHint } : {}),
          sourceImpact,
          confirmationDigest,
          expiresAt,
          alternatives,
        }),
      catch: () =>
        makeError(
          "handoff_unavailable",
          "Prepared single-owner transfer review failed validation.",
        ),
    });

    const inserted = yield* Ref.modify(recordsRef, (current) => {
      const pruned = pruneRecords(current, issuedAtMs, maxHistoryRecords);
      if (countActiveRecords(pruned) >= maxPendingTransfers) {
        return [false, pruned] as const;
      }
      pruned.set(transferId, {
        transferId,
        ownerKey,
        review,
        expiresAtMs,
        redactValues: [...redactValues],
        status: "pending",
      });
      return [true, pruned] as const;
    });

    if (!inserted) {
      return yield* makeError(
        "limit_exceeded",
        "Too many pending single-owner transfer reviews; cancel or complete an active review first.",
        true,
      );
    }

    return review;
  });

  const confirm: SingleOwnerTransfer["Service"]["confirm"] = Effect.fn(
    "SingleOwnerTransfer.confirm",
  )(function* <E = never, R = never>(
    input: PortabilityHandoffConfirmInput,
    ownerKey: string,
    executeTransfer: ExecuteSingleOwnerTransferFn<E, R>,
    options?: ConfirmSingleOwnerTransferOptions,
  ): Effect.fn.Return<PortabilityHandoffOutcome, PortabilityError, R> {
    const decoded = yield* decodeConfirmInput(input, PORTABILITY_STRICT_PARSE_OPTIONS).pipe(
      Effect.mapError(() =>
        makeError("stale_review", "Single-owner transfer confirmation input is invalid."),
      ),
    );

    const normalizedOwnerKey = ownerKey.trim();
    if (normalizedOwnerKey.length === 0) {
      return yield* makeError(
        "unauthorized",
        "Caller binding is required to confirm a single-owner transfer.",
      );
    }

    const nowMs = yield* Clock.currentTimeMillis;

    type ClaimResult =
      | { readonly kind: "error"; readonly error: PortabilityError }
      | { readonly kind: "cancelled"; readonly record: TransferRecord }
      | { readonly kind: "execute"; readonly record: TransferRecord };

    const claim = yield* Ref.modify(
      recordsRef,
      (current): readonly [ClaimResult, Map<string, TransferRecord>] => {
        const next = new Map(current);
        const existing = next.get(decoded.transferId);

        if (existing === undefined) {
          return [
            {
              kind: "error",
              error: makeError("stale_review", "Single-owner transfer review was not found."),
            },
            next,
          ];
        }

        if (!constantTimeEqual(existing.ownerKey, normalizedOwnerKey)) {
          return [
            {
              kind: "error",
              error: makeError(
                "unauthorized",
                "Caller is not authorized to act on this single-owner transfer review.",
              ),
            },
            next,
          ];
        }

        if (existing.status === "cancelled") {
          return [
            {
              kind: "error",
              error: makeError(
                "review_cancelled",
                "Single-owner transfer review has already been cancelled.",
              ),
            },
            next,
          ];
        }

        if (existing.status === "consumed") {
          return [
            {
              kind: "error",
              error: makeError(
                "stale_review",
                "Single-owner transfer review has already been consumed.",
              ),
            },
            next,
          ];
        }

        if (existing.status === "in_flight") {
          return [
            {
              kind: "error",
              error: makeError(
                "stale_review",
                "Single-owner transfer confirmation is already in progress.",
              ),
            },
            next,
          ];
        }

        if (existing.status === "expired" || nowMs >= existing.expiresAtMs) {
          const expiredRecord: TransferRecord = { ...existing, status: "expired" };
          next.set(decoded.transferId, expiredRecord);
          return [
            {
              kind: "error",
              error: makeError(
                "review_expired",
                "Single-owner transfer review has expired. Prepare a new review to continue.",
                true,
              ),
            },
            next,
          ];
        }

        if (!constantTimeEqual(existing.review.confirmationDigest, decoded.confirmationDigest)) {
          return [
            {
              kind: "error",
              error: makeError(
                "stale_review",
                "Single-owner transfer confirmation digest does not match the active review.",
              ),
            },
            next,
          ];
        }

        if (decoded.decision === "cancel") {
          const cancelledRecord: TransferRecord = { ...existing, status: "cancelled" };
          next.set(decoded.transferId, cancelledRecord);
          return [{ kind: "cancelled", record: cancelledRecord }, next];
        }

        const inFlightRecord: TransferRecord = { ...existing, status: "in_flight" };
        next.set(decoded.transferId, inFlightRecord);
        return [{ kind: "execute", record: inFlightRecord }, next];
      },
    );

    if (claim.kind === "error") {
      return yield* claim.error;
    }

    const { record } = claim;
    if (claim.kind === "cancelled") {
      const completedAt = IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(nowMs)));
      return yield* buildOutcome(
        {
          transferId: record.transferId,
          status: "cancelled",
          sourceInstanceId: record.review.sourceInstanceId,
          ...(record.review.destinationInstanceId !== undefined
            ? { destinationInstanceId: record.review.destinationInstanceId }
            : {}),
          sourceImpactApplied: false,
          destinationVerified: false,
          completedAt,
          fallbackAlternatives: record.review.alternatives,
        },
        "review_cancelled",
        "Failed to build cancelled single-owner transfer outcome.",
      );
    }

    const redactValues = [...record.redactValues, ...(options?.redactValues ?? [])];

    const markConsumed = Ref.update(recordsRef, (current) => {
      const next = new Map(current);
      const latest = next.get(record.transferId);
      if (latest !== undefined && latest.status === "in_flight") {
        next.set(record.transferId, { ...latest, status: "consumed" });
      }
      return pruneRecords(next, nowMs, maxHistoryRecords);
    });

    const executionExit = yield* Effect.exit(
      executeTransfer({
        review: record.review,
        ownerKey: normalizedOwnerKey,
      }),
    ).pipe(Effect.ensuring(markConsumed));

    const completedAt = IsoDateTime.make(
      DateTime.formatIso(DateTime.makeUnsafe(yield* Clock.currentTimeMillis)),
    );

    if (Exit.isFailure(executionExit)) {
      if (Cause.hasInterruptsOnly(executionExit.cause)) {
        return yield* Effect.interrupt;
      }

      const failure =
        Option.getOrUndefined(Cause.findErrorOption(executionExit.cause)) ??
        Cause.squash(executionExit.cause);
      const redactedError = buildRedactedErrorPayload({
        code: Predicate.isTagged(failure, "PortabilityError")
          ? (failure as PortabilityError).reason
          : "rejected_by_destination",
        error: failure,
        fallbackReason: "handoff_unavailable",
        fallbackMessage:
          "Destination rejected or failed to complete the single-owner transfer; source account was left unchanged.",
        redactValues,
        ...(record.review.alternatives[0] !== undefined
          ? { remediation: record.review.alternatives[0] }
          : {}),
      });

      return yield* buildOutcome(
        {
          transferId: record.transferId,
          status: "rejected_by_destination",
          sourceInstanceId: record.review.sourceInstanceId,
          ...(record.review.destinationInstanceId !== undefined
            ? { destinationInstanceId: record.review.destinationInstanceId }
            : {}),
          sourceImpactApplied: false,
          destinationVerified: false,
          completedAt,
          error: redactedError,
          fallbackAlternatives: record.review.alternatives,
        },
        "handoff_unavailable",
        "Failed to build destination rejection outcome.",
      );
    }

    const executionResult = executionExit.value;
    const destinationInstanceId =
      executionResult.destinationInstanceId ?? record.review.destinationInstanceId;

    if (executionResult.status === "transferred") {
      if (!executionResult.destinationVerified) {
        const error = buildRedactedErrorPayload({
          code: "verification_failed",
          fallbackReason: "handoff_unavailable",
          fallbackMessage:
            "Destination did not verify the transferred account; source account was left unchanged.",
          retryable: true,
          redactValues,
          ...(record.review.alternatives[0] !== undefined
            ? { remediation: record.review.alternatives[0] }
            : {}),
        });
        return yield* buildOutcome(
          {
            transferId: record.transferId,
            status: "rejected_by_destination",
            sourceInstanceId: record.review.sourceInstanceId,
            ...(destinationInstanceId !== undefined ? { destinationInstanceId } : {}),
            sourceImpactApplied: false,
            destinationVerified: false,
            completedAt,
            error,
            fallbackAlternatives: record.review.alternatives,
          },
          "handoff_unavailable",
          "Failed to build destination verification failure outcome.",
        );
      }

      const defaultImpactApplied =
        record.review.sourceImpact.impactKind === "source_session_invalidated" ||
        record.review.sourceImpact.impactKind === "source_switched_to_unauthenticated" ||
        record.review.sourceImpact.requiresSourceReauthAfterTransfer;

      const sourceImpactApplied =
        record.review.sourceImpact.impactKind === "source_unchanged_fresh_signin"
          ? false
          : (executionResult.sourceImpactApplied ?? defaultImpactApplied);

      return yield* buildOutcome(
        {
          transferId: record.transferId,
          status: "transferred",
          sourceInstanceId: record.review.sourceInstanceId,
          ...(destinationInstanceId !== undefined ? { destinationInstanceId } : {}),
          sourceImpactApplied,
          destinationVerified: true,
          completedAt,
          fallbackAlternatives: [],
        },
        "handoff_unavailable",
        "Failed to build completed single-owner transfer outcome.",
      );
    }

    if (executionResult.status === "rejected_by_destination") {
      const fallbacks = buildSafeFallbackAlternatives(
        executionResult.fallbackAlternatives ?? record.review.alternatives,
        true,
      );
      const error = buildRedactedErrorPayload({
        code: "rejected_by_destination",
        ...(executionResult.error !== undefined ? { error: executionResult.error } : {}),
        ...(executionResult.message !== undefined ? { message: executionResult.message } : {}),
        fallbackReason: "handoff_unavailable",
        fallbackMessage:
          "Destination rejected the single-owner transfer; source account was left unchanged.",
        retryable: executionResult.retryable ?? false,
        redactValues,
        ...(fallbacks[0] !== undefined ? { remediation: fallbacks[0] } : {}),
      });
      return yield* buildOutcome(
        {
          transferId: record.transferId,
          status: "rejected_by_destination",
          sourceInstanceId: record.review.sourceInstanceId,
          ...(destinationInstanceId !== undefined ? { destinationInstanceId } : {}),
          sourceImpactApplied: false,
          destinationVerified: false,
          completedAt,
          error,
          fallbackAlternatives: fallbacks,
        },
        "handoff_unavailable",
        "Failed to build destination rejection outcome.",
      );
    }

    const fallbacks = buildSafeFallbackAlternatives(
      executionResult.fallbackAlternatives ?? record.review.alternatives,
      true,
    );
    const error = buildRedactedErrorPayload({
      code: "rejected_by_provider",
      ...(executionResult.error !== undefined ? { error: executionResult.error } : {}),
      ...(executionResult.message !== undefined ? { message: executionResult.message } : {}),
      fallbackReason: "handoff_unavailable",
      fallbackMessage: "Provider rejected the single-owner transfer.",
      retryable: executionResult.retryable ?? false,
      redactValues,
      ...(fallbacks[0] !== undefined ? { remediation: fallbacks[0] } : {}),
    });

    return yield* buildOutcome(
      {
        transferId: record.transferId,
        status: "rejected_by_provider",
        sourceInstanceId: record.review.sourceInstanceId,
        ...(destinationInstanceId !== undefined ? { destinationInstanceId } : {}),
        sourceImpactApplied: executionResult.sourceImpactApplied ?? false,
        destinationVerified: false,
        completedAt,
        error,
        fallbackAlternatives: fallbacks,
      },
      "handoff_unavailable",
      "Failed to build provider rejection outcome.",
    );
  });

  const cancel: SingleOwnerTransfer["Service"]["cancel"] = Effect.fn("SingleOwnerTransfer.cancel")(
    function* (transferId, ownerKey) {
      const normalizedOwnerKey = ownerKey.trim();
      if (normalizedOwnerKey.length === 0) {
        return yield* makeError(
          "unauthorized",
          "Caller binding is required to cancel a single-owner transfer.",
        );
      }

      const nowMs = yield* Clock.currentTimeMillis;

      type CancelResult =
        | { readonly kind: "error"; readonly error: PortabilityError }
        | { readonly kind: "cancelled"; readonly record: TransferRecord };

      const result = yield* Ref.modify(
        recordsRef,
        (current): readonly [CancelResult, Map<string, TransferRecord>] => {
          const next = new Map(current);
          const existing = next.get(transferId);

          if (existing === undefined) {
            return [
              {
                kind: "error",
                error: makeError("stale_review", "Single-owner transfer review was not found."),
              },
              next,
            ];
          }

          if (!constantTimeEqual(existing.ownerKey, normalizedOwnerKey)) {
            return [
              {
                kind: "error",
                error: makeError(
                  "unauthorized",
                  "Caller is not authorized to cancel this single-owner transfer review.",
                ),
              },
              next,
            ];
          }

          if (existing.status === "cancelled") {
            return [
              {
                kind: "error",
                error: makeError(
                  "review_cancelled",
                  "Single-owner transfer review has already been cancelled.",
                ),
              },
              next,
            ];
          }

          if (existing.status === "consumed" || existing.status === "in_flight") {
            return [
              {
                kind: "error",
                error: makeError(
                  "stale_review",
                  "Single-owner transfer review can no longer be cancelled.",
                ),
              },
              next,
            ];
          }

          if (existing.status === "expired" || nowMs >= existing.expiresAtMs) {
            next.set(transferId, { ...existing, status: "expired" });
            return [
              {
                kind: "error",
                error: makeError(
                  "review_expired",
                  "Single-owner transfer review has already expired.",
                  true,
                ),
              },
              next,
            ];
          }

          const cancelledRecord: TransferRecord = { ...existing, status: "cancelled" };
          next.set(transferId, cancelledRecord);
          return [{ kind: "cancelled", record: cancelledRecord }, next];
        },
      );

      if (result.kind === "error") {
        return yield* result.error;
      }

      const completedAt = IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(nowMs)));
      return yield* buildOutcome(
        {
          transferId: result.record.transferId,
          status: "cancelled",
          sourceInstanceId: result.record.review.sourceInstanceId,
          ...(result.record.review.destinationInstanceId !== undefined
            ? { destinationInstanceId: result.record.review.destinationInstanceId }
            : {}),
          sourceImpactApplied: false,
          destinationVerified: false,
          completedAt,
          fallbackAlternatives: result.record.review.alternatives,
        },
        "review_cancelled",
        "Failed to build cancelled single-owner transfer outcome.",
      );
    },
  );

  const explainUnavailable: SingleOwnerTransfer["Service"]["explainUnavailable"] = Effect.fn(
    "SingleOwnerTransfer.explainUnavailable",
  )(function* <Config = unknown, R = never>(
    input: ExplainUnavailableSingleOwnerTransferInput<Config, R>,
  ) {
    const explanation = explainUnavailableSingleOwnerTransfer(input.driver, input.authMethodId);
    const completedAt = IsoDateTime.make(
      DateTime.formatIso(DateTime.makeUnsafe(yield* Clock.currentTimeMillis)),
    );
    const transferId =
      input.transferId ?? PortabilityTransferId.make(`xfer-unavailable-${yield* random.uuidV4()}`);

    return yield* buildOutcome(
      {
        transferId,
        status: "unavailable",
        sourceInstanceId: input.sourceInstanceId,
        ...(input.destinationInstanceId !== undefined
          ? { destinationInstanceId: input.destinationInstanceId }
          : {}),
        sourceImpactApplied: false,
        destinationVerified: false,
        completedAt,
        error: {
          code: explanation.code,
          message: explanation.message,
          retryable: false,
          ...(explanation.fallbackAlternatives[0] !== undefined
            ? { remediation: explanation.fallbackAlternatives[0] }
            : {}),
        },
        fallbackAlternatives: explanation.fallbackAlternatives,
      },
      "handoff_unavailable",
      "Failed to build unavailable single-owner transfer outcome.",
    );
  });

  const pendingCount: SingleOwnerTransfer["Service"]["pendingCount"] = Effect.zipWith(
    Ref.get(recordsRef),
    Clock.currentTimeMillis,
    (records, nowMs) => countActiveRecords(pruneRecords(records, nowMs, maxHistoryRecords)),
  );

  return SingleOwnerTransfer.of({
    prepare,
    confirm,
    cancel,
    explainUnavailable,
    pendingCount,
  });
});

export const layer = Layer.effect(SingleOwnerTransfer, makeSingleOwnerTransfer());
