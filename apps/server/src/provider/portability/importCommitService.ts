import { type EnvironmentId, IsoDateTime } from "@t3tools/contracts/baseSchemas";
import type { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PortabilityArchiveLocalId,
  PortabilityCommitResult,
  PortabilityDuplicateResolution,
  PortabilityEntryOutcome,
  PortabilityEntryOutcomeStatus,
  PortabilityError,
  PortabilityFallbackAlternative,
  PortabilityOperationId,
  PortabilityReasonDetail,
  PortabilityRedactedError,
  PortabilityReviewId,
  PortabilitySafeSettings,
  assertNoForbiddenSecretFields,
  decodePortabilityPublicStrict,
  type PortabilityErrorReason,
  type PortabilityExportedCredential,
} from "@t3tools/contracts/providerPortability";
import type { SecretReference } from "@t3tools/contracts/secretReference";
import type { ProviderPortabilityValidationResult } from "@t3tools/provider-core/server/portability";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Semaphore from "effect/Semaphore";

import {
  redactPortabilityError,
  sanitizePortabilityErrorMessage,
} from "./credentialPortability.ts";

const MAX_ERROR_MESSAGE_LENGTH = 512;
const MAX_DISPLAY_NAME_LENGTH = 128;
const REDACTED_MARKER = "[REDACTED]";
const REDACTED_PATH_MARKER = "[REDACTED_PATH]";
const UNIX_HOME_OR_SYSTEM_PATH_PATTERN =
  /(?:^|(?<=[\s"'(=]))(?:~\/|\/(?:Users|home|var|tmp|etc|opt|private|root)\/)[^\s"'),;]+/g;
const WINDOWS_PATH_PATTERN = /(?:^|(?<=[\s"'(=]))[A-Za-z]:\\[^\s"'),;]+/g;

const decodeOutcomeStrict = decodePortabilityPublicStrict(PortabilityEntryOutcome);
const decodeCommitResultStrict = decodePortabilityPublicStrict(PortabilityCommitResult);
const decodeRedactedErrorStrict = decodePortabilityPublicStrict(PortabilityRedactedError);
const decodeReasonDetailStrict = decodePortabilityPublicStrict(PortabilityReasonDetail);
const decodeFallbackStrict = decodePortabilityPublicStrict(PortabilityFallbackAlternative);

export type PortabilityCommitVerificationStatus = PortabilityEntryOutcome["verificationStatus"];
export type PortabilityCommitRecoveryState = PortabilityEntryOutcome["recoveryState"];

export type PortabilityCommitEntryPhase =
  | "staging"
  | "staged"
  | "credential_promoted"
  | "settings_published"
  | "complete"
  | "failed";

export type PortabilityCommitOperationStatus = "in_progress" | "completed";

export interface PortabilityCommitEntryJournalRecord {
  readonly operationId: PortabilityOperationId;
  readonly reviewId: PortabilityReviewId;
  readonly environmentId: EnvironmentId;
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly resolution: PortabilityDuplicateResolution;
  readonly targetInstanceId?: ProviderInstanceId | undefined;
  readonly displayName?: string | undefined;
  readonly phase: PortabilityCommitEntryPhase;
  readonly stagingId?: string | undefined;
  readonly backupId?: string | undefined;
  readonly hadPreviousBinding?: boolean | undefined;
  readonly hasCredential: boolean;
  readonly allowDisabledConfigOnly: boolean;
  readonly verificationStatus?: PortabilityCommitVerificationStatus | undefined;
  readonly outcome?: PortabilityEntryOutcome | undefined;
  readonly updatedAt: IsoDateTime;
}

export interface PortabilityCommitOperationRecord {
  readonly operationId: PortabilityOperationId;
  readonly reviewId: PortabilityReviewId;
  readonly environmentId: EnvironmentId;
  readonly status: PortabilityCommitOperationStatus;
  readonly startedAt: IsoDateTime;
  readonly completedAt?: IsoDateTime | undefined;
  readonly result?: PortabilityCommitResult | undefined;
}

export interface PortabilityImportJournalPort {
  readonly loadOperation: (
    operationId: PortabilityOperationId,
  ) => Effect.Effect<Option.Option<PortabilityCommitOperationRecord>, PortabilityError>;
  readonly saveOperation: (
    record: PortabilityCommitOperationRecord,
  ) => Effect.Effect<void, PortabilityError>;
  readonly saveEntryJournal: (
    record: PortabilityCommitEntryJournalRecord,
  ) => Effect.Effect<void, PortabilityError>;
  readonly listPendingEntries: () => Effect.Effect<
    ReadonlyArray<PortabilityCommitEntryJournalRecord>,
    PortabilityError
  >;
  readonly listOperationEntries?: (
    operationId: PortabilityOperationId,
  ) => Effect.Effect<ReadonlyArray<PortabilityCommitEntryJournalRecord>, PortabilityError>;
}

export interface StageBindingInput {
  readonly operationId: PortabilityOperationId;
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly targetInstanceId: ProviderInstanceId;
  readonly stagingId: string;
  readonly authMethodId?: string | undefined;
  readonly credential: PortabilityExportedCredential;
}

export interface PromoteStagedBindingInput {
  readonly operationId: PortabilityOperationId;
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly targetInstanceId: ProviderInstanceId;
  readonly resolution: PortabilityDuplicateResolution;
  readonly stagingId: string;
  readonly backupId: string;
}

export interface PromoteStagedBindingResult {
  readonly backupId: string;
  readonly hadPreviousBinding: boolean;
}

export interface RollbackBindingInput {
  readonly operationId: PortabilityOperationId;
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly targetInstanceId: ProviderInstanceId;
  readonly resolution: PortabilityDuplicateResolution;
  readonly stagingId?: string | undefined;
  readonly backupId?: string | undefined;
  readonly hadPreviousBinding?: boolean | undefined;
}

export interface CleanupStagedBindingInput {
  readonly driver: ProviderDriverKind;
  readonly targetInstanceId: ProviderInstanceId;
  readonly stagingId: string;
}

export interface DiscardBindingBackupInput {
  readonly driver: ProviderDriverKind;
  readonly targetInstanceId: ProviderInstanceId;
  readonly backupId: string;
}

export interface PortabilityImportBindingsPort {
  readonly stageCredential: (input: StageBindingInput) => Effect.Effect<void, PortabilityError>;
  readonly promoteStagedBinding: (
    input: PromoteStagedBindingInput,
  ) => Effect.Effect<PromoteStagedBindingResult, PortabilityError>;
  readonly rollbackBinding: (input: RollbackBindingInput) => Effect.Effect<void, PortabilityError>;
  readonly cleanupStagedBinding: (
    input: CleanupStagedBindingInput,
  ) => Effect.Effect<void, PortabilityError>;
  readonly discardBackup: (
    input: DiscardBindingBackupInput,
  ) => Effect.Effect<void, PortabilityError>;
}

export interface PublishImportSettingsInput {
  readonly operationId: PortabilityOperationId;
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly targetInstanceId: ProviderInstanceId;
  readonly resolution: PortabilityDuplicateResolution;
  readonly displayName?: string | undefined;
  readonly authMethodId?: string | undefined;
  readonly settings: PortabilitySafeSettings;
  readonly allowDisabledConfigOnly: boolean;
  readonly approvedEndpointOrigins: ReadonlyArray<string>;
  readonly approvedVaultReferences: ReadonlyArray<SecretReference>;
}

export interface PortabilityPublishedSettingsState {
  readonly exists: boolean;
  readonly lastOperationId?: PortabilityOperationId | undefined;
  readonly enabled?: boolean | undefined;
}

export interface PortabilityImportSettingsPort {
  readonly publishEntry: (
    input: PublishImportSettingsInput,
  ) => Effect.Effect<void, PortabilityError>;
  readonly readEntryState: (input: {
    readonly driver: ProviderDriverKind;
    readonly targetInstanceId: ProviderInstanceId;
  }) => Effect.Effect<PortabilityPublishedSettingsState, PortabilityError>;
}

export interface PostStageValidateInput {
  readonly operationId: PortabilityOperationId;
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly targetInstanceId: ProviderInstanceId;
  readonly resolution: PortabilityDuplicateResolution;
  readonly authMethodId?: string | undefined;
  readonly stagingId?: string | undefined;
  readonly settings: PortabilitySafeSettings;
}

export type PortabilityPostStageValidateFn = (
  input: PostStageValidateInput,
) => Effect.Effect<ProviderPortabilityValidationResult, PortabilityError>;

export interface PortabilityImportPreRejectedOutcome {
  readonly status?: Exclude<
    PortabilityEntryOutcomeStatus,
    "imported" | "replaced" | "skipped" | "disabled_config_only"
  >;
  readonly verificationStatus?: PortabilityCommitVerificationStatus | undefined;
  readonly error?: PortabilityRedactedError | undefined;
  readonly reasons?: ReadonlyArray<PortabilityReasonDetail> | undefined;
  readonly fallbackAlternatives?: ReadonlyArray<PortabilityFallbackAlternative> | undefined;
}

export interface PortabilityImportCommitEntryInput {
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly resolution: PortabilityDuplicateResolution;
  readonly targetInstanceId?: ProviderInstanceId | undefined;
  readonly bindingKey?: string | undefined;
  readonly displayName?: string | undefined;
  readonly authMethodId?: string | undefined;
  readonly settings: PortabilitySafeSettings;
  readonly credential?: PortabilityExportedCredential | undefined;
  readonly allowDisabledConfigOnly?: boolean | undefined;
  readonly approvedEndpointOrigins?: ReadonlyArray<string> | undefined;
  readonly approvedVaultReferences?: ReadonlyArray<SecretReference> | undefined;
  readonly preRejected?: PortabilityImportPreRejectedOutcome | undefined;
  readonly redactValues?: ReadonlyArray<string> | undefined;
}

export interface PortabilityImportCommitBatchInput {
  readonly operationId: PortabilityOperationId;
  readonly reviewId: PortabilityReviewId;
  readonly environmentId: EnvironmentId;
  readonly entries: ReadonlyArray<PortabilityImportCommitEntryInput>;
  readonly validate?: PortabilityPostStageValidateFn | undefined;
  readonly redactValues?: ReadonlyArray<string> | undefined;
}

export interface ReconcileStartupEntryResult {
  readonly operationId: PortabilityOperationId;
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly previousPhase: PortabilityCommitEntryPhase;
  readonly finalPhase: "complete" | "failed";
  readonly outcome: PortabilityEntryOutcome;
}

export interface ReconcileStartupResult {
  readonly reconciledCount: number;
  readonly completedCount: number;
  readonly rolledBackCount: number;
  readonly requiresUserActionCount: number;
  readonly entries: ReadonlyArray<ReconcileStartupEntryResult>;
}

export class PortabilityImportCommitPorts extends Context.Service<
  PortabilityImportCommitPorts,
  {
    readonly journal: PortabilityImportJournalPort;
    readonly bindings: PortabilityImportBindingsPort;
    readonly settings: PortabilityImportSettingsPort;
    readonly validate?: PortabilityPostStageValidateFn | undefined;
  }
>()("t3/provider/portability/importCommitService/PortabilityImportCommitPorts") {}

export class PortabilityImportCommitService extends Context.Service<
  PortabilityImportCommitService,
  {
    readonly commitBatch: (
      input: PortabilityImportCommitBatchInput,
    ) => Effect.Effect<PortabilityCommitResult, PortabilityError>;
    readonly reconcileOnStartup: () => Effect.Effect<ReconcileStartupResult, PortabilityError>;
  }
>()("t3/provider/portability/importCommitService/PortabilityImportCommitService") {}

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

function nowIso(nowMs: number): IsoDateTime {
  return IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(nowMs)));
}

function normalizeDisplayName(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed || trimmed.length === 0) return undefined;
  return trimmed.slice(0, MAX_DISPLAY_NAME_LENGTH);
}

function sanitizeCommitMessage(
  rawMessage: string,
  redactValues: ReadonlyArray<string>,
  fallbackMessage: string,
): string {
  const withoutPaths = rawMessage
    .replace(UNIX_HOME_OR_SYSTEM_PATH_PATTERN, REDACTED_PATH_MARKER)
    .replace(WINDOWS_PATH_PATTERN, REDACTED_PATH_MARKER);
  return sanitizePortabilityErrorMessage(withoutPaths, redactValues, fallbackMessage);
}

function scrubLiteralSecrets(text: string, redactValues: ReadonlyArray<string>): string {
  let out = text;
  for (const value of redactValues) {
    const trimmed = value.trim();
    if (trimmed.length >= 3 && out.includes(trimmed)) {
      out = out.replaceAll(trimmed, REDACTED_MARKER);
    }
  }
  return out;
}

function containsRedactedSecret(value: unknown, redactValues: ReadonlyArray<string>): boolean {
  if (typeof value === "string") {
    for (const secret of redactValues) {
      const trimmed = secret.trim();
      if (trimmed.length >= 3 && value.includes(trimmed)) {
        return true;
      }
    }
    return false;
  }
  if (value === null || typeof value !== "object") {
    return false;
  }
  if (Array.isArray(value)) {
    return value.some((item) => containsRedactedSecret(item, redactValues));
  }
  return Object.entries(value).some(
    ([key, entry]) =>
      containsRedactedSecret(key, redactValues) || containsRedactedSecret(entry, redactValues),
  );
}

function assertJournalSafeRecord(
  record: PortabilityCommitEntryJournalRecord | PortabilityCommitOperationRecord,
  redactValues: ReadonlyArray<string>,
): Effect.Effect<void, PortabilityError> {
  return Effect.try({
    try: () => {
      assertNoForbiddenSecretFields(record);
      if (containsRedactedSecret(record, redactValues)) {
        throw new Error("Journal payload contained an unredacted secret value");
      }
    },
    catch: () =>
      makeError("storage", "Refused to persist journal record containing unsafe secret material."),
  });
}

function collectBatchRedactValues(batch: PortabilityImportCommitBatchInput): ReadonlyArray<string> {
  const values = new Set<string>();
  for (const value of batch.redactValues ?? []) {
    if (value.trim().length >= 3) values.add(value);
  }
  for (const entry of batch.entries) {
    for (const value of entry.redactValues ?? []) {
      if (value.trim().length >= 3) values.add(value);
    }
    if (entry.credential?.kind === "reusable_secret") {
      for (const fieldValue of Object.values(entry.credential.fields)) {
        if (fieldValue.trim().length >= 3) values.add(fieldValue);
      }
    }
  }
  return [...values];
}

function collectEntryRedactValues(
  entry: PortabilityImportCommitEntryInput,
  batchRedactValues: ReadonlyArray<string> = [],
): ReadonlyArray<string> {
  const values = new Set<string>(batchRedactValues);
  for (const value of entry.redactValues ?? []) {
    if (value.trim().length >= 3) values.add(value);
  }
  if (entry.credential?.kind === "reusable_secret") {
    for (const fieldValue of Object.values(entry.credential.fields)) {
      if (fieldValue.trim().length >= 3) values.add(fieldValue);
    }
  }
  return [...values];
}

function buildRedactedError(input: {
  readonly code: string;
  readonly error?: unknown;
  readonly fallbackReason: PortabilityErrorReason;
  readonly fallbackMessage: string;
  readonly retryable?: boolean | undefined;
  readonly redactValues: ReadonlyArray<string>;
  readonly remediation?: PortabilityFallbackAlternative | undefined;
}): PortabilityRedactedError {
  const redacted =
    input.error !== undefined
      ? redactPortabilityError(input.error, {
          fallbackReason: input.fallbackReason,
          fallbackMessage: input.fallbackMessage,
          redactValues: input.redactValues,
        })
      : makeError(input.fallbackReason, input.fallbackMessage, input.retryable ?? false);

  const sanitizedMessage = scrubLiteralSecrets(
    sanitizeCommitMessage(redacted.message, input.redactValues, input.fallbackMessage),
    input.redactValues,
  );

  return decodeRedactedErrorStrict({
    code: input.code.slice(0, 128) || input.fallbackReason,
    message: sanitizedMessage,
    retryable: input.retryable ?? redacted.retryable,
    ...(input.remediation !== undefined ? { remediation: input.remediation } : {}),
  });
}

function sanitizeReasons(
  reasons: ReadonlyArray<PortabilityReasonDetail> | undefined,
  redactValues: ReadonlyArray<string>,
): Array<PortabilityReasonDetail> {
  if (!reasons || reasons.length === 0) return [];
  const out: Array<PortabilityReasonDetail> = [];
  for (const reason of reasons) {
    try {
      out.push(
        decodeReasonDetailStrict({
          code: reason.code,
          message: scrubLiteralSecrets(
            sanitizeCommitMessage(
              reason.message,
              redactValues,
              "Import validation reported an issue.",
            ),
            redactValues,
          ),
          severity: reason.severity,
        }),
      );
    } catch {
      continue;
    }
  }
  return out;
}

function sanitizeFallbacks(
  fallbacks: ReadonlyArray<PortabilityFallbackAlternative> | undefined,
  redactValues: ReadonlyArray<string>,
): Array<PortabilityFallbackAlternative> {
  if (!fallbacks || fallbacks.length === 0) return [];
  const out: Array<PortabilityFallbackAlternative> = [];
  for (const fallback of fallbacks) {
    try {
      out.push(
        decodeFallbackStrict({
          kind: fallback.kind,
          label: sanitizeCommitMessage(fallback.label, redactValues, fallback.kind).slice(0, 128),
          ...(fallback.description !== undefined
            ? {
                description: sanitizeCommitMessage(
                  fallback.description,
                  redactValues,
                  fallback.label,
                ),
              }
            : {}),
          ...(fallback.supportedExecutionModes !== undefined
            ? { supportedExecutionModes: [...fallback.supportedExecutionModes] }
            : {}),
        }),
      );
    } catch {
      continue;
    }
  }
  return out;
}

function sanitizeOpaqueToken(value: string): string {
  return value.replace(/[^a-zA-Z0-9:_-]/g, "_").slice(0, 64);
}

function buildStagingId(
  operationId: PortabilityOperationId,
  archiveLocalId: PortabilityArchiveLocalId,
): string {
  return `stage:${sanitizeOpaqueToken(operationId)}:${sanitizeOpaqueToken(archiveLocalId)}`;
}

function buildBackupId(
  operationId: PortabilityOperationId,
  archiveLocalId: PortabilityArchiveLocalId,
): string {
  return `backup:${sanitizeOpaqueToken(operationId)}:${sanitizeOpaqueToken(archiveLocalId)}`;
}

function entryLockKey(input: {
  readonly driver: ProviderDriverKind;
  readonly targetInstanceId?: ProviderInstanceId | undefined;
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly bindingKey?: string | undefined;
}): string {
  if (input.bindingKey !== undefined && input.bindingKey.trim().length > 0) {
    return `binding:${input.bindingKey.trim()}`;
  }
  if (input.targetInstanceId !== undefined) {
    return `instance:${input.driver}:${input.targetInstanceId}`;
  }
  return `local:${input.driver}:${input.archiveLocalId}`;
}

function getSemaphore(locks: Map<string, Semaphore.Semaphore>, key: string): Semaphore.Semaphore {
  let lock = locks.get(key);
  if (lock === undefined) {
    lock = Semaphore.makeUnsafe(1);
    locks.set(key, lock);
  }
  return lock;
}

function extractFailureCause(cause: Cause.Cause<unknown>): unknown {
  return Option.getOrUndefined(Cause.findErrorOption(cause)) ?? Cause.squash(cause);
}

function buildStrictOutcome(
  candidate: PortabilityEntryOutcome,
  fallbackReason: PortabilityErrorReason,
  fallbackMessage: string,
): Effect.Effect<PortabilityEntryOutcome, PortabilityError> {
  return Effect.try({
    try: () => decodeOutcomeStrict(candidate),
    catch: () => makeError(fallbackReason, fallbackMessage),
  });
}

function isTerminalPhase(phase: PortabilityCommitEntryPhase): boolean {
  return phase === "complete" || phase === "failed";
}

const makePortabilityImportCommitService = Effect.fn("PortabilityImportCommitService.make")(
  function* () {
    const ports = yield* PortabilityImportCommitPorts;
    const targetLocks = new Map<string, Semaphore.Semaphore>();
    const operationLocks = new Map<string, Semaphore.Semaphore>();
    const reconcileLock = Semaphore.makeUnsafe(1);

    // Internal helpers share the enclosing commitBatch / reconcileOnStartup span.
    const persistEntry = Effect.fnUntraced(function* (
      record: PortabilityCommitEntryJournalRecord,
      redactValues: ReadonlyArray<string>,
    ) {
      yield* assertJournalSafeRecord(record, redactValues);
      yield* ports.journal.saveEntryJournal(record);
    });

    const persistOperation = Effect.fnUntraced(function* (
      record: PortabilityCommitOperationRecord,
      redactValues: ReadonlyArray<string>,
    ) {
      yield* assertJournalSafeRecord(record, redactValues);
      yield* ports.journal.saveOperation(record);
    });

    const runWithInterruptPreserved = Effect.fnUntraced(function* <A, E>(
      effect: Effect.Effect<A, E>,
    ): Effect.fn.Return<Exit.Exit<A, E>> {
      const exit = yield* Effect.exit(effect);
      if (Exit.isFailure(exit) && Cause.hasInterruptsOnly(exit.cause)) {
        return yield* Effect.interrupt;
      }
      return exit;
    });

    const cleanupStagedSafely = (
      driver: ProviderDriverKind,
      targetInstanceId: ProviderInstanceId,
      stagingId: string,
    ): Effect.Effect<boolean> =>
      runWithInterruptPreserved(
        ports.bindings.cleanupStagedBinding({ driver, targetInstanceId, stagingId }),
      ).pipe(Effect.map(Exit.isSuccess));

    const rollbackBindingSafely = (input: RollbackBindingInput): Effect.Effect<boolean> =>
      runWithInterruptPreserved(ports.bindings.rollbackBinding(input)).pipe(
        Effect.map(Exit.isSuccess),
      );

    const finalizeCommittedCleanupSafely = Effect.fnUntraced(function* (
      driver: ProviderDriverKind,
      targetInstanceId: ProviderInstanceId,
      stagingId: string | undefined,
      backupId: string | undefined,
    ) {
      if (backupId !== undefined) {
        yield* runWithInterruptPreserved(
          ports.bindings.discardBackup({ driver, targetInstanceId, backupId }),
        );
      }
      if (stagingId !== undefined) {
        yield* runWithInterruptPreserved(
          ports.bindings.cleanupStagedBinding({ driver, targetInstanceId, stagingId }),
        );
      }
    });

    const buildFailedOutcome = (input: {
      readonly archiveLocalId: PortabilityArchiveLocalId;
      readonly driver: ProviderDriverKind;
      readonly resolution: PortabilityDuplicateResolution;
      readonly displayName?: string | undefined;
      readonly verificationStatus: PortabilityCommitVerificationStatus;
      readonly recoveryState: PortabilityCommitRecoveryState;
      readonly code: string;
      readonly error?: unknown;
      readonly fallbackReason: PortabilityErrorReason;
      readonly fallbackMessage: string;
      readonly retryable?: boolean | undefined;
      readonly redactValues: ReadonlyArray<string>;
      readonly reasons?: ReadonlyArray<PortabilityReasonDetail> | undefined;
      readonly fallbackAlternatives?: ReadonlyArray<PortabilityFallbackAlternative> | undefined;
    }): Effect.Effect<PortabilityEntryOutcome, PortabilityError> => {
      const redactedError = buildRedactedError({
        code: input.code,
        error: input.error,
        fallbackReason: input.fallbackReason,
        fallbackMessage: input.fallbackMessage,
        retryable: input.retryable,
        redactValues: input.redactValues,
      });
      return buildStrictOutcome(
        {
          archiveLocalId: input.archiveLocalId,
          driver: input.driver,
          status: "failed",
          resolution: input.resolution,
          ...(input.displayName !== undefined ? { displayName: input.displayName } : {}),
          verificationStatus: input.verificationStatus,
          recoveryState: input.recoveryState,
          error: redactedError,
          reasons: sanitizeReasons(input.reasons, input.redactValues),
          fallbackAlternatives: sanitizeFallbacks(input.fallbackAlternatives, input.redactValues),
        },
        input.fallbackReason,
        "Failed to build redacted entry failure outcome.",
      );
    };

    const commitSingleEntry = Effect.fn("PortabilityImportCommitService.commitEntry")(function* (
      batch: PortabilityImportCommitBatchInput,
      entry: PortabilityImportCommitEntryInput,
      sharedRedactValues: ReadonlyArray<string>,
    ): Effect.fn.Return<PortabilityEntryOutcome, PortabilityError> {
      const redactValues = collectEntryRedactValues(entry, sharedRedactValues);
      const displayName = normalizeDisplayName(entry.displayName ?? entry.settings.displayName);
      const allowDisabledConfigOnly = entry.allowDisabledConfigOnly === true;

      const timestamp = () => Clock.currentTimeMillis.pipe(Effect.map(nowIso));

      if (entry.resolution === "skip") {
        const outcome = yield* buildStrictOutcome(
          {
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            status: "skipped",
            resolution: "skip",
            ...(displayName !== undefined ? { displayName } : {}),
            verificationStatus: "not_applicable",
            recoveryState: "complete",
            reasons: [],
            fallbackAlternatives: [],
          },
          "invalid_archive",
          "Failed to build skipped entry outcome.",
        );
        yield* persistEntry(
          {
            operationId: batch.operationId,
            reviewId: batch.reviewId,
            environmentId: batch.environmentId,
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            resolution: entry.resolution,
            ...(entry.targetInstanceId !== undefined
              ? { targetInstanceId: entry.targetInstanceId }
              : {}),
            ...(displayName !== undefined ? { displayName } : {}),
            phase: "complete",
            hasCredential: false,
            allowDisabledConfigOnly,
            verificationStatus: outcome.verificationStatus,
            outcome,
            updatedAt: yield* timestamp(),
          },
          redactValues,
        );
        return outcome;
      }

      if (entry.preRejected !== undefined) {
        const pre = entry.preRejected;
        const preStatus = pre.status ?? "failed";
        const preError =
          pre.error !== undefined
            ? buildRedactedError({
                code: pre.error.code,
                error: new PortabilityError({
                  reason: "conflict_unresolvable",
                  message: pre.error.message,
                  retryable: pre.error.retryable,
                }),
                fallbackReason: "conflict_unresolvable",
                fallbackMessage: "Entry was rejected before commit.",
                retryable: pre.error.retryable,
                redactValues,
                remediation: pre.error.remediation,
              })
            : preStatus === "failed"
              ? buildRedactedError({
                  code: "rejected_before_commit",
                  fallbackReason: "conflict_unresolvable",
                  fallbackMessage: "Entry was rejected before commit.",
                  redactValues,
                })
              : undefined;
        const outcome = yield* buildStrictOutcome(
          {
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            status: preStatus,
            resolution: entry.resolution,
            ...(displayName !== undefined ? { displayName } : {}),
            verificationStatus: pre.verificationStatus ?? "unverified",
            recoveryState: "rolled_back_to_prior",
            ...(preError !== undefined ? { error: preError } : {}),
            reasons: sanitizeReasons(pre.reasons, redactValues),
            fallbackAlternatives: sanitizeFallbacks(pre.fallbackAlternatives, redactValues),
          },
          "conflict_unresolvable",
          "Failed to build pre-rejected entry outcome.",
        );
        yield* persistEntry(
          {
            operationId: batch.operationId,
            reviewId: batch.reviewId,
            environmentId: batch.environmentId,
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            resolution: entry.resolution,
            ...(entry.targetInstanceId !== undefined
              ? { targetInstanceId: entry.targetInstanceId }
              : {}),
            ...(displayName !== undefined ? { displayName } : {}),
            phase: "failed",
            hasCredential: false,
            allowDisabledConfigOnly,
            verificationStatus: outcome.verificationStatus,
            outcome,
            updatedAt: yield* timestamp(),
          },
          redactValues,
        );
        return outcome;
      }

      if (entry.targetInstanceId === undefined) {
        const outcome = yield* buildFailedOutcome({
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          resolution: entry.resolution,
          displayName,
          verificationStatus: "unverified",
          recoveryState: "rolled_back_to_prior",
          code: "missing_target_instance",
          fallbackReason: "conflict_unresolvable",
          fallbackMessage: "Target provider instance identifier is required to commit this entry.",
          redactValues,
        });
        yield* persistEntry(
          {
            operationId: batch.operationId,
            reviewId: batch.reviewId,
            environmentId: batch.environmentId,
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            resolution: entry.resolution,
            ...(displayName !== undefined ? { displayName } : {}),
            phase: "failed",
            hasCredential: false,
            allowDisabledConfigOnly,
            verificationStatus: outcome.verificationStatus,
            outcome,
            updatedAt: yield* timestamp(),
          },
          redactValues,
        );
        return outcome;
      }

      const targetInstanceId = entry.targetInstanceId;
      const credentialToStage =
        !allowDisabledConfigOnly &&
        entry.credential !== undefined &&
        entry.credential.kind !== "config_only"
          ? entry.credential
          : undefined;
      const hasCredential = credentialToStage !== undefined;
      const stagingId = hasCredential
        ? buildStagingId(batch.operationId, entry.archiveLocalId)
        : undefined;
      const backupId = hasCredential
        ? buildBackupId(batch.operationId, entry.archiveLocalId)
        : undefined;

      // Record intent + opaque staging/backup IDs before any binding mutation so crash recovery
      // can find and clean up orphan staging artifacts without touching the prior binding.
      yield* persistEntry(
        {
          operationId: batch.operationId,
          reviewId: batch.reviewId,
          environmentId: batch.environmentId,
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          resolution: entry.resolution,
          targetInstanceId,
          ...(displayName !== undefined ? { displayName } : {}),
          phase: "staging",
          ...(stagingId !== undefined ? { stagingId } : {}),
          ...(backupId !== undefined ? { backupId } : {}),
          hasCredential,
          allowDisabledConfigOnly,
          updatedAt: yield* timestamp(),
        },
        redactValues,
      );

      if (credentialToStage !== undefined && stagingId !== undefined) {
        const stageExit = yield* runWithInterruptPreserved(
          ports.bindings.stageCredential({
            operationId: batch.operationId,
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            targetInstanceId,
            stagingId,
            ...(entry.authMethodId !== undefined ? { authMethodId: entry.authMethodId } : {}),
            credential: credentialToStage,
          }),
        );
        if (Exit.isFailure(stageExit)) {
          const cleaned = yield* cleanupStagedSafely(entry.driver, targetInstanceId, stagingId);
          const failure = extractFailureCause(stageExit.cause);
          const outcome = yield* buildFailedOutcome({
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            resolution: entry.resolution,
            displayName,
            verificationStatus: "unverified",
            recoveryState: cleaned ? "rolled_back_to_prior" : "requires_user_action",
            code: Predicate.isTagged(failure, "PortabilityError")
              ? (failure as PortabilityError).reason
              : "staging_failed",
            error: failure,
            fallbackReason: "storage",
            fallbackMessage: cleaned
              ? "Failed to stage restored credential; previous account binding was left untouched."
              : "Failed to stage restored credential and staged artifact cleanup requires user action.",
            redactValues,
          });
          yield* persistEntry(
            {
              operationId: batch.operationId,
              reviewId: batch.reviewId,
              environmentId: batch.environmentId,
              archiveLocalId: entry.archiveLocalId,
              driver: entry.driver,
              resolution: entry.resolution,
              targetInstanceId,
              ...(displayName !== undefined ? { displayName } : {}),
              phase: "failed",
              stagingId,
              ...(backupId !== undefined ? { backupId } : {}),
              hasCredential,
              allowDisabledConfigOnly,
              verificationStatus: outcome.verificationStatus,
              outcome,
              updatedAt: yield* timestamp(),
            },
            redactValues,
          );
          return outcome;
        }
      }

      yield* persistEntry(
        {
          operationId: batch.operationId,
          reviewId: batch.reviewId,
          environmentId: batch.environmentId,
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          resolution: entry.resolution,
          targetInstanceId,
          ...(displayName !== undefined ? { displayName } : {}),
          phase: "staged",
          ...(stagingId !== undefined ? { stagingId } : {}),
          ...(backupId !== undefined ? { backupId } : {}),
          hasCredential,
          allowDisabledConfigOnly,
          updatedAt: yield* timestamp(),
        },
        redactValues,
      );

      let verificationStatus: PortabilityCommitVerificationStatus = "not_applicable";
      const validateFn = batch.validate ?? ports.validate;

      if (!allowDisabledConfigOnly && validateFn !== undefined) {
        const validateExit = yield* runWithInterruptPreserved(
          validateFn({
            operationId: batch.operationId,
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            targetInstanceId,
            resolution: entry.resolution,
            ...(entry.authMethodId !== undefined ? { authMethodId: entry.authMethodId } : {}),
            ...(stagingId !== undefined ? { stagingId } : {}),
            settings: entry.settings,
          }),
        );

        if (Exit.isFailure(validateExit) || validateExit.value.status !== "valid") {
          const cleaned =
            stagingId !== undefined
              ? yield* cleanupStagedSafely(entry.driver, targetInstanceId, stagingId)
              : true;

          const validationResult = Exit.isSuccess(validateExit) ? validateExit.value : undefined;
          const failureCause = Exit.isFailure(validateExit)
            ? extractFailureCause(validateExit.cause)
            : undefined;
          const validationVerificationStatus: PortabilityCommitVerificationStatus =
            validationResult?.status === "expired" ? "expired" : "unverified";

          const outcome = yield* buildFailedOutcome({
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            resolution: entry.resolution,
            displayName,
            verificationStatus: validationVerificationStatus,
            recoveryState: cleaned ? "rolled_back_to_prior" : "requires_user_action",
            code:
              validationResult !== undefined
                ? `validation_${validationResult.status}`
                : Predicate.isTagged(failureCause, "PortabilityError")
                  ? (failureCause as PortabilityError).reason
                  : "validation_failed",
            error: failureCause,
            fallbackReason: "storage",
            fallbackMessage:
              validationResult !== undefined
                ? `Post-stage validation reported '${validationResult.status}'; staged credential was discarded and previous binding remains active.`
                : "Post-stage validation failed; staged credential was discarded and previous binding remains active.",
            redactValues,
            reasons: validationResult?.reasons,
          });
          yield* persistEntry(
            {
              operationId: batch.operationId,
              reviewId: batch.reviewId,
              environmentId: batch.environmentId,
              archiveLocalId: entry.archiveLocalId,
              driver: entry.driver,
              resolution: entry.resolution,
              targetInstanceId,
              ...(displayName !== undefined ? { displayName } : {}),
              phase: "failed",
              ...(stagingId !== undefined ? { stagingId } : {}),
              ...(backupId !== undefined ? { backupId } : {}),
              hasCredential,
              allowDisabledConfigOnly,
              verificationStatus: outcome.verificationStatus,
              outcome,
              updatedAt: yield* timestamp(),
            },
            redactValues,
          );
          return outcome;
        }

        verificationStatus = "verified";
      }

      let activeBackupId: string | undefined;
      let hadPreviousBinding: boolean | undefined;

      if (hasCredential && stagingId !== undefined && backupId !== undefined) {
        const promoteExit = yield* runWithInterruptPreserved(
          ports.bindings.promoteStagedBinding({
            operationId: batch.operationId,
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            targetInstanceId,
            resolution: entry.resolution,
            stagingId,
            backupId,
          }),
        );
        if (Exit.isFailure(promoteExit)) {
          const rolledBack = yield* rollbackBindingSafely({
            operationId: batch.operationId,
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            targetInstanceId,
            resolution: entry.resolution,
            stagingId,
            backupId,
          });
          const failure = extractFailureCause(promoteExit.cause);
          const outcome = yield* buildFailedOutcome({
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            resolution: entry.resolution,
            displayName,
            verificationStatus: "unverified",
            recoveryState: rolledBack ? "rolled_back_to_prior" : "requires_user_action",
            code: Predicate.isTagged(failure, "PortabilityError")
              ? (failure as PortabilityError).reason
              : "promotion_failed",
            error: failure,
            fallbackReason: "storage",
            fallbackMessage: rolledBack
              ? "Failed to promote staged credential; previous binding was restored."
              : "Failed to promote staged credential and rollback requires user action.",
            redactValues,
          });
          yield* persistEntry(
            {
              operationId: batch.operationId,
              reviewId: batch.reviewId,
              environmentId: batch.environmentId,
              archiveLocalId: entry.archiveLocalId,
              driver: entry.driver,
              resolution: entry.resolution,
              targetInstanceId,
              ...(displayName !== undefined ? { displayName } : {}),
              phase: "failed",
              stagingId,
              backupId,
              hasCredential,
              allowDisabledConfigOnly,
              verificationStatus: outcome.verificationStatus,
              outcome,
              updatedAt: yield* timestamp(),
            },
            redactValues,
          );
          return outcome;
        }
        activeBackupId = promoteExit.value.backupId;
        hadPreviousBinding = promoteExit.value.hadPreviousBinding;
      }

      yield* persistEntry(
        {
          operationId: batch.operationId,
          reviewId: batch.reviewId,
          environmentId: batch.environmentId,
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          resolution: entry.resolution,
          targetInstanceId,
          ...(displayName !== undefined ? { displayName } : {}),
          phase: "credential_promoted",
          ...(stagingId !== undefined ? { stagingId } : {}),
          ...(activeBackupId !== undefined ? { backupId: activeBackupId } : {}),
          ...(hadPreviousBinding !== undefined ? { hadPreviousBinding } : {}),
          hasCredential,
          allowDisabledConfigOnly,
          verificationStatus,
          updatedAt: yield* timestamp(),
        },
        redactValues,
      );

      const settingsToPublish: PortabilitySafeSettings = allowDisabledConfigOnly
        ? { ...entry.settings, enabled: false }
        : entry.settings;

      const publishExit = yield* runWithInterruptPreserved(
        ports.settings.publishEntry({
          operationId: batch.operationId,
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          targetInstanceId,
          resolution: entry.resolution,
          ...(displayName !== undefined ? { displayName } : {}),
          ...(entry.authMethodId !== undefined ? { authMethodId: entry.authMethodId } : {}),
          settings: settingsToPublish,
          allowDisabledConfigOnly,
          approvedEndpointOrigins: [...(entry.approvedEndpointOrigins ?? [])],
          approvedVaultReferences: [...(entry.approvedVaultReferences ?? [])],
        }),
      );

      if (Exit.isFailure(publishExit)) {
        const stateExit = yield* runWithInterruptPreserved(
          ports.settings.readEntryState({
            driver: entry.driver,
            targetInstanceId,
          }),
        );
        const alreadyPublished =
          Exit.isSuccess(stateExit) &&
          stateExit.value.exists &&
          stateExit.value.lastOperationId === batch.operationId;

        if (!alreadyPublished) {
          const rolledBack = hasCredential
            ? yield* rollbackBindingSafely({
                operationId: batch.operationId,
                archiveLocalId: entry.archiveLocalId,
                driver: entry.driver,
                targetInstanceId,
                resolution: entry.resolution,
                ...(stagingId !== undefined ? { stagingId } : {}),
                ...(activeBackupId !== undefined ? { backupId: activeBackupId } : {}),
                ...(hadPreviousBinding !== undefined ? { hadPreviousBinding } : {}),
              })
            : true;

          const failure = extractFailureCause(publishExit.cause);
          const outcome = yield* buildFailedOutcome({
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            resolution: entry.resolution,
            displayName,
            verificationStatus: "unverified",
            recoveryState: rolledBack ? "rolled_back_to_prior" : "requires_user_action",
            code: Predicate.isTagged(failure, "PortabilityError")
              ? (failure as PortabilityError).reason
              : "settings_publish_failed",
            error: failure,
            fallbackReason: "storage",
            fallbackMessage: rolledBack
              ? "Failed to publish settings update; credential binding was rolled back to prior state."
              : "Failed to publish settings update and binding rollback requires user action.",
            redactValues,
          });
          yield* persistEntry(
            {
              operationId: batch.operationId,
              reviewId: batch.reviewId,
              environmentId: batch.environmentId,
              archiveLocalId: entry.archiveLocalId,
              driver: entry.driver,
              resolution: entry.resolution,
              targetInstanceId,
              ...(displayName !== undefined ? { displayName } : {}),
              phase: "failed",
              ...(stagingId !== undefined ? { stagingId } : {}),
              ...(activeBackupId !== undefined ? { backupId: activeBackupId } : {}),
              ...(hadPreviousBinding !== undefined ? { hadPreviousBinding } : {}),
              hasCredential,
              allowDisabledConfigOnly,
              verificationStatus: outcome.verificationStatus,
              outcome,
              updatedAt: yield* timestamp(),
            },
            redactValues,
          );
          return outcome;
        }
      }

      yield* persistEntry(
        {
          operationId: batch.operationId,
          reviewId: batch.reviewId,
          environmentId: batch.environmentId,
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          resolution: entry.resolution,
          targetInstanceId,
          ...(displayName !== undefined ? { displayName } : {}),
          phase: "settings_published",
          ...(stagingId !== undefined ? { stagingId } : {}),
          ...(activeBackupId !== undefined ? { backupId: activeBackupId } : {}),
          ...(hadPreviousBinding !== undefined ? { hadPreviousBinding } : {}),
          hasCredential,
          allowDisabledConfigOnly,
          verificationStatus,
          updatedAt: yield* timestamp(),
        },
        redactValues,
      );

      yield* finalizeCommittedCleanupSafely(
        entry.driver,
        targetInstanceId,
        stagingId,
        activeBackupId,
      );

      const finalStatus: PortabilityEntryOutcomeStatus = allowDisabledConfigOnly
        ? "disabled_config_only"
        : entry.resolution === "replace"
          ? "replaced"
          : "imported";

      const outcome = yield* buildStrictOutcome(
        {
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          status: finalStatus,
          resolution: entry.resolution,
          committedInstanceId: targetInstanceId,
          ...(displayName !== undefined ? { displayName } : {}),
          verificationStatus,
          recoveryState: "complete",
          reasons: [],
          fallbackAlternatives: [],
        },
        "storage",
        "Failed to build committed entry outcome.",
      );

      yield* persistEntry(
        {
          operationId: batch.operationId,
          reviewId: batch.reviewId,
          environmentId: batch.environmentId,
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          resolution: entry.resolution,
          targetInstanceId,
          ...(displayName !== undefined ? { displayName } : {}),
          phase: "complete",
          hasCredential,
          allowDisabledConfigOnly,
          verificationStatus,
          outcome,
          updatedAt: yield* timestamp(),
        },
        redactValues,
      );

      return outcome;
    });

    const commitBatch: PortabilityImportCommitService["Service"]["commitBatch"] = Effect.fn(
      "PortabilityImportCommitService.commitBatch",
    )(function* (input) {
      const batchRedactValues = collectBatchRedactValues(input);
      const seenLocalIds = new Set<string>();
      for (const entry of input.entries) {
        if (seenLocalIds.has(entry.archiveLocalId)) {
          return yield* makeError(
            "invalid_archive",
            "Import commit batch contains duplicate archive local entry identifiers.",
          );
        }
        seenLocalIds.add(entry.archiveLocalId);
      }

      const opLock = getSemaphore(operationLocks, input.operationId);

      return yield* opLock.withPermit(
        Effect.gen(function* () {
          const existing = yield* ports.journal.loadOperation(input.operationId);
          if (Option.isSome(existing)) {
            if (
              existing.value.reviewId !== input.reviewId ||
              existing.value.environmentId !== input.environmentId
            ) {
              return yield* makeError(
                "stale_review",
                "Operation ID is already bound to a different review or environment.",
              );
            }
            if (existing.value.status === "completed" && existing.value.result !== undefined) {
              return yield* Effect.try({
                try: () =>
                  decodeCommitResultStrict({
                    ...existing.value.result,
                    replayedFromIdempotency: true,
                  }),
                catch: () =>
                  makeError(
                    "storage",
                    "Recorded operation result failed strict schema validation.",
                  ),
              });
            }
          }

          const startedAt = nowIso(yield* Clock.currentTimeMillis);
          yield* persistOperation(
            {
              operationId: input.operationId,
              reviewId: input.reviewId,
              environmentId: input.environmentId,
              status: "in_progress",
              startedAt,
            },
            batchRedactValues,
          );

          // Serialize entries sharing the same target instance/binding while allowing independent
          // entries to progress concurrently without head-of-line blocking.
          const outcomes = yield* Effect.forEach(
            input.entries,
            (entry) => {
              const lock = getSemaphore(targetLocks, entryLockKey(entry));
              return lock.withPermit(commitSingleEntry(input, entry, batchRedactValues));
            },
            { concurrency: "unbounded" },
          );

          const batchErrors: Array<PortabilityRedactedError> = [];
          for (const outcome of outcomes) {
            if (outcome.error !== undefined) {
              batchErrors.push(outcome.error);
            }
          }

          const completedAt = nowIso(yield* Clock.currentTimeMillis);
          const result = yield* Effect.try({
            try: () =>
              decodeCommitResultStrict({
                operationId: input.operationId,
                reviewId: input.reviewId,
                environmentId: input.environmentId,
                replayedFromIdempotency: false,
                committedAt: completedAt,
                outcomes,
                errors: batchErrors,
              }),
            catch: () =>
              makeError("storage", "Import commit result failed strict public schema validation."),
          });

          yield* persistOperation(
            {
              operationId: input.operationId,
              reviewId: input.reviewId,
              environmentId: input.environmentId,
              status: "completed",
              startedAt,
              completedAt,
              result,
            },
            batchRedactValues,
          );

          return result;
        }),
      );
    });

    const reconcilePendingEntry = Effect.fnUntraced(function* (
      entry: PortabilityCommitEntryJournalRecord,
    ): Effect.fn.Return<ReconcileStartupEntryResult, PortabilityError> {
      const displayName = normalizeDisplayName(entry.displayName);
      const updatedAt = nowIso(yield* Clock.currentTimeMillis);

      if (entry.targetInstanceId === undefined) {
        const outcome = yield* buildFailedOutcome({
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          resolution: entry.resolution,
          displayName,
          verificationStatus: entry.verificationStatus ?? "unverified",
          recoveryState: "requires_user_action",
          code: "missing_target_instance",
          fallbackReason: "storage",
          fallbackMessage:
            "Interrupted import entry is missing a target instance identifier and requires user action.",
          redactValues: [],
        });
        yield* persistEntry(
          {
            ...entry,
            phase: "failed",
            outcome,
            updatedAt,
          },
          [],
        );
        return {
          operationId: entry.operationId,
          archiveLocalId: entry.archiveLocalId,
          previousPhase: entry.phase,
          finalPhase: "failed",
          outcome,
        };
      }

      const targetInstanceId = entry.targetInstanceId;

      let settingsPublished = entry.phase === "settings_published";
      if (!settingsPublished && entry.phase === "credential_promoted") {
        const stateExit = yield* runWithInterruptPreserved(
          ports.settings.readEntryState({
            driver: entry.driver,
            targetInstanceId,
          }),
        );
        if (
          Exit.isSuccess(stateExit) &&
          stateExit.value.exists &&
          stateExit.value.lastOperationId === entry.operationId
        ) {
          settingsPublished = true;
        }
      }

      if (settingsPublished) {
        if (entry.hasCredential) {
          yield* finalizeCommittedCleanupSafely(
            entry.driver,
            targetInstanceId,
            entry.stagingId,
            entry.backupId,
          );
        }

        const status: PortabilityEntryOutcomeStatus = entry.allowDisabledConfigOnly
          ? "disabled_config_only"
          : entry.resolution === "replace"
            ? "replaced"
            : "imported";
        const verificationStatus: PortabilityCommitVerificationStatus =
          entry.verificationStatus ??
          (entry.allowDisabledConfigOnly
            ? "not_applicable"
            : entry.hasCredential
              ? "verified"
              : "not_applicable");

        const outcome = yield* buildStrictOutcome(
          {
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            status,
            resolution: entry.resolution,
            committedInstanceId: targetInstanceId,
            ...(displayName !== undefined ? { displayName } : {}),
            verificationStatus,
            recoveryState: "complete",
            reasons: [],
            fallbackAlternatives: [],
          },
          "storage",
          "Failed to build reconciled completion outcome.",
        );

        yield* persistEntry(
          {
            operationId: entry.operationId,
            reviewId: entry.reviewId,
            environmentId: entry.environmentId,
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            resolution: entry.resolution,
            targetInstanceId,
            ...(displayName !== undefined ? { displayName } : {}),
            phase: "complete",
            hasCredential: entry.hasCredential,
            allowDisabledConfigOnly: entry.allowDisabledConfigOnly,
            verificationStatus,
            outcome,
            updatedAt,
          },
          [],
        );

        return {
          operationId: entry.operationId,
          archiveLocalId: entry.archiveLocalId,
          previousPhase: entry.phase,
          finalPhase: "complete",
          outcome,
        };
      }

      // Settings were not published yet: roll back promoted binding or clean up orphan staged binding.
      let recoveredCleanly = true;
      if (entry.hasCredential) {
        if (entry.phase === "credential_promoted" || entry.backupId !== undefined) {
          recoveredCleanly = yield* rollbackBindingSafely({
            operationId: entry.operationId,
            archiveLocalId: entry.archiveLocalId,
            driver: entry.driver,
            targetInstanceId,
            resolution: entry.resolution,
            ...(entry.stagingId !== undefined ? { stagingId: entry.stagingId } : {}),
            ...(entry.backupId !== undefined ? { backupId: entry.backupId } : {}),
            ...(entry.hadPreviousBinding !== undefined
              ? { hadPreviousBinding: entry.hadPreviousBinding }
              : {}),
          });
        } else if (entry.stagingId !== undefined) {
          recoveredCleanly = yield* cleanupStagedSafely(
            entry.driver,
            targetInstanceId,
            entry.stagingId,
          );
        }
      }

      const recoveryState: PortabilityCommitRecoveryState = recoveredCleanly
        ? "rolled_back_to_prior"
        : "requires_user_action";

      const outcome = yield* buildFailedOutcome({
        archiveLocalId: entry.archiveLocalId,
        driver: entry.driver,
        resolution: entry.resolution,
        displayName,
        verificationStatus: entry.verificationStatus ?? "unverified",
        recoveryState,
        code: "interrupted_commit",
        fallbackReason: "storage",
        fallbackMessage: recoveredCleanly
          ? "Import was interrupted before completion; restored prior credential binding and cleaned up staging state."
          : "Import was interrupted before completion and automatic rollback requires user action.",
        retryable: true,
        redactValues: [],
      });

      yield* persistEntry(
        {
          operationId: entry.operationId,
          reviewId: entry.reviewId,
          environmentId: entry.environmentId,
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          resolution: entry.resolution,
          targetInstanceId,
          ...(displayName !== undefined ? { displayName } : {}),
          phase: "failed",
          ...(entry.stagingId !== undefined ? { stagingId: entry.stagingId } : {}),
          ...(entry.backupId !== undefined ? { backupId: entry.backupId } : {}),
          ...(entry.hadPreviousBinding !== undefined
            ? { hadPreviousBinding: entry.hadPreviousBinding }
            : {}),
          hasCredential: entry.hasCredential,
          allowDisabledConfigOnly: entry.allowDisabledConfigOnly,
          verificationStatus: outcome.verificationStatus,
          outcome,
          updatedAt,
        },
        [],
      );

      return {
        operationId: entry.operationId,
        archiveLocalId: entry.archiveLocalId,
        previousPhase: entry.phase,
        finalPhase: "failed",
        outcome,
      };
    });

    const finalizeOperationIfComplete = Effect.fnUntraced(function* (
      operationId: PortabilityOperationId,
    ) {
      if (ports.journal.listOperationEntries === undefined) {
        return;
      }
      const existingOp = yield* ports.journal.loadOperation(operationId);
      if (Option.isNone(existingOp) || existingOp.value.status === "completed") {
        return;
      }
      const entries = yield* ports.journal.listOperationEntries(operationId);
      if (entries.length === 0 || entries.some((entry) => !isTerminalPhase(entry.phase))) {
        return;
      }
      const outcomes: Array<PortabilityEntryOutcome> = [];
      const errors: Array<PortabilityRedactedError> = [];
      for (const entry of entries) {
        if (entry.outcome === undefined) {
          return;
        }
        const decoded = yield* Effect.try({
          try: () => decodeOutcomeStrict(entry.outcome),
          catch: () => makeError("storage", "Journaled entry outcome failed strict validation."),
        });
        outcomes.push(decoded);
        if (decoded.error !== undefined) {
          errors.push(decoded.error);
        }
      }
      const completedAt = nowIso(yield* Clock.currentTimeMillis);
      const result = yield* Effect.try({
        try: () =>
          decodeCommitResultStrict({
            operationId: existingOp.value.operationId,
            reviewId: existingOp.value.reviewId,
            environmentId: existingOp.value.environmentId,
            replayedFromIdempotency: false,
            committedAt: completedAt,
            outcomes,
            errors,
          }),
        catch: () => makeError("storage", "Reconciled operation result failed strict validation."),
      });
      yield* persistOperation(
        {
          ...existingOp.value,
          status: "completed",
          completedAt,
          result,
        },
        [],
      );
    });

    const reconcileOnStartup: PortabilityImportCommitService["Service"]["reconcileOnStartup"] =
      Effect.fn("PortabilityImportCommitService.reconcileOnStartup")(function* () {
        return yield* reconcileLock.withPermit(
          Effect.gen(function* () {
            const pending = yield* ports.journal.listPendingEntries();
            const nonTerminal = pending.filter((entry) => !isTerminalPhase(entry.phase));
            const results: Array<ReconcileStartupEntryResult> = [];
            const touchedOperations = new Set<PortabilityOperationId>();

            for (const entry of nonTerminal) {
              const lock = getSemaphore(targetLocks, entryLockKey(entry));
              const reconciled = yield* lock.withPermit(reconcilePendingEntry(entry));
              results.push(reconciled);
              touchedOperations.add(entry.operationId);
            }

            for (const operationId of touchedOperations) {
              const opLock = getSemaphore(operationLocks, operationId);
              yield* opLock.withPermit(finalizeOperationIfComplete(operationId));
            }

            let completedCount = 0;
            let rolledBackCount = 0;
            let requiresUserActionCount = 0;
            for (const item of results) {
              if (item.finalPhase === "complete") {
                completedCount += 1;
              } else if (item.outcome.recoveryState === "rolled_back_to_prior") {
                rolledBackCount += 1;
              } else {
                requiresUserActionCount += 1;
              }
            }

            return {
              reconciledCount: results.length,
              completedCount,
              rolledBackCount,
              requiresUserActionCount,
              entries: results,
            } satisfies ReconcileStartupResult;
          }),
        );
      });

    return PortabilityImportCommitService.of({
      commitBatch,
      reconcileOnStartup,
    });
  },
);

export const layer = Layer.effect(
  PortabilityImportCommitService,
  makePortabilityImportCommitService(),
);
