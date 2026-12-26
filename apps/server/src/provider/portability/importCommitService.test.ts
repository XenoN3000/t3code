import { assert, describe, it } from "@effect/vitest";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PortabilityArchiveLocalId,
  PortabilityCommitResult,
  PortabilityEntryOutcome,
  PortabilityError,
  PortabilityOperationId,
  PortabilityReviewId,
  assertNoForbiddenSecretFields,
  decodePortabilityPublicStrict,
  type PortabilityExportedCredential,
  type PortabilitySafeSettings,
} from "@t3tools/contracts/providerPortability";
import * as Cause from "effect/Cause";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";

import {
  PortabilityImportCommitPorts,
  PortabilityImportCommitService,
  layer as importCommitServiceLayer,
  type CleanupStagedBindingInput,
  type DiscardBindingBackupInput,
  type PortabilityCommitEntryJournalRecord,
  type PortabilityCommitOperationRecord,
  type PortabilityImportBindingsPort,
  type PortabilityImportCommitBatchInput,
  type PortabilityImportJournalPort,
  type PortabilityImportSettingsPort,
  type PortabilityPostStageValidateFn,
  type PromoteStagedBindingInput,
  type PublishImportSettingsInput,
  type RollbackBindingInput,
  type StageBindingInput,
} from "./importCommitService.ts";

const decodeResultStrict = decodePortabilityPublicStrict(PortabilityCommitResult);
const decodeOutcomeStrict = decodePortabilityPublicStrict(PortabilityEntryOutcome);
const isPortabilityError = Schema.is(PortabilityError);

const ENV_DEST = EnvironmentId.make("env-dest-1");
const ENV_OTHER = EnvironmentId.make("env-other-2");
const REVIEW_1 = PortabilityReviewId.make("rev-commit-1");
const REVIEW_2 = PortabilityReviewId.make("rev-commit-2");
const DRIVER_CODEX = ProviderDriverKind.make("codex");
const DRIVER_CLAUDE = ProviderDriverKind.make("claudeCode");

const INSTANCE_NEW_1 = ProviderInstanceId.make("codex-imported-1");
const INSTANCE_NEW_2 = ProviderInstanceId.make("claude-imported-2");
const INSTANCE_REPLACE = ProviderInstanceId.make("codex-existing");

const LOCAL_1 = PortabilityArchiveLocalId.make("entry-1");
const LOCAL_2 = PortabilityArchiveLocalId.make("entry-2");
const LOCAL_3 = PortabilityArchiveLocalId.make("entry-3");

const SYNTHETIC_SECRET_1 = "SYNTHETIC_SECRET_MARKER_ALPHA_9911";
const SYNTHETIC_SECRET_2 = "SYNTHETIC_SECRET_MARKER_BETA_4422";

interface PersistedSettingsRecord {
  readonly settings: PortabilitySafeSettings;
  readonly displayName?: string | undefined;
  readonly lastOperationId?: PortabilityOperationId | undefined;
  readonly enabled: boolean;
}

interface PersistedTestState {
  readonly operations: Map<string, PortabilityCommitOperationRecord>;
  readonly entryJournal: Map<string, PortabilityCommitEntryJournalRecord>;
  readonly activeBindings: Map<string, PortabilityExportedCredential>;
  readonly stagedBindings: Map<string, PortabilityExportedCredential>;
  readonly backupBindings: Map<string, PortabilityExportedCredential>;
  readonly settings: Map<string, PersistedSettingsRecord>;
  readonly callCounts: {
    stage: number;
    promote: number;
    rollback: number;
    cleanupStaged: number;
    discardBackup: number;
    publishSettings: number;
    validate: number;
  };
  readonly eventLog: Array<string>;
}

function bindingKey(driver: ProviderDriverKind, instanceId: ProviderInstanceId): string {
  return `${driver}:${instanceId}`;
}

function journalKey(
  operationId: PortabilityOperationId,
  archiveLocalId: PortabilityArchiveLocalId,
): string {
  return `${operationId}::${archiveLocalId}`;
}

function createPersistedState(): PersistedTestState {
  return {
    operations: new Map(),
    entryJournal: new Map(),
    activeBindings: new Map(),
    stagedBindings: new Map(),
    backupBindings: new Map(),
    settings: new Map(),
    callCounts: {
      stage: 0,
      promote: 0,
      rollback: 0,
      cleanupStaged: 0,
      discardBackup: 0,
      publishSettings: 0,
      validate: 0,
    },
    eventLog: [],
  };
}

interface PortHooks {
  readonly onStage?:
    | ((input: StageBindingInput) => Effect.Effect<void, PortabilityError>)
    | undefined;
  readonly onPromote?:
    | ((input: PromoteStagedBindingInput) => Effect.Effect<void, PortabilityError>)
    | undefined;
  readonly onRollback?:
    | ((input: RollbackBindingInput) => Effect.Effect<void, PortabilityError>)
    | undefined;
  readonly onCleanupStaged?:
    | ((input: CleanupStagedBindingInput) => Effect.Effect<void, PortabilityError>)
    | undefined;
  readonly onDiscardBackup?:
    | ((input: DiscardBindingBackupInput) => Effect.Effect<void, PortabilityError>)
    | undefined;
  readonly onPublishSettings?:
    | ((input: PublishImportSettingsInput) => Effect.Effect<void, PortabilityError>)
    | undefined;
  readonly onSaveEntryJournal?:
    | ((record: PortabilityCommitEntryJournalRecord) => Effect.Effect<void, PortabilityError>)
    | undefined;
  readonly validate?: PortabilityPostStageValidateFn | undefined;
}

function makeServiceLayer(state: PersistedTestState, hooks?: PortHooks) {
  const journal: PortabilityImportJournalPort = {
    loadOperation: (operationId) =>
      Effect.succeed(Option.fromUndefinedOr(state.operations.get(operationId))),
    saveOperation: (record) =>
      Effect.sync(() => {
        assertNoForbiddenSecretFields(record);
        state.operations.set(record.operationId, record);
      }),
    saveEntryJournal: (record) =>
      Effect.gen(function* () {
        assertNoForbiddenSecretFields(record);
        if (hooks?.onSaveEntryJournal) {
          yield* hooks.onSaveEntryJournal(record);
        }
        state.entryJournal.set(journalKey(record.operationId, record.archiveLocalId), record);
      }),
    listPendingEntries: () =>
      Effect.sync(() =>
        [...state.entryJournal.values()].filter(
          (entry) => entry.phase !== "complete" && entry.phase !== "failed",
        ),
      ),
    listOperationEntries: (operationId) =>
      Effect.sync(() =>
        [...state.entryJournal.values()].filter((entry) => entry.operationId === operationId),
      ),
  };

  const bindings: PortabilityImportBindingsPort = {
    stageCredential: (input) =>
      Effect.gen(function* () {
        state.callCounts.stage += 1;
        state.eventLog.push(`stage:${input.archiveLocalId}:${input.targetInstanceId}`);
        if (hooks?.onStage) {
          yield* hooks.onStage(input);
        }
        state.stagedBindings.set(input.stagingId, input.credential);
      }),
    promoteStagedBinding: (input) =>
      Effect.gen(function* () {
        state.callCounts.promote += 1;
        state.eventLog.push(`promote:${input.archiveLocalId}:${input.targetInstanceId}`);
        const key = bindingKey(input.driver, input.targetInstanceId);
        const previous = state.activeBindings.get(key);
        const staged = state.stagedBindings.get(input.stagingId);
        if (staged === undefined) {
          return yield* new PortabilityError({
            reason: "storage",
            message: "Missing staged credential during promotion.",
            retryable: false,
          });
        }
        if (previous !== undefined) {
          state.backupBindings.set(input.backupId, previous);
        }
        state.activeBindings.set(key, staged);
        if (hooks?.onPromote) {
          yield* hooks.onPromote(input);
        }
        return {
          backupId: input.backupId,
          hadPreviousBinding: previous !== undefined,
        };
      }),
    rollbackBinding: (input) =>
      Effect.gen(function* () {
        state.callCounts.rollback += 1;
        state.eventLog.push(`rollback:${input.archiveLocalId}:${input.targetInstanceId}`);
        if (hooks?.onRollback) {
          yield* hooks.onRollback(input);
        }
        const key = bindingKey(input.driver, input.targetInstanceId);
        const backup =
          input.backupId !== undefined ? state.backupBindings.get(input.backupId) : undefined;
        if (backup !== undefined) {
          state.activeBindings.set(key, backup);
        } else if (input.resolution === "import_as_new") {
          state.activeBindings.delete(key);
        } else if (input.hadPreviousBinding === false) {
          state.activeBindings.delete(key);
        }
        if (input.backupId !== undefined) {
          state.backupBindings.delete(input.backupId);
        }
        if (input.stagingId !== undefined) {
          state.stagedBindings.delete(input.stagingId);
        }
      }),
    cleanupStagedBinding: (input) =>
      Effect.gen(function* () {
        state.callCounts.cleanupStaged += 1;
        state.eventLog.push(`cleanupStaged:${input.targetInstanceId}`);
        if (hooks?.onCleanupStaged) {
          yield* hooks.onCleanupStaged(input);
        }
        state.stagedBindings.delete(input.stagingId);
      }),
    discardBackup: (input) =>
      Effect.gen(function* () {
        state.callCounts.discardBackup += 1;
        state.eventLog.push(`discardBackup:${input.targetInstanceId}`);
        if (hooks?.onDiscardBackup) {
          yield* hooks.onDiscardBackup(input);
        }
        state.backupBindings.delete(input.backupId);
      }),
  };

  const settings: PortabilityImportSettingsPort = {
    publishEntry: (input) =>
      Effect.gen(function* () {
        state.callCounts.publishSettings += 1;
        state.eventLog.push(`publish:${input.archiveLocalId}:${input.targetInstanceId}`);
        if (hooks?.onPublishSettings) {
          yield* hooks.onPublishSettings(input);
        }
        state.settings.set(bindingKey(input.driver, input.targetInstanceId), {
          settings: input.settings,
          displayName: input.displayName,
          lastOperationId: input.operationId,
          enabled: input.allowDisabledConfigOnly ? false : input.settings.enabled,
        });
      }),
    readEntryState: (input) =>
      Effect.sync(() => {
        const current = state.settings.get(bindingKey(input.driver, input.targetInstanceId));
        if (current === undefined) {
          return { exists: false };
        }
        return {
          exists: true,
          lastOperationId: current.lastOperationId,
          enabled: current.enabled,
        };
      }),
  };

  const validate: PortabilityPostStageValidateFn | undefined = hooks?.validate
    ? (input) =>
        Effect.gen(function* () {
          state.callCounts.validate += 1;
          state.eventLog.push(`validate:${input.archiveLocalId}:${input.targetInstanceId}`);
          return yield* hooks.validate!(input);
        })
    : undefined;

  return importCommitServiceLayer.pipe(
    Layer.provide(
      Layer.succeed(PortabilityImportCommitPorts, {
        journal,
        bindings,
        settings,
        ...(validate !== undefined ? { validate } : {}),
      }),
    ),
  );
}

function makeSecretCredential(secretValue: string): PortabilityExportedCredential {
  return {
    kind: "reusable_secret",
    fields: { apiKey: secretValue },
  };
}

function makeSafeSettings(displayName: string, defaultModel = "gpt-5"): PortabilitySafeSettings {
  return {
    displayName,
    enabled: true,
    defaultModel,
  };
}

describe("PortabilityImportCommitService", () => {
  it.effect(
    "commits valid entries while rolling back failed validation entries cleanly in a mixed batch",
    () =>
      Effect.gen(function* () {
        const state = createPersistedState();
        const priorCredential = makeSecretCredential("PRIOR_SECRET_UNCHANGED");
        const priorSettings = makeSafeSettings("Existing Codex", "gpt-4.1");
        state.activeBindings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), priorCredential);
        state.settings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), {
          settings: priorSettings,
          displayName: "Existing Codex",
          enabled: true,
        });

        const layer = makeServiceLayer(state, {
          validate: (input) =>
            input.archiveLocalId === LOCAL_1
              ? Effect.succeed({ status: "valid" })
              : Effect.succeed({
                  status: "invalid",
                  reasons: [
                    {
                      code: "credential_unverified",
                      message: `Invalid token ${SYNTHETIC_SECRET_2}`,
                      severity: "blocking",
                    },
                  ],
                }),
        });

        const batch: PortabilityImportCommitBatchInput = {
          operationId: PortabilityOperationId.make("op-mixed-1"),
          reviewId: REVIEW_1,
          environmentId: ENV_DEST,
          entries: [
            {
              archiveLocalId: LOCAL_1,
              driver: DRIVER_CODEX,
              resolution: "import_as_new",
              targetInstanceId: INSTANCE_NEW_1,
              displayName: "Imported Codex",
              settings: makeSafeSettings("Imported Codex"),
              credential: makeSecretCredential(SYNTHETIC_SECRET_1),
            },
            {
              archiveLocalId: LOCAL_2,
              driver: DRIVER_CODEX,
              resolution: "replace",
              targetInstanceId: INSTANCE_REPLACE,
              displayName: "Replaced Codex",
              settings: makeSafeSettings("Replaced Codex", "o3"),
              credential: makeSecretCredential(SYNTHETIC_SECRET_2),
            },
            {
              archiveLocalId: LOCAL_3,
              driver: DRIVER_CLAUDE,
              resolution: "skip",
              displayName: "Skipped Claude",
              settings: makeSafeSettings("Skipped Claude"),
            },
          ],
        };

        const result = yield* Effect.gen(function* () {
          const service = yield* PortabilityImportCommitService;
          return yield* service.commitBatch(batch);
        }).pipe(Effect.provide(layer));

        const strictResult = decodeResultStrict(result);
        assert.strictEqual(strictResult.replayedFromIdempotency, false);
        assert.strictEqual(strictResult.outcomes.length, 3);

        const [outcome1, outcome2, outcome3] = strictResult.outcomes;
        assert.isDefined(outcome1);
        assert.isDefined(outcome2);
        assert.isDefined(outcome3);

        assert.strictEqual(outcome1.status, "imported");
        assert.strictEqual(outcome1.committedInstanceId, INSTANCE_NEW_1);
        assert.strictEqual(outcome1.verificationStatus, "verified");
        assert.strictEqual(outcome1.recoveryState, "complete");

        assert.strictEqual(outcome2.status, "failed");
        assert.strictEqual(outcome2.recoveryState, "rolled_back_to_prior");
        assert.strictEqual(outcome2.verificationStatus, "unverified");
        assert.isDefined(outcome2.error);

        assert.strictEqual(outcome3.status, "skipped");
        assert.strictEqual(outcome3.recoveryState, "complete");

        // Entry 1 committed cleanly and cleaned up staging/backup.
        assert.deepStrictEqual(
          state.activeBindings.get(bindingKey(DRIVER_CODEX, INSTANCE_NEW_1)),
          makeSecretCredential(SYNTHETIC_SECRET_1),
        );
        assert.strictEqual(
          state.settings.get(bindingKey(DRIVER_CODEX, INSTANCE_NEW_1))?.displayName,
          "Imported Codex",
        );

        // Entry 2 left existing binding and settings untouched and cleaned up staged artifact.
        assert.deepStrictEqual(
          state.activeBindings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE)),
          priorCredential,
        );
        assert.deepStrictEqual(
          state.settings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE))?.settings,
          priorSettings,
        );
        assert.strictEqual(state.stagedBindings.size, 0);
        assert.strictEqual(state.backupBindings.size, 0);

        // Journal and result never leak secret markers.
        const serializedResult = JSON.stringify(strictResult);
        const serializedJournal = JSON.stringify([...state.entryJournal.values()]);
        assert.isFalse(serializedResult.includes(SYNTHETIC_SECRET_1));
        assert.isFalse(serializedResult.includes(SYNTHETIC_SECRET_2));
        assert.isFalse(serializedJournal.includes(SYNTHETIC_SECRET_1));
        assert.isFalse(serializedJournal.includes(SYNTHETIC_SECRET_2));
      }),
  );

  it.effect(
    "rolls back cleanly on failures injected during staging, before promotion, during promotion, and during settings publish",
    () =>
      Effect.gen(function* () {
        const scenarios = ["stage", "validate_throw", "promote_after_swap", "publish"] as const;

        for (const phaseFailure of scenarios) {
          const state = createPersistedState();
          const priorCredential = makeSecretCredential("PRIOR_REPLACE_CRED");
          const priorSettings = makeSafeSettings("Prior Replace", "gpt-4.1");
          state.activeBindings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), priorCredential);
          state.settings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), {
            settings: priorSettings,
            displayName: "Prior Replace",
            enabled: true,
          });

          const layer = makeServiceLayer(state, {
            onStage:
              phaseFailure === "stage"
                ? () =>
                    Effect.fail(
                      new PortabilityError({
                        reason: "storage",
                        message: `Stage failed with ${SYNTHETIC_SECRET_1}`,
                        retryable: false,
                      }),
                    )
                : undefined,
            validate:
              phaseFailure === "validate_throw"
                ? () => Effect.die(new Error(`Validation defect ${SYNTHETIC_SECRET_1}`))
                : () => Effect.succeed({ status: "valid" }),
            onPromote:
              phaseFailure === "promote_after_swap"
                ? () =>
                    Effect.fail(
                      new PortabilityError({
                        reason: "storage",
                        message: `Promote crashed after swap ${SYNTHETIC_SECRET_1}`,
                        retryable: true,
                      }),
                    )
                : undefined,
            onPublishSettings:
              phaseFailure === "publish"
                ? () =>
                    Effect.fail(
                      new PortabilityError({
                        reason: "storage",
                        message: `Publish failed with Bearer tok-999 and ${SYNTHETIC_SECRET_1}`,
                        retryable: true,
                      }),
                    )
                : undefined,
          });

          const result = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.commitBatch({
              operationId: PortabilityOperationId.make(`op-fail-${phaseFailure}`),
              reviewId: REVIEW_1,
              environmentId: ENV_DEST,
              entries: [
                {
                  archiveLocalId: LOCAL_1,
                  driver: DRIVER_CODEX,
                  resolution: "replace",
                  targetInstanceId: INSTANCE_REPLACE,
                  displayName: "New Name",
                  settings: makeSafeSettings("New Name", "o3"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_1),
                },
                {
                  archiveLocalId: LOCAL_2,
                  driver: DRIVER_CLAUDE,
                  resolution: "import_as_new",
                  targetInstanceId: INSTANCE_NEW_2,
                  displayName: "New Claude",
                  settings: makeSafeSettings("New Claude", "claude-sonnet"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_2),
                },
              ],
            });
          }).pipe(Effect.provide(layer));

          const strictResult = decodeResultStrict(result);
          for (const outcome of strictResult.outcomes) {
            decodeOutcomeStrict(outcome);
            assert.strictEqual(outcome.status, "failed");
            assert.strictEqual(outcome.recoveryState, "rolled_back_to_prior");
          }

          // Exact prior binding and settings remain intact for replace; no active binding left for import_as_new.
          assert.deepStrictEqual(
            state.activeBindings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE)),
            priorCredential,
          );
          assert.deepStrictEqual(
            state.settings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE))?.settings,
            priorSettings,
          );
          assert.isUndefined(state.activeBindings.get(bindingKey(DRIVER_CLAUDE, INSTANCE_NEW_2)));
          assert.isUndefined(state.settings.get(bindingKey(DRIVER_CLAUDE, INSTANCE_NEW_2)));
          assert.strictEqual(state.stagedBindings.size, 0);
          assert.strictEqual(state.backupBindings.size, 0);

          const serialized = JSON.stringify(strictResult);
          assert.isFalse(serialized.includes(SYNTHETIC_SECRET_1));
          assert.isFalse(serialized.includes(SYNTHETIC_SECRET_2));
          assert.isFalse(serialized.includes("tok-999"));
        }
      }),
  );

  it.effect(
    "marks requires_user_action when binding rollback fails after settings publish failure",
    () =>
      Effect.gen(function* () {
        const state = createPersistedState();
        const priorCredential = makeSecretCredential("PRIOR_CRED");
        state.activeBindings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), priorCredential);
        state.settings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), {
          settings: makeSafeSettings("Prior"),
          displayName: "Prior",
          enabled: true,
        });

        const layer = makeServiceLayer(state, {
          onPublishSettings: () =>
            Effect.fail(
              new PortabilityError({
                reason: "storage",
                message: "Settings disk full",
                retryable: false,
              }),
            ),
          onRollback: () =>
            Effect.fail(
              new PortabilityError({
                reason: "storage",
                message: "Keychain locked during rollback",
                retryable: false,
              }),
            ),
        });

        const result = yield* Effect.gen(function* () {
          const service = yield* PortabilityImportCommitService;
          return yield* service.commitBatch({
            operationId: PortabilityOperationId.make("op-rollback-fail"),
            reviewId: REVIEW_1,
            environmentId: ENV_DEST,
            entries: [
              {
                archiveLocalId: LOCAL_1,
                driver: DRIVER_CODEX,
                resolution: "replace",
                targetInstanceId: INSTANCE_REPLACE,
                settings: makeSafeSettings("New"),
                credential: makeSecretCredential(SYNTHETIC_SECRET_1),
              },
            ],
          });
        }).pipe(Effect.provide(layer));

        const strict = decodeResultStrict(result);
        assert.strictEqual(strict.outcomes[0]?.status, "failed");
        assert.strictEqual(strict.outcomes[0]?.recoveryState, "requires_user_action");
      }),
  );

  it.effect(
    "recovers deterministically across simulated crash and restart in staging, credential_promoted (before/after publish), and settings_published without corrupting completed siblings",
    () =>
      Effect.gen(function* () {
        // 1. Crash during staging (interrupted inside stageCredential after writing staged binding).
        {
          const state = createPersistedState();
          const priorCredential = makeSecretCredential("PRIOR_STAGE_CRASH");
          const priorSettings = makeSafeSettings("Existing");
          state.activeBindings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), priorCredential);
          state.settings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), {
            settings: priorSettings,
            displayName: "Existing",
            enabled: true,
          });

          const crashReached = yield* Deferred.make<void>();
          const hangForever = yield* Deferred.make<void>();

          const crashLayer = makeServiceLayer(state, {
            onStage: (input) =>
              Effect.gen(function* () {
                state.stagedBindings.set(input.stagingId, input.credential);
                yield* Deferred.succeed(crashReached, undefined);
                yield* Deferred.await(hangForever);
              }),
          });

          const fiber = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.commitBatch({
              operationId: PortabilityOperationId.make("op-crash-staging"),
              reviewId: REVIEW_1,
              environmentId: ENV_DEST,
              entries: [
                {
                  archiveLocalId: LOCAL_1,
                  driver: DRIVER_CODEX,
                  resolution: "replace",
                  targetInstanceId: INSTANCE_REPLACE,
                  settings: makeSafeSettings("Should Not Publish"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_1),
                },
              ],
            });
          }).pipe(Effect.provide(crashLayer), Effect.forkChild);

          yield* Deferred.await(crashReached);
          yield* Fiber.interrupt(fiber);

          assert.strictEqual(state.stagedBindings.size, 1);

          // Restart with a fresh service instance over the same persisted state.
          const recovered = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.reconcileOnStartup();
          }).pipe(Effect.provide(makeServiceLayer(state)));

          assert.strictEqual(recovered.reconciledCount, 1);
          assert.strictEqual(recovered.rolledBackCount, 1);
          assert.strictEqual(recovered.entries[0]?.previousPhase, "staging");
          assert.strictEqual(recovered.entries[0]?.finalPhase, "failed");
          assert.strictEqual(recovered.entries[0]?.outcome.recoveryState, "rolled_back_to_prior");
          decodeOutcomeStrict(recovered.entries[0]!.outcome);
          assert.strictEqual(state.stagedBindings.size, 0);
          assert.deepStrictEqual(
            state.activeBindings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE)),
            priorCredential,
          );
          assert.deepStrictEqual(
            state.settings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE))?.settings,
            priorSettings,
          );
        }

        // 1b. Crash in staged (after staging, during credential promotion).
        {
          const state = createPersistedState();
          const priorCredential = makeSecretCredential("PRIOR_STAGED_CRASH");
          state.activeBindings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), priorCredential);
          state.settings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), {
            settings: makeSafeSettings("Existing Staged"),
            displayName: "Existing Staged",
            enabled: true,
          });

          const crashReached = yield* Deferred.make<void>();
          const hangForever = yield* Deferred.make<void>();

          const crashLayer = makeServiceLayer(state, {
            onPromote: () =>
              Effect.gen(function* () {
                yield* Deferred.succeed(crashReached, undefined);
                yield* Deferred.await(hangForever);
              }),
          });

          const fiber = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.commitBatch({
              operationId: PortabilityOperationId.make("op-crash-staged"),
              reviewId: REVIEW_1,
              environmentId: ENV_DEST,
              entries: [
                {
                  archiveLocalId: LOCAL_1,
                  driver: DRIVER_CODEX,
                  resolution: "replace",
                  targetInstanceId: INSTANCE_REPLACE,
                  settings: makeSafeSettings("Should Not Promote"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_1),
                },
              ],
            });
          }).pipe(Effect.provide(crashLayer), Effect.forkChild);

          yield* Deferred.await(crashReached);
          yield* Fiber.interrupt(fiber);

          const recovered = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.reconcileOnStartup();
          }).pipe(Effect.provide(makeServiceLayer(state)));

          assert.strictEqual(recovered.reconciledCount, 1);
          assert.strictEqual(recovered.rolledBackCount, 1);
          assert.strictEqual(recovered.entries[0]?.previousPhase, "staged");
          assert.strictEqual(recovered.entries[0]?.finalPhase, "failed");
          assert.strictEqual(recovered.entries[0]?.outcome.recoveryState, "rolled_back_to_prior");
          assert.strictEqual(state.stagedBindings.size, 0);
          assert.strictEqual(state.backupBindings.size, 0);
          assert.deepStrictEqual(
            state.activeBindings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE)),
            priorCredential,
          );
        }

        // 2. Crash in credential_promoted BEFORE settings publish, with a completed sibling in the same batch.
        {
          const state = createPersistedState();
          const priorCredential = makeSecretCredential("PRIOR_PROMOTED_CRASH");
          const priorSettings = makeSafeSettings("Existing Before Promoted Crash");
          state.activeBindings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), priorCredential);
          state.settings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), {
            settings: priorSettings,
            displayName: "Existing Before Promoted Crash",
            enabled: true,
          });

          const crashReached = yield* Deferred.make<void>();
          const hangForever = yield* Deferred.make<void>();

          const crashLayer = makeServiceLayer(state, {
            onPublishSettings: (input) =>
              input.archiveLocalId === LOCAL_2
                ? Effect.gen(function* () {
                    yield* Deferred.succeed(crashReached, undefined);
                    yield* Deferred.await(hangForever);
                  })
                : Effect.void,
          });

          const fiber = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.commitBatch({
              operationId: PortabilityOperationId.make("op-crash-promoted"),
              reviewId: REVIEW_1,
              environmentId: ENV_DEST,
              entries: [
                {
                  archiveLocalId: LOCAL_1,
                  driver: DRIVER_CLAUDE,
                  resolution: "import_as_new",
                  targetInstanceId: INSTANCE_NEW_2,
                  displayName: "Completed Sibling",
                  settings: makeSafeSettings("Completed Sibling"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_1),
                },
                {
                  archiveLocalId: LOCAL_2,
                  driver: DRIVER_CODEX,
                  resolution: "replace",
                  targetInstanceId: INSTANCE_REPLACE,
                  displayName: "Interrupted Replace",
                  settings: makeSafeSettings("Interrupted Replace"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_2),
                },
              ],
            });
          }).pipe(Effect.provide(crashLayer), Effect.forkChild);

          yield* Deferred.await(crashReached);
          yield* Fiber.interrupt(fiber);

          // Entry 1 already completed; Entry 2 had promoted its credential and retained backup.
          assert.strictEqual(
            state.entryJournal.get(
              journalKey(PortabilityOperationId.make("op-crash-promoted"), LOCAL_1),
            )?.phase,
            "complete",
          );
          assert.strictEqual(
            state.entryJournal.get(
              journalKey(PortabilityOperationId.make("op-crash-promoted"), LOCAL_2),
            )?.phase,
            "credential_promoted",
          );

          const recovered = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.reconcileOnStartup();
          }).pipe(Effect.provide(makeServiceLayer(state)));

          assert.strictEqual(recovered.reconciledCount, 1);
          assert.strictEqual(recovered.rolledBackCount, 1);
          assert.strictEqual(recovered.entries[0]?.archiveLocalId, LOCAL_2);
          assert.strictEqual(recovered.entries[0]?.previousPhase, "credential_promoted");
          assert.strictEqual(recovered.entries[0]?.finalPhase, "failed");
          assert.strictEqual(recovered.entries[0]?.outcome.recoveryState, "rolled_back_to_prior");

          // Entry 1 stays completely intact!
          assert.deepStrictEqual(
            state.activeBindings.get(bindingKey(DRIVER_CLAUDE, INSTANCE_NEW_2)),
            makeSecretCredential(SYNTHETIC_SECRET_1),
          );
          assert.strictEqual(
            state.settings.get(bindingKey(DRIVER_CLAUDE, INSTANCE_NEW_2))?.displayName,
            "Completed Sibling",
          );
          assert.strictEqual(
            state.entryJournal.get(
              journalKey(PortabilityOperationId.make("op-crash-promoted"), LOCAL_1),
            )?.phase,
            "complete",
          );

          // Entry 2 rolled back to exact previous binding and settings!
          assert.deepStrictEqual(
            state.activeBindings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE)),
            priorCredential,
          );
          assert.deepStrictEqual(
            state.settings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE))?.settings,
            priorSettings,
          );
          assert.strictEqual(state.stagedBindings.size, 0);
          assert.strictEqual(state.backupBindings.size, 0);

          // Idempotent retry after startup reconciliation replays the reconciled batch with zero extra mutations.
          const beforeReplayCounts = { ...state.callCounts };
          const replayed = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.commitBatch({
              operationId: PortabilityOperationId.make("op-crash-promoted"),
              reviewId: REVIEW_1,
              environmentId: ENV_DEST,
              entries: [
                {
                  archiveLocalId: LOCAL_1,
                  driver: DRIVER_CLAUDE,
                  resolution: "import_as_new",
                  targetInstanceId: INSTANCE_NEW_2,
                  displayName: "Completed Sibling",
                  settings: makeSafeSettings("Completed Sibling"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_1),
                },
                {
                  archiveLocalId: LOCAL_2,
                  driver: DRIVER_CODEX,
                  resolution: "replace",
                  targetInstanceId: INSTANCE_REPLACE,
                  displayName: "Interrupted Replace",
                  settings: makeSafeSettings("Interrupted Replace"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_2),
                },
              ],
            });
          }).pipe(Effect.provide(makeServiceLayer(state)));

          assert.isTrue(replayed.replayedFromIdempotency);
          assert.strictEqual(replayed.outcomes[0]?.status, "imported");
          assert.strictEqual(replayed.outcomes[1]?.status, "failed");
          assert.deepStrictEqual(state.callCounts, beforeReplayCounts);
        }

        // 3. Crash in credential_promoted AFTER settings.publishEntry persisted settings (before settings_published journal).
        {
          const state = createPersistedState();
          const priorCredential = makeSecretCredential("PRIOR_AFTER_SETTINGS_WRITE");
          state.activeBindings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), priorCredential);
          state.settings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), {
            settings: makeSafeSettings("Old"),
            displayName: "Old",
            enabled: true,
          });

          const crashReached = yield* Deferred.make<void>();
          const hangForever = yield* Deferred.make<void>();

          const crashLayer = makeServiceLayer(state, {
            onSaveEntryJournal: (record) =>
              record.phase === "settings_published"
                ? Effect.gen(function* () {
                    yield* Deferred.succeed(crashReached, undefined);
                    yield* Deferred.await(hangForever);
                  })
                : Effect.void,
          });

          const fiber = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.commitBatch({
              operationId: PortabilityOperationId.make("op-crash-after-publish"),
              reviewId: REVIEW_1,
              environmentId: ENV_DEST,
              entries: [
                {
                  archiveLocalId: LOCAL_1,
                  driver: DRIVER_CODEX,
                  resolution: "replace",
                  targetInstanceId: INSTANCE_REPLACE,
                  displayName: "New Complete",
                  settings: makeSafeSettings("New Complete", "o3"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_1),
                },
              ],
            });
          }).pipe(Effect.provide(crashLayer), Effect.forkChild);

          yield* Deferred.await(crashReached);
          yield* Fiber.interrupt(fiber);

          const recovered = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.reconcileOnStartup();
          }).pipe(Effect.provide(makeServiceLayer(state)));

          assert.strictEqual(recovered.reconciledCount, 1);
          assert.strictEqual(recovered.completedCount, 1);
          assert.strictEqual(recovered.entries[0]?.previousPhase, "credential_promoted");
          assert.strictEqual(recovered.entries[0]?.finalPhase, "complete");
          assert.strictEqual(recovered.entries[0]?.outcome.status, "replaced");
          assert.strictEqual(recovered.entries[0]?.outcome.recoveryState, "complete");

          assert.deepStrictEqual(
            state.activeBindings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE)),
            makeSecretCredential(SYNTHETIC_SECRET_1),
          );
          assert.strictEqual(
            state.settings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE))?.displayName,
            "New Complete",
          );
          assert.strictEqual(state.stagedBindings.size, 0);
          assert.strictEqual(state.backupBindings.size, 0);
        }

        // 4. Crash in settings_published (before discardBackup / complete).
        {
          const state = createPersistedState();
          const crashReached = yield* Deferred.make<void>();
          const hangForever = yield* Deferred.make<void>();

          const crashLayer = makeServiceLayer(state, {
            onDiscardBackup: () =>
              Effect.gen(function* () {
                yield* Deferred.succeed(crashReached, undefined);
                yield* Deferred.await(hangForever);
              }),
          });

          const fiber = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.commitBatch({
              operationId: PortabilityOperationId.make("op-crash-settings-published"),
              reviewId: REVIEW_1,
              environmentId: ENV_DEST,
              entries: [
                {
                  archiveLocalId: LOCAL_1,
                  driver: DRIVER_CODEX,
                  resolution: "import_as_new",
                  targetInstanceId: INSTANCE_NEW_1,
                  displayName: "Almost Done",
                  settings: makeSafeSettings("Almost Done"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_1),
                },
              ],
            });
          }).pipe(Effect.provide(crashLayer), Effect.forkChild);

          yield* Deferred.await(crashReached);
          yield* Fiber.interrupt(fiber);

          const recovered = yield* Effect.gen(function* () {
            const service = yield* PortabilityImportCommitService;
            return yield* service.reconcileOnStartup();
          }).pipe(Effect.provide(makeServiceLayer(state)));

          assert.strictEqual(recovered.reconciledCount, 1);
          assert.strictEqual(recovered.completedCount, 1);
          assert.strictEqual(recovered.entries[0]?.previousPhase, "settings_published");
          assert.strictEqual(recovered.entries[0]?.finalPhase, "complete");
          assert.strictEqual(recovered.entries[0]?.outcome.status, "imported");
          assert.strictEqual(recovered.entries[0]?.outcome.recoveryState, "complete");
          assert.strictEqual(state.stagedBindings.size, 0);
          assert.strictEqual(state.backupBindings.size, 0);
        }
      }),
  );

  it.effect(
    "idempotent retry of the same operationId replays recorded outcome with zero duplicate mutations and rejects mismatched bindings",
    () =>
      Effect.gen(function* () {
        const state = createPersistedState();
        const layer = makeServiceLayer(state, {
          validate: () => Effect.succeed({ status: "valid" }),
        });

        const batch: PortabilityImportCommitBatchInput = {
          operationId: PortabilityOperationId.make("op-idempotent-1"),
          reviewId: REVIEW_1,
          environmentId: ENV_DEST,
          entries: [
            {
              archiveLocalId: LOCAL_1,
              driver: DRIVER_CODEX,
              resolution: "import_as_new",
              targetInstanceId: INSTANCE_NEW_1,
              displayName: "Codex Account",
              settings: makeSafeSettings("Codex Account"),
              credential: makeSecretCredential(SYNTHETIC_SECRET_1),
            },
          ],
        };

        const first = yield* Effect.gen(function* () {
          const service = yield* PortabilityImportCommitService;
          return yield* service.commitBatch(batch);
        }).pipe(Effect.provide(layer));

        assert.isFalse(first.replayedFromIdempotency);
        assert.strictEqual(state.callCounts.stage, 1);
        assert.strictEqual(state.callCounts.promote, 1);
        assert.strictEqual(state.callCounts.publishSettings, 1);
        assert.strictEqual(state.callCounts.validate, 1);

        const second = yield* Effect.gen(function* () {
          const service = yield* PortabilityImportCommitService;
          return yield* service.commitBatch(batch);
        }).pipe(Effect.provide(layer));

        const strictSecond = decodeResultStrict(second);
        assert.isTrue(strictSecond.replayedFromIdempotency);
        assert.deepStrictEqual(strictSecond.outcomes, first.outcomes);
        assert.strictEqual(state.callCounts.stage, 1);
        assert.strictEqual(state.callCounts.promote, 1);
        assert.strictEqual(state.callCounts.publishSettings, 1);
        assert.strictEqual(state.callCounts.validate, 1);

        // Reusing the same operationId for a different review or environment fails cleanly.
        const mismatchExit = yield* Effect.gen(function* () {
          const service = yield* PortabilityImportCommitService;
          return yield* Effect.exit(
            service.commitBatch({
              ...batch,
              reviewId: REVIEW_2,
              environmentId: ENV_OTHER,
            }),
          );
        }).pipe(Effect.provide(layer));

        assert.isTrue(Exit.isFailure(mismatchExit));
        if (Exit.isFailure(mismatchExit)) {
          const err = Cause.squash(mismatchExit.cause);
          assert.isTrue(isPortabilityError(err));
          if (isPortabilityError(err)) {
            assert.strictEqual(err.reason, "stale_review");
          }
        }
      }),
  );

  it.effect(
    "unrelated entries are not blocked by a slow sibling while same-target entries serialize cleanly",
    () =>
      Effect.gen(function* () {
        const state = createPersistedState();
        const entry1Gate = yield* Deferred.make<void>();
        const entry1Started = yield* Deferred.make<void>();
        const entry2Completed = yield* Deferred.make<void>();

        const layer = makeServiceLayer(state, {
          onPublishSettings: (input) =>
            Effect.gen(function* () {
              if (input.archiveLocalId === LOCAL_1) {
                yield* Deferred.succeed(entry1Started, undefined);
                yield* Deferred.await(entry1Gate);
              }
            }),
          onSaveEntryJournal: (record) =>
            record.archiveLocalId === LOCAL_2 && record.phase === "complete"
              ? Deferred.succeed(entry2Completed, undefined).pipe(Effect.asVoid)
              : Effect.void,
        });

        const fiber = yield* Effect.gen(function* () {
          const service = yield* PortabilityImportCommitService;
          return yield* service.commitBatch({
            operationId: PortabilityOperationId.make("op-concurrent-1"),
            reviewId: REVIEW_1,
            environmentId: ENV_DEST,
            entries: [
              {
                archiveLocalId: LOCAL_1,
                driver: DRIVER_CODEX,
                resolution: "import_as_new",
                targetInstanceId: INSTANCE_NEW_1,
                displayName: "Slow Entry",
                settings: makeSafeSettings("Slow Entry"),
                credential: makeSecretCredential(SYNTHETIC_SECRET_1),
              },
              {
                archiveLocalId: LOCAL_2,
                driver: DRIVER_CLAUDE,
                resolution: "import_as_new",
                targetInstanceId: INSTANCE_NEW_2,
                displayName: "Fast Sibling",
                settings: makeSafeSettings("Fast Sibling"),
                credential: makeSecretCredential(SYNTHETIC_SECRET_2),
              },
            ],
          });
        }).pipe(Effect.provide(layer), Effect.forkChild);

        // Wait until entry 1 is blocked inside publish AND entry 2 completes independently before entry 1 unblocks!
        yield* Deferred.await(entry1Started);
        yield* Deferred.await(entry2Completed);
        assert.strictEqual(
          state.settings.get(bindingKey(DRIVER_CLAUDE, INSTANCE_NEW_2))?.displayName,
          "Fast Sibling",
        );

        yield* Deferred.succeed(entry1Gate, undefined);
        const result = yield* Fiber.join(fiber);
        assert.strictEqual(result.outcomes.length, 2);
        assert.strictEqual(result.outcomes[0]?.status, "imported");
        assert.strictEqual(result.outcomes[1]?.status, "imported");

        // Same-target operations in concurrent batches serialize without interleaving.
        const serializedState = createPersistedState();
        const op1Gate = yield* Deferred.make<void>();
        const op1Inside = yield* Deferred.make<void>();
        const serializedLayer = makeServiceLayer(serializedState, {
          onStage: (input) =>
            input.operationId === PortabilityOperationId.make("op-serial-1")
              ? Effect.gen(function* () {
                  yield* Deferred.succeed(op1Inside, undefined);
                  yield* Deferred.await(op1Gate);
                })
              : Effect.void,
        });

        const { res1, res2 } = yield* Effect.gen(function* () {
          const service = yield* PortabilityImportCommitService;
          const f1 = yield* service
            .commitBatch({
              operationId: PortabilityOperationId.make("op-serial-1"),
              reviewId: REVIEW_1,
              environmentId: ENV_DEST,
              entries: [
                {
                  archiveLocalId: LOCAL_1,
                  driver: DRIVER_CODEX,
                  resolution: "replace",
                  targetInstanceId: INSTANCE_REPLACE,
                  displayName: "First Update",
                  settings: makeSafeSettings("First Update"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_1),
                },
              ],
            })
            .pipe(Effect.forkChild);

          yield* Deferred.await(op1Inside);

          const f2 = yield* service
            .commitBatch({
              operationId: PortabilityOperationId.make("op-serial-2"),
              reviewId: REVIEW_2,
              environmentId: ENV_DEST,
              entries: [
                {
                  archiveLocalId: LOCAL_2,
                  driver: DRIVER_CODEX,
                  resolution: "replace",
                  targetInstanceId: INSTANCE_REPLACE,
                  displayName: "Second Update",
                  settings: makeSafeSettings("Second Update"),
                  credential: makeSecretCredential(SYNTHETIC_SECRET_2),
                },
              ],
            })
            .pipe(Effect.forkChild);

          // Op 2 must not stage while Op 1 holds the lock for INSTANCE_REPLACE.
          yield* Effect.yieldNow;
          assert.strictEqual(serializedState.callCounts.stage, 1);

          yield* Deferred.succeed(op1Gate, undefined);
          return {
            res1: yield* Fiber.join(f1),
            res2: yield* Fiber.join(f2),
          };
        }).pipe(Effect.provide(serializedLayer));

        assert.strictEqual(res1.outcomes[0]?.status, "replaced");
        assert.strictEqual(res2.outcomes[0]?.status, "replaced");
        // Op 1 completed publish before Op 2 staged.
        const op1PublishIdx = serializedState.eventLog.indexOf(
          `publish:${LOCAL_1}:${INSTANCE_REPLACE}`,
        );
        const op2StageIdx = serializedState.eventLog.indexOf(
          `stage:${LOCAL_2}:${INSTANCE_REPLACE}`,
        );
        assert.isTrue(op1PublishIdx >= 0 && op2StageIdx > op1PublishIdx);
        assert.deepStrictEqual(
          serializedState.activeBindings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE)),
          makeSecretCredential(SYNTHETIC_SECRET_2),
        );
      }),
  );

  it.effect(
    "supports allowDisabledConfigOnly without staging or overwriting credentials and scrubs secrets from all public outputs",
    () =>
      Effect.gen(function* () {
        const state = createPersistedState();
        const priorCredential = makeSecretCredential("KEEP_EXISTING_CRED");
        state.activeBindings.set(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE), priorCredential);

        const layer = makeServiceLayer(state);
        const result = yield* Effect.gen(function* () {
          const service = yield* PortabilityImportCommitService;
          return yield* service.commitBatch({
            operationId: PortabilityOperationId.make("op-disabled-config"),
            reviewId: REVIEW_1,
            environmentId: ENV_DEST,
            redactValues: [SYNTHETIC_SECRET_1],
            entries: [
              {
                archiveLocalId: LOCAL_1,
                driver: DRIVER_CODEX,
                resolution: "import_as_new",
                targetInstanceId: INSTANCE_NEW_1,
                displayName: "Disabled Config Only",
                settings: makeSafeSettings("Disabled Config Only"),
                allowDisabledConfigOnly: true,
                credential: makeSecretCredential(SYNTHETIC_SECRET_1),
              },
            ],
          });
        }).pipe(Effect.provide(layer));

        const strict = decodeResultStrict(result);
        assert.strictEqual(strict.outcomes[0]?.status, "disabled_config_only");
        assert.strictEqual(strict.outcomes[0]?.verificationStatus, "not_applicable");
        assert.strictEqual(strict.outcomes[0]?.recoveryState, "complete");
        assert.strictEqual(state.callCounts.stage, 0);
        assert.strictEqual(state.callCounts.promote, 0);
        assert.strictEqual(state.callCounts.publishSettings, 1);
        assert.strictEqual(
          state.settings.get(bindingKey(DRIVER_CODEX, INSTANCE_NEW_1))?.enabled,
          false,
        );
        assert.deepStrictEqual(
          state.activeBindings.get(bindingKey(DRIVER_CODEX, INSTANCE_REPLACE)),
          priorCredential,
        );
      }),
  );
});
