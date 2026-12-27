import { AuthGrantScope } from "@t3tools/contracts/auth";
import { EnvironmentId, IsoDateTime, PositiveInt } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  LinkedExecutionMode,
  LinkedProviderAccountGrant,
  LinkedProviderAccountReference,
  PortabilityArchiveLocalId,
  PortabilityCommitResult,
  PortabilityDuplicateResolution,
  PortabilityEntryOutcome,
  PortabilityError,
  PortabilityOperationId,
  PortabilityReviewId,
  assertNoForbiddenSecretFields,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Digest from "effect/crypto/Digest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as SqlClient from "effect/sql/SqlClient";

import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import * as ProviderCredentialStore from "../ProviderCredentialStore.ts";
import { redactPortabilityError } from "./credentialPortability.ts";
import type {
  PortabilityCommitEntryJournalRecord,
  PortabilityCommitOperationRecord,
  PortabilityImportJournalPort,
} from "./importCommitService.ts";
import {
  LinkedAccountGrantStorePort,
  type ConsumerReferenceRecord,
  type HostedGrantRecord,
  type LinkedAccountGrantStore,
} from "./linkedAccountGrantService.ts";

const CommitOperationStatusSchema = Schema.Literals(["in_progress", "completed"]);
const CommitEntryPhaseSchema = Schema.Literals([
  "staging",
  "staged",
  "credential_promoted",
  "settings_published",
  "complete",
  "failed",
]);
const VerificationStatusSchema = Schema.Literals([
  "verified",
  "unverified",
  "expired",
  "not_applicable",
]);

const PortabilityCommitOperationRecordSchema = Schema.Struct({
  operationId: PortabilityOperationId,
  reviewId: PortabilityReviewId,
  environmentId: EnvironmentId,
  status: CommitOperationStatusSchema,
  startedAt: IsoDateTime,
  completedAt: Schema.optionalKey(IsoDateTime),
  result: Schema.optionalKey(PortabilityCommitResult),
});

const PortabilityCommitEntryJournalRecordSchema = Schema.Struct({
  operationId: PortabilityOperationId,
  reviewId: PortabilityReviewId,
  environmentId: EnvironmentId,
  archiveLocalId: PortabilityArchiveLocalId,
  driver: ProviderDriverKind,
  resolution: PortabilityDuplicateResolution,
  targetInstanceId: Schema.optionalKey(ProviderInstanceId),
  displayName: Schema.optionalKey(Schema.String),
  phase: CommitEntryPhaseSchema,
  stagingId: Schema.optionalKey(Schema.String),
  backupId: Schema.optionalKey(Schema.String),
  hadPreviousBinding: Schema.optionalKey(Schema.Boolean),
  hasCredential: Schema.Boolean,
  allowDisabledConfigOnly: Schema.Boolean,
  verificationStatus: Schema.optionalKey(VerificationStatusSchema),
  outcome: Schema.optionalKey(PortabilityEntryOutcome),
  updatedAt: IsoDateTime,
});

const HostedGrantRecordSchema = Schema.Struct({
  grant: LinkedProviderAccountGrant,
  requestedExecutionModes: Schema.Array(LinkedExecutionMode),
  requestedScopes: Schema.Array(AuthGrantScope),
  callerScopes: Schema.Array(AuthGrantScope),
  identityFingerprint: Schema.optionalKey(Schema.String),
  expiresAtMs: Schema.NullOr(Schema.Finite),
});

const ConsumerReferenceRecordSchema = Schema.Struct({
  consumerEnvironmentId: Schema.optionalKey(EnvironmentId),
  reference: LinkedProviderAccountReference,
  isInertBackupReference: Schema.Boolean,
  pendingHostRevocation: Schema.Boolean,
  pendingHostRevocationReason: Schema.optionalKey(Schema.String),
  locallyUnlinked: Schema.Boolean,
  identityFingerprint: Schema.optionalKey(Schema.String),
});

const decodeOperationRecordStrict = decodePortabilityPublicStrict(
  PortabilityCommitOperationRecordSchema,
);
const decodeEntryJournalRecordStrict = decodePortabilityPublicStrict(
  PortabilityCommitEntryJournalRecordSchema,
);
const decodeHostedGrantRecordStrict = decodePortabilityPublicStrict(HostedGrantRecordSchema);
const decodeConsumerReferenceRecordStrict = decodePortabilityPublicStrict(
  ConsumerReferenceRecordSchema,
);
const decodePositiveInt = Schema.decodeUnknownSync(PositiveInt);
const UnknownJsonString = Schema.fromJsonString(Schema.Unknown);
const encodeUnknownJson = Schema.encodeUnknownSync(UnknownJsonString);
const decodeUnknownJson = Schema.decodeUnknownSync(UnknownJsonString);

function storageError(cause: unknown, fallbackMessage: string): PortabilityError {
  return redactPortabilityError(cause, {
    fallbackReason: "storage",
    fallbackMessage,
  });
}

function serializeSafeRecord<T>(
  record: T,
  decodeStrict: (input: unknown) => T,
  fallbackMessage: string,
): Effect.Effect<string, PortabilityError> {
  return Effect.try({
    try: () => {
      assertNoForbiddenSecretFields(record);
      const json = encodeUnknownJson(record);
      decodeStrict(decodeUnknownJson(json));
      return json;
    },
    catch: (cause) => storageError(cause, fallbackMessage),
  });
}

function parseSafeRecord<T>(
  rawJson: string,
  decodeStrict: (input: unknown) => T,
  fallbackMessage: string,
): Effect.Effect<T, PortabilityError> {
  return Effect.try({
    try: () => decodeStrict(decodeUnknownJson(rawJson)),
    catch: (cause) => storageError(cause, fallbackMessage),
  });
}

function nowIso(): Effect.Effect<string> {
  return Clock.currentTimeMillis.pipe(
    Effect.map((ms) => DateTime.formatIso(DateTime.makeUnsafe(ms))),
  );
}

function generationKey(
  hostInstanceId: ProviderInstanceId,
  hostEnvironmentId?: EnvironmentId | undefined,
): string {
  return hostEnvironmentId === undefined
    ? `*:${hostInstanceId}`
    : `${hostEnvironmentId}:${hostInstanceId}`;
}

export class SqlitePortabilityImportJournal extends Context.Service<
  SqlitePortabilityImportJournal,
  PortabilityImportJournalPort
>()("t3/provider/portability/sqliteStores/SqlitePortabilityImportJournal") {}

export const makeSqlitePortabilityImportJournal = Effect.fn("SqlitePortabilityImportJournal.make")(
  function* () {
    const sql = yield* SqlClient.SqlClient;

    const loadOperation: PortabilityImportJournalPort["loadOperation"] = Effect.fn(
      "SqlitePortabilityImportJournal.loadOperation",
    )(function* (operationId) {
      const rows = yield* sql<{ readonly record_json: string }>`
      SELECT record_json
      FROM portability_commit_operations
      WHERE operation_id = ${operationId}
      LIMIT 1
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to load portability commit operation from SQLite."),
        ),
      );
      const row = rows[0];
      if (row === undefined) {
        return Option.none();
      }
      const decoded = yield* parseSafeRecord<PortabilityCommitOperationRecord>(
        row.record_json,
        decodeOperationRecordStrict,
        "Failed to decode portability commit operation from SQLite.",
      );
      return Option.some(decoded);
    });

    const saveOperation: PortabilityImportJournalPort["saveOperation"] = Effect.fn(
      "SqlitePortabilityImportJournal.saveOperation",
    )(function* (record) {
      const recordJson = yield* serializeSafeRecord<PortabilityCommitOperationRecord>(
        record,
        decodeOperationRecordStrict,
        "Refused to persist invalid or secret-bearing portability commit operation.",
      );
      const updatedAt = record.completedAt ?? record.startedAt;
      yield* sql`
      INSERT INTO portability_commit_operations (operation_id, record_json, updated_at)
      VALUES (${record.operationId}, ${recordJson}, ${updatedAt})
      ON CONFLICT(operation_id) DO UPDATE SET
        record_json = excluded.record_json,
        updated_at = excluded.updated_at
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to save portability commit operation to SQLite."),
        ),
      );
    });

    const saveEntryJournal: PortabilityImportJournalPort["saveEntryJournal"] = Effect.fn(
      "SqlitePortabilityImportJournal.saveEntryJournal",
    )(function* (record) {
      const recordJson = yield* serializeSafeRecord<PortabilityCommitEntryJournalRecord>(
        record,
        decodeEntryJournalRecordStrict,
        "Refused to persist invalid or secret-bearing portability entry journal record.",
      );
      yield* sql`
      INSERT INTO portability_commit_entries (
        operation_id, archive_local_id, phase, target_instance_id, record_json, updated_at
      )
      VALUES (
        ${record.operationId},
        ${record.archiveLocalId},
        ${record.phase},
        ${record.targetInstanceId ?? null},
        ${recordJson},
        ${record.updatedAt}
      )
      ON CONFLICT(operation_id, archive_local_id) DO UPDATE SET
        phase = excluded.phase,
        target_instance_id = excluded.target_instance_id,
        record_json = excluded.record_json,
        updated_at = excluded.updated_at
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to save portability entry journal record to SQLite."),
        ),
      );
    });

    const decodeEntryRows = (rows: ReadonlyArray<{ readonly record_json: string }>) =>
      Effect.forEach(rows, (row) =>
        parseSafeRecord<PortabilityCommitEntryJournalRecord>(
          row.record_json,
          decodeEntryJournalRecordStrict,
          "Failed to decode portability entry journal record from SQLite.",
        ),
      );

    const listPendingEntries: PortabilityImportJournalPort["listPendingEntries"] = Effect.fn(
      "SqlitePortabilityImportJournal.listPendingEntries",
    )(function* () {
      const rows = yield* sql<{ readonly record_json: string }>`
      SELECT record_json
      FROM portability_commit_entries
      WHERE phase NOT IN ('complete', 'failed')
      ORDER BY rowid ASC
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to list pending portability entry journal records."),
        ),
      );
      return yield* decodeEntryRows(rows);
    });

    const listOperationEntries: NonNullable<PortabilityImportJournalPort["listOperationEntries"]> =
      Effect.fn("SqlitePortabilityImportJournal.listOperationEntries")(function* (operationId) {
        const rows = yield* sql<{ readonly record_json: string }>`
        SELECT record_json
        FROM portability_commit_entries
        WHERE operation_id = ${operationId}
        ORDER BY rowid ASC
      `.pipe(
          Effect.mapError((cause) =>
            storageError(cause, "Failed to list operation portability entry journal records."),
          ),
        );
        return yield* decodeEntryRows(rows);
      });

    return {
      loadOperation,
      saveOperation,
      saveEntryJournal,
      listPendingEntries,
      listOperationEntries,
    } satisfies PortabilityImportJournalPort;
  },
);

export const sqliteImportJournalLayer = Layer.effect(
  SqlitePortabilityImportJournal,
  makeSqlitePortabilityImportJournal(),
);

export const makeSqliteLinkedAccountGrantStore = Effect.fn("SqliteLinkedAccountGrantStore.make")(
  function* () {
    const sql = yield* SqlClient.SqlClient;

    const decodeHostedRows = (rows: ReadonlyArray<{ readonly record_json: string }>) =>
      Effect.forEach(rows, (row) =>
        parseSafeRecord<HostedGrantRecord>(
          row.record_json,
          decodeHostedGrantRecordStrict,
          "Failed to decode hosted linked account grant from SQLite.",
        ),
      );

    const decodeConsumerRows = (rows: ReadonlyArray<{ readonly record_json: string }>) =>
      Effect.forEach(rows, (row) =>
        parseSafeRecord<ConsumerReferenceRecord>(
          row.record_json,
          decodeConsumerReferenceRecordStrict,
          "Failed to decode consumer linked account reference from SQLite.",
        ),
      );

    const getHostedGrant: LinkedAccountGrantStore["getHostedGrant"] = Effect.fn(
      "SqliteLinkedAccountGrantStore.getHostedGrant",
    )(function* (grantId) {
      const rows = yield* sql<{ readonly record_json: string }>`
      SELECT record_json
      FROM linked_account_hosted_grants
      WHERE grant_id = ${grantId}
      LIMIT 1
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to load hosted linked account grant from SQLite."),
        ),
      );
      const row = rows[0];
      if (row === undefined) {
        return Option.none();
      }
      const decoded = yield* parseSafeRecord<HostedGrantRecord>(
        row.record_json,
        decodeHostedGrantRecordStrict,
        "Failed to decode hosted linked account grant from SQLite.",
      );
      return Option.some(decoded);
    });

    const saveHostedGrant: LinkedAccountGrantStore["saveHostedGrant"] = Effect.fn(
      "SqliteLinkedAccountGrantStore.saveHostedGrant",
    )(function* (record) {
      const recordJson = yield* serializeSafeRecord<HostedGrantRecord>(
        record,
        decodeHostedGrantRecordStrict,
        "Refused to persist invalid or secret-bearing hosted linked account grant.",
      );
      const updatedAt = yield* nowIso();
      yield* sql`
      INSERT INTO linked_account_hosted_grants (
        grant_id,
        host_environment_id,
        host_instance_id,
        consumer_environment_id,
        status,
        record_json,
        updated_at
      )
      VALUES (
        ${record.grant.grantId},
        ${record.grant.hostEnvironmentId},
        ${record.grant.hostInstanceId},
        ${record.grant.consumer.environmentId},
        ${record.grant.status},
        ${recordJson},
        ${updatedAt}
      )
      ON CONFLICT(grant_id) DO UPDATE SET
        host_environment_id = excluded.host_environment_id,
        host_instance_id = excluded.host_instance_id,
        consumer_environment_id = excluded.consumer_environment_id,
        status = excluded.status,
        record_json = excluded.record_json,
        updated_at = excluded.updated_at
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to save hosted linked account grant to SQLite."),
        ),
      );
    });

    const listHostedGrants: LinkedAccountGrantStore["listHostedGrants"] = Effect.fn(
      "SqliteLinkedAccountGrantStore.listHostedGrants",
    )(function* (hostEnvironmentId) {
      const rows = yield* sql<{ readonly record_json: string }>`
      SELECT record_json
      FROM linked_account_hosted_grants
      WHERE host_environment_id = ${hostEnvironmentId}
      ORDER BY rowid ASC
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to list hosted linked account grants from SQLite."),
        ),
      );
      return yield* decodeHostedRows(rows);
    });

    const listHostedGrantsByInstance: LinkedAccountGrantStore["listHostedGrantsByInstance"] =
      Effect.fn("SqliteLinkedAccountGrantStore.listHostedGrantsByInstance")(
        function* (hostInstanceId, hostEnvironmentId) {
          const rows = yield* (
            hostEnvironmentId === undefined
              ? sql<{ readonly record_json: string }>`
              SELECT record_json
              FROM linked_account_hosted_grants
              WHERE host_instance_id = ${hostInstanceId}
              ORDER BY rowid ASC
            `
              : sql<{ readonly record_json: string }>`
              SELECT record_json
              FROM linked_account_hosted_grants
              WHERE host_instance_id = ${hostInstanceId}
                AND host_environment_id = ${hostEnvironmentId}
              ORDER BY rowid ASC
            `
          ).pipe(
            Effect.mapError((cause) =>
              storageError(cause, "Failed to list hosted linked account grants by instance."),
            ),
          );
          return yield* decodeHostedRows(rows);
        },
      );

    const getHostInstanceGeneration: LinkedAccountGrantStore["getHostInstanceGeneration"] =
      Effect.fn("SqliteLinkedAccountGrantStore.getHostInstanceGeneration")(
        function* (hostInstanceId, hostEnvironmentId) {
          const wildcardKey = generationKey(hostInstanceId);
          const scopedKey =
            hostEnvironmentId !== undefined
              ? generationKey(hostInstanceId, hostEnvironmentId)
              : undefined;
          const rows = yield* (
            scopedKey === undefined
              ? sql<{ readonly generation_key: string; readonly generation: number }>`
            SELECT generation_key, generation
            FROM linked_account_host_generations
            WHERE generation_key = ${wildcardKey}
          `
              : sql<{ readonly generation_key: string; readonly generation: number }>`
            SELECT generation_key, generation
            FROM linked_account_host_generations
            WHERE generation_key IN (${scopedKey}, ${wildcardKey})
          `
          ).pipe(
            Effect.mapError((cause) =>
              storageError(cause, "Failed to load host instance binding generation from SQLite."),
            ),
          );
          const chosen =
            (scopedKey !== undefined
              ? rows.find((row) => row.generation_key === scopedKey)
              : undefined) ?? rows.find((row) => row.generation_key === wildcardKey);
          if (chosen === undefined) {
            return Option.none();
          }
          return yield* Effect.try({
            try: () => Option.some(decodePositiveInt(chosen.generation)),
            catch: (cause) =>
              storageError(cause, "Failed to decode host instance binding generation from SQLite."),
          });
        },
      );

    const setHostInstanceGeneration: LinkedAccountGrantStore["setHostInstanceGeneration"] =
      Effect.fn("SqliteLinkedAccountGrantStore.setHostInstanceGeneration")(
        function* (hostInstanceId, generation, hostEnvironmentId) {
          const validatedGeneration = yield* Effect.try({
            try: () => decodePositiveInt(generation),
            catch: (cause) =>
              storageError(cause, "Refused to persist invalid host instance binding generation."),
          });
          const updatedAt = yield* nowIso();
          const wildcardKey = generationKey(hostInstanceId);
          const scopedKey =
            hostEnvironmentId !== undefined
              ? generationKey(hostInstanceId, hostEnvironmentId)
              : undefined;

          yield* sql
            .withTransaction(
              Effect.gen(function* () {
                if (scopedKey !== undefined && hostEnvironmentId !== undefined) {
                  yield* sql`
              INSERT INTO linked_account_host_generations (
                generation_key, host_environment_id, host_instance_id, generation, updated_at
              )
              VALUES (
                ${scopedKey}, ${hostEnvironmentId}, ${hostInstanceId}, ${validatedGeneration}, ${updatedAt}
              )
              ON CONFLICT(generation_key) DO UPDATE SET
                host_environment_id = excluded.host_environment_id,
                host_instance_id = excluded.host_instance_id,
                generation = excluded.generation,
                updated_at = excluded.updated_at
            `;
                }
                yield* sql`
            INSERT INTO linked_account_host_generations (
              generation_key, host_environment_id, host_instance_id, generation, updated_at
            )
            VALUES (
              ${wildcardKey}, NULL, ${hostInstanceId}, ${validatedGeneration}, ${updatedAt}
            )
            ON CONFLICT(generation_key) DO UPDATE SET
              host_environment_id = excluded.host_environment_id,
              host_instance_id = excluded.host_instance_id,
              generation = excluded.generation,
              updated_at = excluded.updated_at
          `;
              }),
            )
            .pipe(
              Effect.mapError((cause) =>
                storageError(cause, "Failed to save host instance binding generation to SQLite."),
              ),
            );
        },
      );

    const getConsumerReference: LinkedAccountGrantStore["getConsumerReference"] = Effect.fn(
      "SqliteLinkedAccountGrantStore.getConsumerReference",
    )(function* (grantId) {
      const rows = yield* sql<{ readonly record_json: string }>`
      SELECT record_json
      FROM linked_account_consumer_refs
      WHERE grant_id = ${grantId}
      LIMIT 1
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to load consumer linked account reference from SQLite."),
        ),
      );
      const row = rows[0];
      if (row === undefined) {
        return Option.none();
      }
      const decoded = yield* parseSafeRecord<ConsumerReferenceRecord>(
        row.record_json,
        decodeConsumerReferenceRecordStrict,
        "Failed to decode consumer linked account reference from SQLite.",
      );
      return Option.some(decoded);
    });

    const saveConsumerReference: LinkedAccountGrantStore["saveConsumerReference"] = Effect.fn(
      "SqliteLinkedAccountGrantStore.saveConsumerReference",
    )(function* (record) {
      const recordJson = yield* serializeSafeRecord<ConsumerReferenceRecord>(
        record,
        decodeConsumerReferenceRecordStrict,
        "Refused to persist invalid or secret-bearing consumer linked account reference.",
      );
      const updatedAt = yield* nowIso();
      // Inert backup references may omit consumerEnvironmentId; empty string keeps the NOT NULL index valid.
      const consumerEnvironmentCol = record.consumerEnvironmentId ?? "";
      yield* sql`
      INSERT INTO linked_account_consumer_refs (
        grant_id,
        consumer_environment_id,
        host_environment_id,
        status,
        record_json,
        updated_at
      )
      VALUES (
        ${record.reference.grantId},
        ${consumerEnvironmentCol},
        ${record.reference.hostEnvironmentId},
        ${record.reference.status},
        ${recordJson},
        ${updatedAt}
      )
      ON CONFLICT(grant_id) DO UPDATE SET
        consumer_environment_id = excluded.consumer_environment_id,
        host_environment_id = excluded.host_environment_id,
        status = excluded.status,
        record_json = excluded.record_json,
        updated_at = excluded.updated_at
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to save consumer linked account reference to SQLite."),
        ),
      );
    });

    const removeConsumerReference: LinkedAccountGrantStore["removeConsumerReference"] = Effect.fn(
      "SqliteLinkedAccountGrantStore.removeConsumerReference",
    )(function* (grantId) {
      yield* sql`
      DELETE FROM linked_account_consumer_refs
      WHERE grant_id = ${grantId}
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to remove consumer linked account reference from SQLite."),
        ),
      );
    });

    const listConsumerReferences: LinkedAccountGrantStore["listConsumerReferences"] = Effect.fn(
      "SqliteLinkedAccountGrantStore.listConsumerReferences",
    )(function* (environmentId) {
      const rows = yield* (
        environmentId === undefined
          ? sql<{ readonly record_json: string }>`
            SELECT record_json
            FROM linked_account_consumer_refs
            ORDER BY rowid ASC
          `
          : sql<{ readonly record_json: string }>`
            SELECT record_json
            FROM linked_account_consumer_refs
            WHERE consumer_environment_id = ${environmentId}
               OR (consumer_environment_id = '' AND host_environment_id <> ${environmentId})
            ORDER BY rowid ASC
          `
      ).pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to list consumer linked account references from SQLite."),
        ),
      );
      return yield* decodeConsumerRows(rows);
    });

    const isRevokedTombstone: LinkedAccountGrantStore["isRevokedTombstone"] = Effect.fn(
      "SqliteLinkedAccountGrantStore.isRevokedTombstone",
    )(function* (grantId) {
      const rows = yield* sql`
      SELECT 1
      FROM linked_account_revoked_tombstones
      WHERE grant_id = ${grantId}
      LIMIT 1
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to check linked account revocation tombstone in SQLite."),
        ),
      );
      return rows.length > 0;
    });

    const markRevokedTombstone: LinkedAccountGrantStore["markRevokedTombstone"] = Effect.fn(
      "SqliteLinkedAccountGrantStore.markRevokedTombstone",
    )(function* (grantId) {
      const revokedAt = yield* nowIso();
      yield* sql`
      INSERT INTO linked_account_revoked_tombstones (grant_id, revoked_at)
      VALUES (${grantId}, ${revokedAt})
      ON CONFLICT(grant_id) DO NOTHING
    `.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to record linked account revocation tombstone in SQLite."),
        ),
      );
    });

    return {
      getHostedGrant,
      saveHostedGrant,
      listHostedGrants,
      listHostedGrantsByInstance,
      getHostInstanceGeneration,
      setHostInstanceGeneration,
      getConsumerReference,
      saveConsumerReference,
      removeConsumerReference,
      listConsumerReferences,
      isRevokedTombstone,
      markRevokedTombstone,
    } satisfies LinkedAccountGrantStore;
  },
);

export const sqliteLinkedAccountGrantStoreLayer = Layer.effect(
  LinkedAccountGrantStorePort,
  makeSqliteLinkedAccountGrantStore(),
);

export interface BindingBackupTarget {
  readonly driver: ProviderDriverKind;
  readonly targetInstanceId: ProviderInstanceId;
  readonly backupId: string;
}

export interface SecretStoreBindingBackupHelper {
  readonly saveBackup: (
    input: BindingBackupTarget & { readonly credentials: Uint8Array },
  ) => Effect.Effect<void, PortabilityError>;
  readonly loadBackup: (
    input: BindingBackupTarget,
  ) => Effect.Effect<Option.Option<Uint8Array>, PortabilityError>;
  readonly discardBackup: (input: BindingBackupTarget) => Effect.Effect<void, PortabilityError>;
}

export const makeSecretStoreBindingBackupHelper = Effect.fn("SecretStoreBindingBackupHelper.make")(
  function* () {
    const serverSecretStore = yield* ServerSecretStore.ServerSecretStore;
    const digest = yield* Digest.Digest;

    const openBackupStore = Effect.fnUntraced(function* (target: BindingBackupTarget) {
      const trimmedBackupId = target.backupId.trim();
      if (trimmedBackupId.length === 0 || /[/\\\0]/.test(trimmedBackupId)) {
        return yield* new PortabilityError({
          reason: "storage",
          message: "Invalid credential backup identifier.",
          retryable: false,
        });
      }
      return yield* ProviderCredentialStore.make(
        target.driver,
        `${target.targetInstanceId}:backup:${trimmedBackupId}`,
      ).pipe(
        Effect.provideService(ServerSecretStore.ServerSecretStore, serverSecretStore),
        Effect.provideService(Digest.Digest, digest),
      );
    });

    const saveBackup: SecretStoreBindingBackupHelper["saveBackup"] = Effect.fn(
      "SecretStoreBindingBackupHelper.saveBackup",
    )(function* (input) {
      const store = yield* openBackupStore(input);
      yield* store
        .set(input.credentials)
        .pipe(
          Effect.mapError((cause) =>
            storageError(cause, "Failed to save previous credential backup to secret store."),
          ),
        );
    });

    const loadBackup: SecretStoreBindingBackupHelper["loadBackup"] = Effect.fn(
      "SecretStoreBindingBackupHelper.loadBackup",
    )(function* (input) {
      const store = yield* openBackupStore(input);
      return yield* store.get.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to load previous credential backup from secret store."),
        ),
      );
    });

    const discardBackup: SecretStoreBindingBackupHelper["discardBackup"] = Effect.fn(
      "SecretStoreBindingBackupHelper.discardBackup",
    )(function* (input) {
      const store = yield* openBackupStore(input);
      yield* store.remove.pipe(
        Effect.mapError((cause) =>
          storageError(cause, "Failed to remove credential backup from secret store."),
        ),
      );
    });

    return {
      saveBackup,
      loadBackup,
      discardBackup,
    } satisfies SecretStoreBindingBackupHelper;
  },
);
