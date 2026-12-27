import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, it } from "@effect/vitest";
import { AuthOrchestrationReadScope } from "@t3tools/contracts/auth";
import { EnvironmentId, IsoDateTime, PositiveInt } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PortabilityArchiveLocalId,
  PortabilityError,
  PortabilityOperationId,
  PortabilityReviewId,
  type PortabilitySafeSettings,
} from "@t3tools/contracts/providerPortability";
import * as NodeSqliteClient from "@t3tools/shared/nodeSqliteClient";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import * as SqlClient from "effect/sql/SqlClient";
import * as NodeOS from "node:os";

import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import * as ServerConfig from "../../config.ts";
import { runMigrations } from "../../persistence/Migrations.ts";
import {
  PortabilityImportCommitPorts,
  PortabilityImportCommitService,
  layer as importCommitServiceLayer,
  type PortabilityCommitEntryJournalRecord,
  type PortabilityCommitOperationRecord,
  type PortabilityImportBindingsPort,
  type PortabilityImportSettingsPort,
} from "./importCommitService.ts";
import {
  LinkedAccountGrantService,
  LinkedAccountGrantStorePort,
  layer as grantServiceLayer,
} from "./linkedAccountGrantService.ts";
import {
  SqlitePortabilityImportJournal,
  makeSecretStoreBindingBackupHelper,
  sqliteImportJournalLayer,
  sqliteLinkedAccountGrantStoreLayer,
} from "./sqliteStores.ts";

const isPortabilityError = Schema.is(PortabilityError);

const ENV_HOST = EnvironmentId.make("env-sqlite-host");
const ENV_CONSUMER = EnvironmentId.make("env-sqlite-consumer");
const REVIEW_1 = PortabilityReviewId.make("rev-sqlite-1");
const OP_1 = PortabilityOperationId.make("op-sqlite-1");
const LOCAL_PROMOTED = PortabilityArchiveLocalId.make("local-promoted");
const LOCAL_STAGED = PortabilityArchiveLocalId.make("local-staged");
const DRIVER_CODEX = ProviderDriverKind.make("codex");
const DRIVER_CLAUDE = ProviderDriverKind.make("claudeCode");
const INSTANCE_PROMOTED = ProviderInstanceId.make("codex-promoted-1");
const INSTANCE_STAGED = ProviderInstanceId.make("claude-staged-2");
const HOST_INSTANCE_1 = ProviderInstanceId.make("host-codex-1");
const HOST_INSTANCE_2 = ProviderInstanceId.make("host-claude-2");
const CONSUMER_INSTANCE_1 = ProviderInstanceId.make("linked-codex-1");
const CONSUMER_INSTANCE_2 = ProviderInstanceId.make("linked-claude-2");

const makeTempDbDir = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem;
  const baseDir = yield* fs.makeTempDirectory({
    directory: NodeOS.tmpdir(),
    prefix: "t3-portability-sqlite-",
  });
  yield* Effect.addFinalizer(() =>
    fs.remove(baseDir, { recursive: true, force: true }).pipe(Effect.ignore),
  );
  return baseDir;
});

function assertStoragePortabilityError(
  exit: Exit.Exit<unknown, PortabilityError>,
): PortabilityError {
  assert.isTrue(Exit.isFailure(exit));
  if (Exit.isSuccess(exit)) {
    throw new Error("Expected PortabilityError failure");
  }
  const err = exit.cause.reasons
    .map((reason) => (reason._tag === "Fail" ? reason.error : undefined))
    .find(isPortabilityError);
  assert.isDefined(err);
  assert.strictEqual(err!.reason, "storage");
  return err!;
}

function withSqliteFile<A, E, R>(
  dbPath: string,
  effect: Effect.Effect<A, E, R | SqlClient.SqlClient>,
) {
  return effect.pipe(Effect.provide(NodeSqliteClient.layer({ filename: dbPath })));
}

describe("sqliteStores", () => {
  it.effect(
    "runs migration 187 without modifying existing tables and keeps provider_warm_up_* intact",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const path = yield* Path.Path;
          const dir = yield* makeTempDbDir;
          const dbPath = path.join(dir, "state.sqlite");

          const beforeTables = yield* withSqliteFile(
            dbPath,
            Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient;
              yield* runMigrations({ toMigrationInclusive: 186 });
              yield* sql`
                INSERT INTO provider_warm_up_entries (
                  entry_id, instance_id, model, selected, warm_on_start, warm_every_5h,
                  sort_order, last_status, consecutive_failures, created_at, updated_at
                )
                VALUES (
                  'wu-1', 'codex-1', 'gpt-5', 1, 1, 0, 0, 'idle', 0,
                  '2026-12-27T00:00:00.000Z', '2026-12-27T00:00:00.000Z'
                )
              `;
              return yield* sql<{ readonly name: string; readonly sql: string | null }>`
                SELECT name, sql FROM sqlite_master
                WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                ORDER BY name
              `;
            }),
          );

          const afterMigration = yield* withSqliteFile(
            dbPath,
            Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient;
              const executed = yield* runMigrations();
              const tables = yield* sql<{ readonly name: string; readonly sql: string | null }>`
                SELECT name, sql FROM sqlite_master
                WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                ORDER BY name
              `;
              const warmUpEntries = yield* sql<{
                readonly entry_id: string;
                readonly instance_id: string;
                readonly model: string;
              }>`SELECT entry_id, instance_id, model FROM provider_warm_up_entries`;
              const warmUpConfig = yield* sql<{ readonly id: number; readonly prompt: string }>`
                SELECT id, prompt FROM provider_warm_up_config
              `;
              return { executed, tables, warmUpEntries, warmUpConfig };
            }),
          );

          assert.deepStrictEqual(afterMigration.executed, [[187, "ProviderPortability"]]);

          const tableMapAfter = new Map(afterMigration.tables.map((t) => [t.name, t.sql]));
          for (const prev of beforeTables) {
            assert.strictEqual(tableMapAfter.get(prev.name), prev.sql);
          }
          for (const expectedTable of [
            "portability_commit_operations",
            "portability_commit_entries",
            "linked_account_hosted_grants",
            "linked_account_consumer_refs",
            "linked_account_host_generations",
            "linked_account_revoked_tombstones",
          ]) {
            assert.isTrue(tableMapAfter.has(expectedTable), `Missing table ${expectedTable}`);
          }
          assert.deepStrictEqual(afterMigration.warmUpEntries, [
            { entry_id: "wu-1", instance_id: "codex-1", model: "gpt-5" },
          ]);
          assert.strictEqual(afterMigration.warmUpConfig.length, 1);

          // Re-running migrations after 187 is a no-op.
          const rerun = yield* withSqliteFile(dbPath, runMigrations());
          assert.deepStrictEqual(rerun, []);
        }),
      ).pipe(Effect.provide(NodeServices.layer)),
  );

  it.effect(
    "recovers import commit journal operations and pending entries across DB close/reopen and supports reconcileOnStartup",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const path = yield* Path.Path;
          const dir = yield* makeTempDbDir;
          const dbPath = path.join(dir, "journal.sqlite");

          const startedAt = IsoDateTime.make("2026-12-27T01:00:00.000Z");
          const updatedAt = IsoDateTime.make("2026-12-27T01:00:01.000Z");

          const opRecord: PortabilityCommitOperationRecord = {
            operationId: OP_1,
            reviewId: REVIEW_1,
            environmentId: ENV_CONSUMER,
            status: "in_progress",
            startedAt,
          };
          const promotedEntry: PortabilityCommitEntryJournalRecord = {
            operationId: OP_1,
            reviewId: REVIEW_1,
            environmentId: ENV_CONSUMER,
            archiveLocalId: LOCAL_PROMOTED,
            driver: DRIVER_CODEX,
            resolution: "replace",
            targetInstanceId: INSTANCE_PROMOTED,
            displayName: "Codex Promoted",
            phase: "credential_promoted",
            stagingId: "stage-1",
            backupId: "backup-1",
            hadPreviousBinding: true,
            hasCredential: true,
            allowDisabledConfigOnly: false,
            verificationStatus: "verified",
            updatedAt,
          };
          const stagedEntry: PortabilityCommitEntryJournalRecord = {
            operationId: OP_1,
            reviewId: REVIEW_1,
            environmentId: ENV_CONSUMER,
            archiveLocalId: LOCAL_STAGED,
            driver: DRIVER_CLAUDE,
            resolution: "import_as_new",
            targetInstanceId: INSTANCE_STAGED,
            displayName: "Claude Staged",
            phase: "staged",
            stagingId: "stage-2",
            backupId: "backup-2",
            hasCredential: true,
            allowDisabledConfigOnly: false,
            updatedAt,
          };

          // Boot 1: run migrations and persist operation + non-terminal entries.
          yield* withSqliteFile(
            dbPath,
            Effect.gen(function* () {
              yield* runMigrations();
              const journal = yield* SqlitePortabilityImportJournal;
              yield* journal.saveOperation(opRecord);
              yield* journal.saveEntryJournal(promotedEntry);
              yield* journal.saveEntryJournal(stagedEntry);
            }).pipe(Effect.provide(sqliteImportJournalLayer)),
          );

          // Boot 2: reopen fresh SQLite client, verify journal state, then run reconcileOnStartup.
          const bindingEvents: Array<string> = [];
          const bindings: PortabilityImportBindingsPort = {
            stageCredential: () => Effect.void,
            promoteStagedBinding: (input) =>
              Effect.succeed({ backupId: input.backupId, hadPreviousBinding: true }),
            rollbackBinding: (input) =>
              Effect.sync(() => {
                bindingEvents.push(`rollback:${input.archiveLocalId}:${input.targetInstanceId}`);
              }),
            cleanupStagedBinding: (input) =>
              Effect.sync(() => {
                bindingEvents.push(`cleanup:${input.targetInstanceId}:${input.stagingId}`);
              }),
            discardBackup: (input) =>
              Effect.sync(() => {
                bindingEvents.push(`discard:${input.targetInstanceId}:${input.backupId}`);
              }),
          };
          const settings: PortabilityImportSettingsPort = {
            publishEntry: () => Effect.void,
            readEntryState: ({ targetInstanceId }) =>
              Effect.succeed(
                targetInstanceId === INSTANCE_PROMOTED
                  ? { exists: true, lastOperationId: OP_1, enabled: true }
                  : { exists: false },
              ),
          };

          const boot2 = yield* withSqliteFile(
            dbPath,
            Effect.gen(function* () {
              const journal = yield* SqlitePortabilityImportJournal;
              const loadedOp = yield* journal.loadOperation(OP_1);
              const pendingBefore = yield* journal.listPendingEntries();
              const opEntriesBefore = yield* journal.listOperationEntries!(OP_1);

              const commitService = yield* PortabilityImportCommitService;
              const reconciled = yield* commitService.reconcileOnStartup();

              const pendingAfter = yield* journal.listPendingEntries();
              const opAfter = yield* journal.loadOperation(OP_1);

              return {
                loadedOp,
                pendingBefore,
                opEntriesBefore,
                reconciled,
                pendingAfter,
                opAfter,
              };
            }).pipe(
              Effect.provide(
                importCommitServiceLayer.pipe(
                  Layer.provide(
                    Layer.effect(
                      PortabilityImportCommitPorts,
                      Effect.gen(function* () {
                        const journal = yield* SqlitePortabilityImportJournal;
                        return { journal, bindings, settings };
                      }),
                    ),
                  ),
                  Layer.provideMerge(sqliteImportJournalLayer),
                ),
              ),
            ),
          );

          assert.isTrue(Option.isSome(boot2.loadedOp));
          assert.deepStrictEqual(Option.getOrThrow(boot2.loadedOp), opRecord);
          assert.deepStrictEqual(boot2.pendingBefore, [promotedEntry, stagedEntry]);
          assert.deepStrictEqual(boot2.opEntriesBefore, [promotedEntry, stagedEntry]);

          assert.strictEqual(boot2.reconciled.reconciledCount, 2);
          assert.strictEqual(boot2.reconciled.completedCount, 1);
          assert.strictEqual(boot2.reconciled.rolledBackCount, 1);
          assert.strictEqual(boot2.reconciled.requiresUserActionCount, 0);
          assert.deepStrictEqual(bindingEvents, [
            `discard:${INSTANCE_PROMOTED}:backup-1`,
            `cleanup:${INSTANCE_PROMOTED}:stage-1`,
            `rollback:${LOCAL_STAGED}:${INSTANCE_STAGED}`,
          ]);
          assert.deepStrictEqual(boot2.pendingAfter, []);
          assert.isTrue(Option.isSome(boot2.opAfter));
          const completedOp = Option.getOrThrow(boot2.opAfter);
          assert.strictEqual(completedOp.status, "completed");
          assert.strictEqual(completedOp.result?.outcomes.length, 2);

          // Boot 3: idempotent replay survives yet another DB reopen.
          const replayed = yield* withSqliteFile(
            dbPath,
            Effect.gen(function* () {
              const commitService = yield* PortabilityImportCommitService;
              return yield* commitService.commitBatch({
                operationId: OP_1,
                reviewId: REVIEW_1,
                environmentId: ENV_CONSUMER,
                entries: [
                  {
                    archiveLocalId: LOCAL_PROMOTED,
                    driver: DRIVER_CODEX,
                    resolution: "replace",
                    targetInstanceId: INSTANCE_PROMOTED,
                    settings: {} as PortabilitySafeSettings,
                  },
                ],
              });
            }).pipe(
              Effect.provide(
                importCommitServiceLayer.pipe(
                  Layer.provide(
                    Layer.effect(
                      PortabilityImportCommitPorts,
                      Effect.gen(function* () {
                        const journal = yield* SqlitePortabilityImportJournal;
                        return { journal, bindings, settings };
                      }),
                    ),
                  ),
                  Layer.provide(sqliteImportJournalLayer),
                ),
              ),
            ),
          );
          assert.strictEqual(replayed.replayedFromIdempotency, true);
          assert.strictEqual(replayed.outcomes.length, 2);
        }),
      ).pipe(Effect.provide(NodeServices.layer)),
  );

  it.effect(
    "preserves hosted grants, consumer refs (including pending_host_revocation), generations, and tombstones across DB close/reopen",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const path = yield* Path.Path;
          const dir = yield* makeTempDbDir;
          const dbPath = path.join(dir, "grants.sqlite");

          const makeServiceLayer = () =>
            grantServiceLayer.pipe(
              Layer.provide(
                Layer.mergeAll(sqliteLinkedAccountGrantStoreLayer, NodeCrypto.layerSecureRandom),
              ),
            );

          let pendingRevokeGrantId!: Parameters<
            LinkedAccountGrantService["Service"]["unlinkAccount"]
          >[0]["grantId"];
          let activeGrantId!: Parameters<
            LinkedAccountGrantService["Service"]["unlinkAccount"]
          >[0]["grantId"];

          // Boot 1: request, decide, adopt, offline-unlink one, revoke tombstone check, and bump generation on host instance 2.
          yield* withSqliteFile(
            dbPath,
            Effect.gen(function* () {
              yield* runMigrations();
              const service = yield* LinkedAccountGrantService;

              const [p1, p2] = yield* service.requestGrant(
                {
                  hostEnvironmentId: ENV_HOST,
                  hostInstanceIds: [HOST_INSTANCE_1, HOST_INSTANCE_2],
                  requestedExecutionModes: ["host"],
                  requestedScopes: [AuthOrchestrationReadScope],
                },
                { environmentId: ENV_CONSUMER, peerLinkSubject: "peer-consumer" },
                [AuthOrchestrationReadScope],
              );
              pendingRevokeGrantId = p1!.grantId;
              activeGrantId = p2!.grantId;

              const g1 = yield* service.decideGrant(
                {
                  grantId: pendingRevokeGrantId,
                  approved: true,
                  approvedExecutionModes: ["host"],
                  approvedScopes: [AuthOrchestrationReadScope],
                },
                {
                  hostEnvironmentId: ENV_HOST,
                  hostInstanceId: HOST_INSTANCE_1,
                  driver: DRIVER_CODEX,
                  bindingGeneration: PositiveInt.make(1),
                },
              );
              const g2 = yield* service.decideGrant(
                {
                  grantId: activeGrantId,
                  approved: true,
                  approvedExecutionModes: ["host"],
                  approvedScopes: [AuthOrchestrationReadScope],
                },
                {
                  hostEnvironmentId: ENV_HOST,
                  hostInstanceId: HOST_INSTANCE_2,
                  driver: DRIVER_CLAUDE,
                  bindingGeneration: PositiveInt.make(1),
                },
              );

              yield* service.adoptGrantReference({
                grant: g1,
                consumerEnvironmentId: ENV_CONSUMER,
                consumerInstanceId: CONSUMER_INSTANCE_1,
                displayName: "Codex Linked",
              });
              yield* service.adoptGrantReference({
                grant: g2,
                consumerEnvironmentId: ENV_CONSUMER,
                consumerInstanceId: CONSUMER_INSTANCE_2,
                displayName: "Claude Linked",
              });

              const unlinkRes = yield* service.unlinkAccount(
                { grantId: pendingRevokeGrantId, offline: true },
                { consumerEnvironmentId: ENV_CONSUMER, reason: "Laptop offline unlink" },
              );
              assert.strictEqual(unlinkRes.status, "pending_host_revocation");
            }).pipe(Effect.provide(makeServiceLayer())),
          );

          // Boot 2: reopen DB, verify pending_host_revocation survives, flush on reconcile, verify tombstone & generation survive.
          yield* withSqliteFile(
            dbPath,
            Effect.gen(function* () {
              const service = yield* LinkedAccountGrantService;
              const store = yield* LinkedAccountGrantStorePort;

              const listed = yield* service.listAccounts(ENV_CONSUMER);
              const pendingRef = listed.linkedReferences.find(
                (r) => r.grantId === pendingRevokeGrantId,
              );
              assert.isDefined(pendingRef);
              assert.strictEqual(pendingRef!.status, "pending_host_revocation");

              const verifyBlocked = yield* Effect.exit(
                service.verifyReferenceForUse({
                  grantId: pendingRevokeGrantId,
                  executionMode: "host",
                  consumerEnvironmentId: ENV_CONSUMER,
                }),
              );
              assert.isTrue(Exit.isFailure(verifyBlocked));

              const hostGrants = yield* service.listHostedGrants(ENV_HOST);
              const flushedIds: Array<string> = [];
              const reconciled = yield* service.reconcileWithHost(
                ENV_HOST,
                {
                  hostEnvironmentId: ENV_HOST,
                  online: true,
                  routeVerified: true,
                  grants: hostGrants,
                },
                {
                  consumerEnvironmentId: ENV_CONSUMER,
                  transport: {
                    isLoopback: false,
                    isTls: true,
                    peerVerified: false,
                    relayVerified: true,
                  },
                  flushHostRevocation: (id) =>
                    Effect.sync(() => {
                      flushedIds.push(id);
                    }),
                },
              );

              assert.deepStrictEqual(flushedIds, [pendingRevokeGrantId]);
              assert.deepStrictEqual(reconciled.flushedUnlinkGrantIds, [pendingRevokeGrantId]);
              assert.isTrue(yield* store.isRevokedTombstone(pendingRevokeGrantId));

              // Notify host identity change on HOST_INSTANCE_2 so generation increments to 2.
              const changed = yield* service.notifyHostIdentityChanged(
                HOST_INSTANCE_2,
                PositiveInt.make(2),
                { hostEnvironmentId: ENV_HOST, reason: "Re-authenticated" },
              );
              assert.strictEqual(changed.updatedCount, 1);
              assert.strictEqual(changed.grants[0]!.status, "identity_changed");
            }).pipe(
              Effect.provide(
                makeServiceLayer().pipe(Layer.provideMerge(sqliteLinkedAccountGrantStoreLayer)),
              ),
            ),
          );

          // Boot 3: verify revoked grant & tombstone & updated host generation persist across another restart.
          yield* withSqliteFile(
            dbPath,
            Effect.gen(function* () {
              const service = yield* LinkedAccountGrantService;
              const store = yield* LinkedAccountGrantStorePort;

              assert.isTrue(yield* store.isRevokedTombstone(pendingRevokeGrantId));
              const revokedHostGrant = yield* store.getHostedGrant(pendingRevokeGrantId);
              assert.isTrue(Option.isSome(revokedHostGrant));
              assert.strictEqual(Option.getOrThrow(revokedHostGrant).grant.status, "revoked");

              const gen = yield* store.getHostInstanceGeneration(HOST_INSTANCE_2, ENV_HOST);
              assert.deepStrictEqual(gen, Option.some(PositiveInt.make(2)));

              const hostedList = yield* service.listHostedGrants(ENV_HOST);
              const activeAfterRestart = hostedList.find((g) => g.grantId === activeGrantId);
              assert.isDefined(activeAfterRestart);
              assert.strictEqual(activeAfterRestart!.status, "identity_changed");
            }).pipe(
              Effect.provide(
                makeServiceLayer().pipe(Layer.provideMerge(sqliteLinkedAccountGrantStoreLayer)),
              ),
            ),
          );
        }),
      ).pipe(Effect.provide(NodeServices.layer)),
  );

  it.effect(
    "rejects forbidden secret fields (password, apiKey, token) before any SQLite write",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const path = yield* Path.Path;
          const dir = yield* makeTempDbDir;
          const dbPath = path.join(dir, "secrets-guard.sqlite");

          yield* withSqliteFile(
            dbPath,
            Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient;
              yield* runMigrations();
              const journal = yield* SqlitePortabilityImportJournal;
              const grantStore = yield* LinkedAccountGrantStorePort;

              const opWithPassword = {
                operationId: OP_1,
                reviewId: REVIEW_1,
                environmentId: ENV_CONSUMER,
                status: "in_progress",
                startedAt: IsoDateTime.make("2026-12-27T01:00:00.000Z"),
                password: "super-secret-password",
              } as unknown as PortabilityCommitOperationRecord;

              const entryWithApiKey = {
                operationId: OP_1,
                reviewId: REVIEW_1,
                environmentId: ENV_CONSUMER,
                archiveLocalId: LOCAL_STAGED,
                driver: DRIVER_CODEX,
                resolution: "import_as_new",
                targetInstanceId: INSTANCE_STAGED,
                phase: "staged",
                hasCredential: true,
                allowDisabledConfigOnly: false,
                updatedAt: IsoDateTime.make("2026-12-27T01:00:00.000Z"),
                apiKey: "sk-live-secret-1234",
              } as unknown as PortabilityCommitEntryJournalRecord;

              const opExit = yield* Effect.exit(journal.saveOperation(opWithPassword));
              assertStoragePortabilityError(opExit);

              const entryExit = yield* Effect.exit(journal.saveEntryJournal(entryWithApiKey));
              assertStoragePortabilityError(entryExit);

              const grantWithToken = {
                grant: {
                  grantId: "grant-bad-1",
                  hostEnvironmentId: ENV_HOST,
                  hostInstanceId: HOST_INSTANCE_1,
                  driver: DRIVER_CODEX,
                  consumer: { environmentId: ENV_CONSUMER },
                  bindingGeneration: 1,
                  allowedExecutionModes: ["host"],
                  scopes: [AuthOrchestrationReadScope],
                  status: "active",
                  allowOnwardDelegation: false,
                  grantedAt: "2026-12-27T01:00:00.000Z",
                  expiresAt: null,
                  token: "ghp_secret_token_9999",
                },
                requestedExecutionModes: ["host"],
                requestedScopes: [AuthOrchestrationReadScope],
                callerScopes: [AuthOrchestrationReadScope],
                expiresAtMs: null,
              } as unknown as Parameters<typeof grantStore.saveHostedGrant>[0];

              const consumerWithPassword = {
                consumerEnvironmentId: ENV_CONSUMER,
                reference: {
                  grantId: "grant-bad-2",
                  hostEnvironmentId: ENV_HOST,
                  hostInstanceId: HOST_INSTANCE_1,
                  consumerInstanceId: CONSUMER_INSTANCE_1,
                  driver: DRIVER_CODEX,
                  displayName: "Linked",
                  bindingGeneration: 1,
                  allowedExecutionModes: ["host"],
                  status: "active",
                },
                isInertBackupReference: false,
                pendingHostRevocation: false,
                locallyUnlinked: false,
                password: "nested-secret-password",
              } as unknown as Parameters<typeof grantStore.saveConsumerReference>[0];

              assertStoragePortabilityError(
                yield* Effect.exit(grantStore.saveHostedGrant(grantWithToken)),
              );
              assertStoragePortabilityError(
                yield* Effect.exit(grantStore.saveConsumerReference(consumerWithPassword)),
              );

              const opRows = yield* sql<{ readonly count: number }>`
                SELECT COUNT(*) AS count FROM portability_commit_operations
              `;
              const entryRows = yield* sql<{ readonly count: number }>`
                SELECT COUNT(*) AS count FROM portability_commit_entries
              `;
              const grantRows = yield* sql<{ readonly count: number }>`
                SELECT COUNT(*) AS count FROM linked_account_hosted_grants
              `;
              const refRows = yield* sql<{ readonly count: number }>`
                SELECT COUNT(*) AS count FROM linked_account_consumer_refs
              `;
              assert.strictEqual(opRows[0]!.count, 0);
              assert.strictEqual(entryRows[0]!.count, 0);
              assert.strictEqual(grantRows[0]!.count, 0);
              assert.strictEqual(refRows[0]!.count, 0);
            }).pipe(
              Effect.provide(
                Layer.mergeAll(sqliteImportJournalLayer, sqliteLinkedAccountGrantStoreLayer),
              ),
            ),
          );
        }),
      ).pipe(Effect.provide(NodeServices.layer)),
  );

  it.effect(
    "persists previous credential backups in ServerSecretStore across helper restarts without writing to SQLite",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const dir = yield* makeTempDbDir;
          const secretBytes = new TextEncoder().encode("previous-credential-payload");
          const target = {
            driver: DRIVER_CODEX,
            targetInstanceId: INSTANCE_PROMOTED,
            backupId: "backup:op-1:entry-1",
          };

          const makeSecretDeps = () =>
            ServerSecretStore.layer.pipe(
              Layer.provideMerge(ServerConfig.layerTest(dir, dir)),
              Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
            );

          // Save backup with first helper instance.
          yield* Effect.gen(function* () {
            const helper = yield* makeSecretStoreBindingBackupHelper();
            yield* helper.saveBackup({ ...target, credentials: secretBytes });
          }).pipe(Effect.provide(makeSecretDeps()));

          // Reload backup with fresh helper instance (simulating server restart).
          yield* Effect.gen(function* () {
            const helper = yield* makeSecretStoreBindingBackupHelper();
            const loaded = yield* helper.loadBackup(target);
            assert.isTrue(Option.isSome(loaded));
            assert.deepStrictEqual(Option.getOrThrow(loaded), secretBytes);
            yield* helper.discardBackup(target);
            const afterDiscard = yield* helper.loadBackup(target);
            assert.isTrue(Option.isNone(afterDiscard));
          }).pipe(Effect.provide(makeSecretDeps()));
        }),
      ).pipe(Effect.provide(NodeServices.layer)),
  );
});
