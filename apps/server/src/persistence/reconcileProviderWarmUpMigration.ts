import * as Effect from "effect/Effect";
import * as Migrator from "effect/sql/Migrator";
import * as SqlClient from "effect/sql/SqlClient";

type MigrationRow = { readonly id: number; readonly name: string };

export const LEGACY_PROVIDER_WARM_UP_ID = 174;
export const PROVIDER_WARM_UP_MIGRATION_ID = 186;

const insertedMigrations = [
  [174, "DeletedThreadIndex", () => import("./Migrations/174_DeletedThreadIndex.ts")],
  [175, "RunProviderInstanceIndex", () => import("./Migrations/175_RunProviderInstanceIndex.ts")],
  [176, "WorkflowStepThreadIndexes", () => import("./Migrations/176_WorkflowStepThreadIndexes.ts")],
  [
    177,
    "ProviderAutoUpdateReleases",
    () => import("./Migrations/177_ProviderAutoUpdateReleases.ts"),
  ],
  [178, "ScheduledTaskCreatedFrom", () => import("./Migrations/178_ScheduledTaskCreatedFrom.ts")],
  [179, "ContextHandoffWindowIndex", () => import("./Migrations/179_ContextHandoffWindowIndex.ts")],
  [
    180,
    "ScopedMessageSearchThreadTriggers",
    () => import("./Migrations/180_ScopedMessageSearchThreadTriggers.ts"),
  ],
  [181, "RefreshEscapeSearchText", () => import("./Migrations/181_RefreshEscapeSearchText.ts")],
  [182, "WorkflowStepMessage", () => import("./Migrations/182_WorkflowStepMessage.ts")],
  [
    183,
    "DeletedThreadCleanupClaims",
    () => import("./Migrations/183_DeletedThreadCleanupClaims.ts"),
  ],
  [
    184,
    "LatestAuthoredMessageIndex",
    () => import("./Migrations/184_LatestAuthoredMessageIndex.ts"),
  ],
  [185, "FewerEventIndexWrites", () => import("./Migrations/185_FewerEventIndexWrites.ts")],
] as const;

// Earlier fork builds ran ProviderWarmUp as 174 before upstream claimed 174-185.
function providerWarmUpStatus(
  history: ReadonlyArray<MigrationRow>,
): "renumber" | "invalid" | undefined {
  const later = history.filter((row) => row.id >= LEGACY_PROVIDER_WARM_UP_ID);
  const legacy = later.find(
    (row) => row.id === LEGACY_PROVIDER_WARM_UP_ID && row.name === "ProviderWarmUp",
  );
  if (!legacy) return undefined;
  return later.length === 1 ? "renumber" : "invalid";
}

/** The history as startup's ProviderWarmUp renumbering leaves it, or null when startup rejects it. */
export function reconciledProviderWarmUpHistory(
  history: ReadonlyArray<MigrationRow>,
): ReadonlyArray<MigrationRow> | null {
  const status = providerWarmUpStatus(history);
  if (status === undefined) return history;
  if (status === "invalid") return null;
  return [
    ...history.filter((row) => row.id < LEGACY_PROVIDER_WARM_UP_ID),
    ...insertedMigrations.map(([id, name]) => ({ id, name })),
    { id: PROVIDER_WARM_UP_MIGRATION_ID, name: "ProviderWarmUp" },
  ];
}

export const reconcileProviderWarmUpMigration = Effect.fn("reconcileProviderWarmUpMigration")(
  function* () {
    const sql = yield* SqlClient.SqlClient;
    return yield* sql.withTransaction(
      Effect.gen(function* () {
        const tables = yield* sql`
          SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'effect_sql_migrations'
        `;
        if (tables.length === 0) return [];
        const history = yield* sql<{ readonly migration_id: number; readonly name: string }>`
          SELECT migration_id, name FROM effect_sql_migrations WHERE migration_id >= ${LEGACY_PROVIDER_WARM_UP_ID}
        `;
        const status = providerWarmUpStatus(
          history.map((row) => ({ id: row.migration_id, name: row.name })),
        );
        if (status === undefined) return [];
        if (status === "invalid") {
          return yield* new Migrator.MigrationError({
            kind: "BadState",
            message: "Cannot renumber 174_ProviderWarmUp with unexpected later migrations.",
          });
        }
        const executed: Array<readonly [number, string]> = [];
        for (const [id, name, load] of insertedMigrations) {
          const migration = yield* Effect.promise(load);
          yield* migration.default;
          executed.push([id, name]);
        }
        yield* sql`
          UPDATE effect_sql_migrations
          SET migration_id = ${PROVIDER_WARM_UP_MIGRATION_ID}
          WHERE migration_id = ${LEGACY_PROVIDER_WARM_UP_ID} AND name = 'ProviderWarmUp'
        `;
        for (const [id, name] of executed) {
          yield* sql`INSERT INTO effect_sql_migrations (migration_id, name) VALUES (${id}, ${name})`;
        }
        return executed;
      }),
    );
  },
);
