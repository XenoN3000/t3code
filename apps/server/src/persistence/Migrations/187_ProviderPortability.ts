import * as Effect from "effect/Effect";
import * as SqlClient from "effect/sql/SqlClient";

export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  yield* sql`
    CREATE TABLE IF NOT EXISTS portability_commit_operations (
      operation_id TEXT PRIMARY KEY,
      record_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `;
  yield* sql`
    CREATE TABLE IF NOT EXISTS portability_commit_entries (
      operation_id TEXT NOT NULL,
      archive_local_id TEXT NOT NULL,
      phase TEXT NOT NULL,
      target_instance_id TEXT,
      record_json TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (operation_id, archive_local_id)
    )
  `;
  yield* sql`
    CREATE INDEX IF NOT EXISTS portability_commit_entries_phase_idx
    ON portability_commit_entries(phase)
  `;
  yield* sql`
    CREATE TABLE IF NOT EXISTS linked_account_hosted_grants (
      grant_id TEXT PRIMARY KEY,
      host_environment_id TEXT NOT NULL,
      host_instance_id TEXT NOT NULL,
      consumer_environment_id TEXT NOT NULL,
      status TEXT NOT NULL,
      record_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `;
  yield* sql`
    CREATE INDEX IF NOT EXISTS linked_account_hosted_grants_host_env_status_idx
    ON linked_account_hosted_grants(host_environment_id, status)
  `;
  yield* sql`
    CREATE INDEX IF NOT EXISTS linked_account_hosted_grants_host_inst_status_idx
    ON linked_account_hosted_grants(host_instance_id, status)
  `;
  yield* sql`
    CREATE TABLE IF NOT EXISTS linked_account_consumer_refs (
      grant_id TEXT PRIMARY KEY,
      consumer_environment_id TEXT NOT NULL,
      host_environment_id TEXT NOT NULL,
      status TEXT NOT NULL,
      record_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `;
  yield* sql`
    CREATE INDEX IF NOT EXISTS linked_account_consumer_refs_consumer_env_status_idx
    ON linked_account_consumer_refs(consumer_environment_id, status)
  `;
  yield* sql`
    CREATE INDEX IF NOT EXISTS linked_account_consumer_refs_host_env_status_idx
    ON linked_account_consumer_refs(host_environment_id, status)
  `;
  yield* sql`
    CREATE TABLE IF NOT EXISTS linked_account_host_generations (
      generation_key TEXT PRIMARY KEY,
      host_environment_id TEXT,
      host_instance_id TEXT NOT NULL,
      generation INTEGER NOT NULL,
      updated_at TEXT NOT NULL
    )
  `;
  yield* sql`
    CREATE TABLE IF NOT EXISTS linked_account_revoked_tombstones (
      grant_id TEXT PRIMARY KEY,
      revoked_at TEXT NOT NULL
    )
  `;
});
