import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import * as NodeSqlite from "node:sqlite";
import { expect, it, vi } from "@effect/vitest";
import {
  EventId,
  NodeId,
  ProjectId,
  ProviderThreadId,
  RunId,
  ThreadId,
  TurnItemId,
} from "@t3tools/contracts/baseSchemas";
import type { OrchestrationV2DomainEvent } from "@t3tools/contracts/orchestrationV2";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";

import * as ServerConfig from "../config.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import { resolveAntigravityInstanceDirectories } from "../provider/antigravityAuthSupport.ts";
import * as EventSink from "./EventSink.ts";
import * as ProjectStore from "./ProjectStore.ts";
import * as ProviderAdapterRegistry from "./ProviderAdapterRegistry.ts";
import * as SwarmBoardQuery from "./SwarmBoardQuery.ts";
import {
  makeDynamicToolItem,
  makeProviderThread,
  makeRun,
  makeThread,
  providerThreadUpdatedEvent,
  runEvent,
  threadCreatedEvent,
  turnItemUpdatedEvent,
} from "../../testkit/PersistenceFixtures.ts";
import * as ProviderReplayHarness from "../../testkit/ProviderReplayHarness.ts";

const instanceId = ProviderInstanceId.make("antigravity");
const driver = ProviderDriverKind.make("antigravity");
const modelSelection = { instanceId, model: "gemini-4-hydrogen-high" };
const parentThreadId = ThreadId.make("thread-swarm-parent");
const childThreadId = ThreadId.make("thread-swarm-child");
const missingThreadId = ThreadId.make("thread-swarm-missing");
const providerRootId = ProviderThreadId.make("provider-swarm-root");
const ROOT_SESSION = "7d40e54d-5977-4239-940b-246cdd81a12b";
const WORKER_SESSION = "a357bf27-2091-4589-dd1e-c49f7a816115";

function seedEvents(now: DateTime.Utc): Array<OrchestrationV2DomainEvent> {
  return [
    threadCreatedEvent(
      "swarm-board:parent",
      makeThread(parentThreadId, now, {
        providerInstanceId: instanceId,
        modelSelection,
        activeProviderThreadId: providerRootId,
      }),
      now,
    ),
    threadCreatedEvent(
      "swarm-board:child",
      makeThread(childThreadId, now, {
        providerInstanceId: instanceId,
        modelSelection,
        createdBy: "agent",
        creationSource: "provider",
        lineage: {
          parentThreadId,
          relationshipToParent: "subagent",
          rootThreadId: parentThreadId,
        },
      }),
      now,
    ),
    threadCreatedEvent(
      "swarm-board:missing",
      makeThread(missingThreadId, now, {
        providerInstanceId: instanceId,
        modelSelection,
      }),
      now,
    ),
    providerThreadUpdatedEvent(
      "swarm-board:provider-root",
      makeProviderThread(parentThreadId, providerRootId, now, {
        driver,
        providerInstanceId: instanceId,
        nativeThreadRef: { driver, nativeId: ROOT_SESSION, strength: "strong" },
      }),
      now,
    ),
  ];
}

it.layer(
  Layer.mergeAll(
    NodeServices.layer,
    NodeCrypto.layer,
    ServerConfig.layerTest(process.cwd(), { prefix: "swarm-board-query-" }).pipe(
      Layer.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
    ),
  ),
)("SwarmBoardQuery", (it) => {
  it.effect("reads roster, board posts, mention edges, overview, and child fallback", () =>
    Effect.gen(function* () {
      const config = yield* ServerConfig.ServerConfig;
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const now = yield* DateTime.now;
      const { profile } = yield* resolveAntigravityInstanceDirectories(config.stateDir, instanceId);

      const swarmDir = path.join(
        profile,
        "antigravity-acp",
        "brain",
        ROOT_SESSION,
        ".system_generated",
        "swarm",
      );
      const workerLogsDir = path.join(
        profile,
        "antigravity-acp",
        "brain",
        WORKER_SESSION,
        ".system_generated",
        "logs",
      );
      yield* fs.makeDirectory(swarmDir, { recursive: true });
      yield* fs.makeDirectory(workerLogsDir, { recursive: true });

      yield* fs.writeFileString(
        path.join(swarmDir, "members.json"),
        JSON.stringify({
          title: "Native Swarm Test",
          members: {
            coordinator: {
              conversation_id: ROOT_SESSION,
              role: "coordinator",
              model: "gemini-4-hydrogen-xhigh",
              wake_mode: "mentions",
              last_read_seq: 2,
              killed: false,
            },
            researcher: {
              conversation_id: WORKER_SESSION,
              role: "worker",
              model: "gemini-4-hydrogen-high",
              wake_mode: "working",
              last_read_seq: 1,
              killed: false,
            },
          },
        }),
      );

      yield* fs.writeFileString(
        path.join(swarmDir, "board.jsonl"),
        [
          JSON.stringify({
            seq: 1,
            agent: "coordinator",
            text: "@researcher Check the API schema.",
            time: "2026-12-15 16:30:00",
          }),
          JSON.stringify({
            seq: 2,
            agent: "researcher",
            text: "@all Schema looks clean, see #1.",
            time: "2026-12-15 16:31:00",
            channel: "findings",
          }),
        ].join("\n") + "\n",
      );

      yield* fs.writeFileString(
        path.join(swarmDir, "view.json"),
        JSON.stringify({
          as_of_seq: 2,
          headline: "API schema verified",
          phase: { label: "Review", index: 1, total: 2 },
          attention: [],
          workstreams: [
            {
              id: "ws-1",
              title: "Schema audit",
              owners: ["researcher"],
              state: "done",
              note: "Completed",
            },
          ],
          milestones: [{ id: "m-1", text: "Schema verified" }],
          risks: [],
        }),
      );

      yield* fs.writeFileString(
        path.join(workerLogsDir, "transcript.jsonl"),
        JSON.stringify({
          step_index: 2,
          type: "PLANNER_RESPONSE",
          status: "DONE",
          tool_calls: [{ name: "read_file" }],
        }) + "\n",
      );

      const runtime = ProviderReplayHarness.layerWithRegistry(
        { name: "swarm-board-query" },
        ProviderAdapterRegistry.layerFromAdapters([]),
        { databaseLayer: SqlitePersistence.layerMemory, runEffectWorker: false },
      );
      const layer = Layer.mergeAll(
        runtime,
        SwarmBoardQuery.layer.pipe(
          Layer.provide(
            Layer.mergeAll(
              runtime,
              ProjectStore.layer,
              Layer.succeed(ServerConfig.ServerConfig, config),
            ),
          ),
        ),
      ).pipe(Layer.provide(SqlitePersistence.layerMemory));

      const { fromParent, fromChild, fromMissing } = yield* Effect.gen(function* () {
        const sink = yield* EventSink.EventSinkV2;
        yield* sink.write({ events: seedEvents(now) });
        const query = yield* SwarmBoardQuery.SwarmBoardQuery;
        return {
          fromParent: yield* query.getSwarmBoard({ threadId: parentThreadId }),
          fromChild: yield* query.getSwarmBoard({ threadId: childThreadId }),
          fromMissing: yield* query.getSwarmBoard({ threadId: missingThreadId }),
        };
      }).pipe(Effect.provide(layer));

      expect(fromMissing.board).toBeNull();
      expect(fromParent.board).not.toBeNull();
      expect(fromChild.board?.swarmId).toBe(ROOT_SESSION);
      expect(fromParent.board?.title).toBe("Native Swarm Test");
      expect(fromParent.board?.head).toBe(2);
      expect(fromParent.board?.channels).toEqual(["main", "findings"]);
      expect(fromParent.board?.overview?.headline).toBe("API schema verified");
      expect(fromParent.board?.edges).toEqual(
        expect.arrayContaining([
          { from: "coordinator", to: "researcher", count: 1, direct: 1, viaAll: 0 },
          { from: "researcher", to: "coordinator", count: 1, direct: 0, viaAll: 1 },
        ]),
      );
      const researcher = fromParent.board?.members.find((m) => m.name === "researcher");
      expect(researcher?.status).toBe("working");
      expect(researcher?.steps).toBe(3);
      expect(researcher?.unread).toBe(1);
      expect(researcher?.activity).toBe("read_file");
    }),
  );

  it.effect(
    "reads Codex Swarm sessions by runner handle, turn item session id, worktree, and active repo",
    () =>
      Effect.gen(function* () {
        const config = yield* ServerConfig.ServerConfig;
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const now = yield* DateTime.now;
        const codexStateHome = path.join(config.stateDir, "codex-swarm-test-home");
        const activeRepoPath = path.join(config.stateDir, "repo-active");
        const doneRepoPath = path.join(config.stateDir, "repo-done");
        const worktreeMatchPath = path.join(config.stateDir, "wt-alpha");
        yield* fs.makeDirectory(codexStateHome, { recursive: true });
        yield* fs.makeDirectory(activeRepoPath, { recursive: true });
        yield* fs.makeDirectory(doneRepoPath, { recursive: true });
        yield* fs.makeDirectory(worktreeMatchPath, { recursive: true });

        const dbPath = path.join(codexStateHome, "swarm.sqlite");
        const db = new NodeSqlite.DatabaseSync(dbPath);
        try {
          db.exec(`
          CREATE TABLE sessions (id TEXT PRIMARY KEY, title TEXT NOT NULL, goal TEXT NOT NULL, phase TEXT NOT NULL, profile TEXT NOT NULL, repo_path TEXT NOT NULL, base_branch TEXT NOT NULL, board_epoch INTEGER NOT NULL DEFAULT 1, max_workers INTEGER NOT NULL DEFAULT 6, max_verify_retries INTEGER NOT NULL DEFAULT 3, paused_at TEXT, stall_json TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
          CREATE TABLE members (session_id TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, provider TEXT NOT NULL, route_via TEXT, model TEXT NOT NULL, reasoning_effort TEXT NOT NULL, state TEXT NOT NULL, workspace_mode TEXT NOT NULL, worktree_id TEXT, scope TEXT NOT NULL, channel TEXT NOT NULL DEFAULT 'main', current_task_id TEXT, runner_handle TEXT, runner_pid INTEGER, runner_pid_start_time TEXT, wake_mode TEXT NOT NULL DEFAULT 'mcp_pull', activity TEXT, token_hash TEXT NOT NULL, last_read_seq INTEGER NOT NULL DEFAULT 0, wait_since TEXT, last_nudged_seq INTEGER NOT NULL DEFAULT 0, last_park_blocked_seq INTEGER NOT NULL DEFAULT 0, last_seen_at TEXT, failure_kind TEXT, failure_message TEXT, failure_at TEXT, killed_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (session_id, name));
          CREATE TABLE tasks (id TEXT NOT NULL, session_id TEXT NOT NULL, thread_id TEXT, title TEXT NOT NULL, description TEXT NOT NULL, owners_json TEXT NOT NULL DEFAULT '[]', verifier TEXT, state TEXT NOT NULL, complexity TEXT NOT NULL, owned_globs_json TEXT NOT NULL DEFAULT '[]', verify_retries INTEGER NOT NULL DEFAULT 0, max_verify_retries INTEGER NOT NULL DEFAULT 3, result_summary TEXT, last_verdict TEXT, last_defect_summary TEXT, last_verify_seq INTEGER, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (session_id, id));
          CREATE TABLE channels (session_id TEXT NOT NULL, name TEXT NOT NULL, topic TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL, archived INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (session_id, name));
          CREATE TABLE messages (session_id TEXT NOT NULL, seq INTEGER NOT NULL, channel TEXT NOT NULL DEFAULT 'main', author TEXT NOT NULL, to_members_json TEXT NOT NULL DEFAULT '[]', kind TEXT NOT NULL, text TEXT NOT NULL, mentions_json TEXT NOT NULL DEFAULT '[]', mention_all INTEGER NOT NULL DEFAULT 0, channel_mentions_json TEXT NOT NULL DEFAULT '[]', tags_json TEXT NOT NULL DEFAULT '[]', reply_to_seq INTEGER, relayed_by TEXT, control_json TEXT, delivery_json TEXT, created_at TEXT NOT NULL, PRIMARY KEY (session_id, seq));
          CREATE TABLE turns (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, member TEXT NOT NULL, provider TEXT NOT NULL, runner_turn_id TEXT, state TEXT NOT NULL, started_at TEXT NOT NULL, ended_at TEXT, error_kind TEXT, error_text TEXT);
          CREATE TABLE worktrees (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, member TEXT NOT NULL, branch TEXT NOT NULL, path TEXT NOT NULL, base_ref TEXT NOT NULL, base_sha TEXT NOT NULL, head_sha TEXT, status TEXT NOT NULL, dirty_count INTEGER NOT NULL DEFAULT 0, changed_files_json TEXT NOT NULL DEFAULT '[]', conflict_files_json TEXT NOT NULL DEFAULT '[]', ahead INTEGER, behind INTEGER, merged INTEGER NOT NULL DEFAULT 0, preserved INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL);
          CREATE TABLE approvals (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, member TEXT NOT NULL, turn_id TEXT, kind TEXT NOT NULL, summary TEXT NOT NULL, command TEXT, target_path TEXT, status TEXT NOT NULL, decision_reason TEXT, created_at TEXT NOT NULL, resolved_at TEXT);
          CREATE TABLE verifications (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, task_id TEXT, scope TEXT NOT NULL, round INTEGER NOT NULL, verifier_member TEXT NOT NULL, verdict TEXT NOT NULL, summary TEXT NOT NULL, defects_json TEXT NOT NULL DEFAULT '[]', reopened_json TEXT NOT NULL DEFAULT '[]', board_seq INTEGER, created_at TEXT NOT NULL);
          CREATE TABLE recovery_events (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, kind TEXT NOT NULL, member TEXT, summary TEXT NOT NULL, error_kind TEXT, board_seq INTEGER, created_at TEXT NOT NULL);
        `);

          const ts = "2026-12-26T08:00:00.000Z";
          db.prepare(
            `INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, 1, 6, 3, NULL, NULL, ?, ?)`,
          ).run(
            "abcdef123456",
            "Codex Active Swarm",
            "Ship feature",
            "active",
            "balanced",
            activeRepoPath,
            "main",
            ts,
            ts,
          );
          db.prepare(
            `INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, 1, 6, 3, NULL, NULL, ?, ?)`,
          ).run(
            "fedcba654321",
            "Codex Done Swarm",
            "Finished task",
            "complete",
            "quality",
            doneRepoPath,
            "main",
            ts,
            ts,
          );

          db.prepare(
            `INSERT INTO members VALUES (?, ?, ?, 'codex', NULL, 'gpt-6-luna', 'medium', ?, 'worktree', NULL, 'core', 'main', 't1', ?, NULL, NULL, 'app_server', ?, 'hash', ?, NULL, 0, 0, NULL, NULL, NULL, NULL, NULL, ?, ?)`,
          ).run(
            "abcdef123456",
            "alpha",
            "worker",
            "working",
            "codex-native-alpha",
            "editing file",
            0,
            ts,
            ts,
          );
          db.prepare(
            `INSERT INTO members VALUES (?, ?, ?, 'codex', NULL, 'gpt-6-luna', 'low', ?, 'inherit', NULL, 'verify', 'main', NULL, NULL, NULL, NULL, 'app_server', NULL, 'hash', ?, NULL, 0, 0, NULL, NULL, NULL, NULL, NULL, ?, ?)`,
          ).run("abcdef123456", "verifier", "verifier", "waiting", 1, ts, ts);
          db.prepare(
            `INSERT INTO members VALUES (?, ?, ?, 'codex', NULL, 'gpt-6-luna', 'high', ?, 'inherit', NULL, 'lead', 'main', NULL, 'codex-native-done', NULL, NULL, 'app_server', NULL, 'hash', ?, NULL, 0, 0, NULL, NULL, NULL, NULL, NULL, ?, ?)`,
          ).run("fedcba654321", "coordinator", "coordinator", "stopped", 1, ts, ts);

          db.prepare(`INSERT INTO channels VALUES (?, ?, '', 'coordinator', 0, ?, ?)`).run(
            "abcdef123456",
            "review",
            ts,
            ts,
          );
          db.prepare(
            `INSERT INTO messages VALUES (?, ?, ?, ?, '[]', 'post', ?, ?, ?, '[]', '[]', NULL, NULL, NULL, NULL, ?)`,
          ).run(
            "abcdef123456",
            1,
            "main",
            "alpha",
            "@verifier ready for check",
            JSON.stringify(["verifier"]),
            0,
            ts,
          );
          db.prepare(
            `INSERT INTO messages VALUES (?, ?, ?, ?, '[]', 'post', ?, '[]', ?, '[]', '[]', NULL, NULL, NULL, NULL, ?)`,
          ).run("abcdef123456", 2, "review", "verifier", "@all checking now", 1, ts);

          db.prepare(
            `INSERT INTO turns VALUES ('turn-1', 'abcdef123456', 'alpha', 'codex', 'rt-1', 'completed', ?, ?, NULL, NULL)`,
          ).run(ts, ts);
          db.prepare(
            `INSERT INTO tasks VALUES ('t1', 'abcdef123456', NULL, 'Build API', 'Implement endpoint', '["alpha"]', 'verifier', 'in_progress', 'med', '["src/**"]', 0, 3, NULL, NULL, NULL, NULL, ?, ?)`,
          ).run(ts, ts);
          db.prepare(
            `INSERT INTO worktrees VALUES ('wt-1', 'abcdef123456', 'alpha', 'swarm/abcdef123456/alpha', ?, 'main', 'abc', 'def', 'conflict', 1, '[]', '["src/api.ts"]', 1, 0, 0, 0, ?)`,
          ).run(worktreeMatchPath, ts);
          db.prepare(
            `INSERT INTO approvals VALUES ('ap-1', 'abcdef123456', 'alpha', NULL, 'command', 'Run npm test', 'npm test', NULL, 'pending', NULL, ?, NULL)`,
          ).run(ts);
          db.prepare(
            `INSERT INTO verifications (session_id, task_id, scope, round, verifier_member, verdict, summary, defects_json, reopened_json, board_seq, created_at) VALUES ('abcdef123456', 't1', 'task', 1, 'verifier', 'changes', 'Missing null check', '["null guard"]', '[]', 2, ?)`,
          ).run(ts);
        } finally {
          db.close();
        }

        vi.stubEnv("CODEX_SWARM_HOME", codexStateHome);
        try {
          const codexInstanceId = ProviderInstanceId.make("codex");
          const codexDriver = ProviderDriverKind.make("codex");
          const codexModel = { instanceId: codexInstanceId, model: "gpt-6-luna" };
          const activeProjectId = ProjectId.make("project-codex-active");
          const doneProjectId = ProjectId.make("project-codex-done");
          const handleThreadId = ThreadId.make("thread-codex-handle");
          const worktreeThreadId = ThreadId.make("thread-codex-wt");
          const repoActiveThreadId = ThreadId.make("thread-codex-repo-active");
          const repoDoneThreadId = ThreadId.make("thread-codex-repo-done");
          const turnItemThreadId = ThreadId.make("thread-codex-turnitem");
          const ptHandle = ProviderThreadId.make("pt-codex-handle");
          const ptDone = ProviderThreadId.make("pt-codex-done");
          const runId = RunId.make("run-codex-turnitem");

          const runtime = ProviderReplayHarness.layerWithRegistry(
            { name: "swarm-board-query-codex" },
            ProviderAdapterRegistry.layerFromAdapters([]),
            { databaseLayer: SqlitePersistence.layerMemory, runEffectWorker: false },
          );
          const layer = Layer.mergeAll(
            runtime,
            ProjectStore.layer,
            SwarmBoardQuery.layer.pipe(
              Layer.provide(
                Layer.mergeAll(
                  runtime,
                  ProjectStore.layer,
                  Layer.succeed(ServerConfig.ServerConfig, config),
                ),
              ),
            ),
          ).pipe(Layer.provide(SqlitePersistence.layerMemory));

          const result = yield* Effect.gen(function* () {
            const projects = yield* ProjectStore.ProjectStoreV2;
            const isoNow = DateTime.formatIso(now);
            yield* projects.apply({
              sequence: 1,
              eventId: EventId.make("proj-active"),
              aggregateKind: "project",
              aggregateId: activeProjectId,
              occurredAt: isoNow,
              commandId: null,
              causationEventId: null,
              correlationId: null,
              metadata: {},
              type: "project.created",
              payload: {
                projectId: activeProjectId,
                title: "Active Repo",
                workspaceRoot: activeRepoPath,
                defaultModelSelection: codexModel,
                scripts: [],
                createdAt: isoNow,
                updatedAt: isoNow,
              },
            });
            yield* projects.apply({
              sequence: 2,
              eventId: EventId.make("proj-done"),
              aggregateKind: "project",
              aggregateId: doneProjectId,
              occurredAt: isoNow,
              commandId: null,
              causationEventId: null,
              correlationId: null,
              metadata: {},
              type: "project.created",
              payload: {
                projectId: doneProjectId,
                title: "Done Repo",
                workspaceRoot: doneRepoPath,
                defaultModelSelection: codexModel,
                scripts: [],
                createdAt: isoNow,
                updatedAt: isoNow,
              },
            });

            const sink = yield* EventSink.EventSinkV2;
            yield* sink.write({
              events: [
                threadCreatedEvent(
                  "codex-swarm:handle",
                  makeThread(handleThreadId, now, {
                    projectId: doneProjectId,
                    providerInstanceId: codexInstanceId,
                    modelSelection: codexModel,
                    activeProviderThreadId: ptHandle,
                  }),
                  now,
                ),
                providerThreadUpdatedEvent(
                  "codex-swarm:pt-handle",
                  makeProviderThread(handleThreadId, ptHandle, now, {
                    driver: codexDriver,
                    providerInstanceId: codexInstanceId,
                    nativeThreadRef: {
                      driver: codexDriver,
                      nativeId: "codex-native-alpha",
                      strength: "strong",
                    },
                  }),
                  now,
                ),
                threadCreatedEvent(
                  "codex-swarm:wt",
                  makeThread(worktreeThreadId, now, {
                    projectId: doneProjectId,
                    providerInstanceId: codexInstanceId,
                    modelSelection: codexModel,
                    worktreePath: worktreeMatchPath,
                  }),
                  now,
                ),
                threadCreatedEvent(
                  "codex-swarm:repo-active",
                  makeThread(repoActiveThreadId, now, {
                    projectId: activeProjectId,
                    providerInstanceId: codexInstanceId,
                    modelSelection: codexModel,
                    activeProviderThreadId: ptDone,
                  }),
                  now,
                ),
                providerThreadUpdatedEvent(
                  "codex-swarm:pt-active-repo",
                  makeProviderThread(repoActiveThreadId, ptDone, now, {
                    driver: codexDriver,
                    providerInstanceId: codexInstanceId,
                    nativeThreadRef: {
                      driver: codexDriver,
                      nativeId: "unrelated-native",
                      strength: "strong",
                    },
                  }),
                  now,
                ),
                threadCreatedEvent(
                  "codex-swarm:repo-done",
                  makeThread(repoDoneThreadId, now, {
                    projectId: doneProjectId,
                    providerInstanceId: codexInstanceId,
                    modelSelection: codexModel,
                  }),
                  now,
                ),
                threadCreatedEvent(
                  "codex-swarm:turnitem",
                  makeThread(turnItemThreadId, now, {
                    projectId: doneProjectId,
                    providerInstanceId: codexInstanceId,
                    modelSelection: codexModel,
                  }),
                  now,
                ),
                runEvent(
                  "codex-swarm:run",
                  "run.created",
                  makeRun(turnItemThreadId, runId, now, {
                    providerInstanceId: codexInstanceId,
                    modelSelection: codexModel,
                    providerThreadId: ptHandle,
                    rootNodeId: NodeId.make("node-codex-1"),
                  }),
                  now,
                ),
                turnItemUpdatedEvent(
                  "codex-swarm:item",
                  makeDynamicToolItem(turnItemThreadId, TurnItemId.make("item-codex-1"), now, {
                    runId,
                    nodeId: NodeId.make("node-codex-1"),
                    toolName: "mcp__swarm__swarm_status",
                    output: { sessionId: "fedcba654321" },
                  }),
                  now,
                ),
              ],
            });

            const query = yield* SwarmBoardQuery.SwarmBoardQuery;
            return {
              byHandle: yield* query.getSwarmBoard({ threadId: handleThreadId }),
              byWorktree: yield* query.getSwarmBoard({ threadId: worktreeThreadId }),
              byActiveRepo: yield* query.getSwarmBoard({ threadId: repoActiveThreadId }),
              byDoneRepo: yield* query.getSwarmBoard({ threadId: repoDoneThreadId }),
              byTurnItem: yield* query.getSwarmBoard({ threadId: turnItemThreadId }),
            };
          }).pipe(Effect.provide(layer));

          expect(result.byHandle.board?.swarmId).toBe("abcdef123456");
          expect(result.byHandle.board?.channels).toEqual(["main", "review"]);
          expect(result.byHandle.board?.head).toBe(2);
          expect(result.byHandle.board?.edges).toEqual(
            expect.arrayContaining([
              { from: "alpha", to: "verifier", count: 1, direct: 1, viaAll: 0 },
              { from: "verifier", to: "alpha", count: 1, direct: 0, viaAll: 1 },
            ]),
          );
          const alpha = result.byHandle.board?.members.find((m) => m.name === "alpha");
          expect(alpha?.status).toBe("working");
          expect(alpha?.steps).toBe(1);
          expect(alpha?.unread).toBe(1);
          expect(result.byHandle.board?.overview?.attention.map((item) => item.kind)).toEqual(
            expect.arrayContaining(["approval", "conflict"]),
          );
          expect(result.byHandle.board?.overview?.workstreams[0]?.state).toBe("active");
          expect(result.byHandle.board?.overview?.risks[0]?.text).toContain("null guard");
          expect(result.byWorktree.board?.swarmId).toBe("abcdef123456");
          expect(result.byActiveRepo.board?.swarmId).toBe("abcdef123456");
          expect(result.byDoneRepo.board).toBeNull();
          expect(result.byTurnItem.board?.swarmId).toBe("fedcba654321");
        } finally {
          vi.unstubAllEnvs();
        }
      }),
  );
});
