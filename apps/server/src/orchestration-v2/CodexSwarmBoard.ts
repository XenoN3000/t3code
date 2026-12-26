// oxlint-disable effecttsgo/node-builtin-import -- node:sqlite and node:fs read codex-swarm's SQLite state read-only.
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeSqlite from "node:sqlite";
import type {
  OrchestrationV2SwarmBoard,
  OrchestrationV2SwarmEdge,
  OrchestrationV2SwarmMember,
  OrchestrationV2SwarmMemberStatus,
  OrchestrationV2SwarmMessage,
  OrchestrationV2SwarmOverview,
} from "@t3tools/contracts/orchestrationV2";
import * as Effect from "effect/Effect";

const MAX_MESSAGES = 500;
const MAX_CANDIDATE_SESSIONS = 100;
const MAX_WORKSTREAMS = 25;
const MAX_SUMMARY_ITEMS = 10;
const ACTIVE_PHASES = new Set(["planning", "active", "paused", "verifying"]);
const PHASE_INDEX_BY_NAME: Readonly<Record<string, number>> = {
  planning: 1,
  active: 2,
  verifying: 3,
  verified: 4,
  complete: 5,
};

interface SessionRow {
  readonly id: string;
  readonly title: string;
  readonly goal: string;
  readonly phase: string;
  readonly repo_path: string;
  readonly updated_at: string;
}

interface MemberRow {
  readonly name: string;
  readonly role: string;
  readonly model: string;
  readonly state: string;
  readonly runner_handle: string | null;
  readonly wake_mode: string;
  readonly activity: string | null;
  readonly last_read_seq: number;
  readonly failure_message: string | null;
}

interface MessageRow {
  readonly seq: number;
  readonly channel: string;
  readonly author: string;
  readonly text: string;
  readonly mentions_json: string;
  readonly mention_all: number;
  readonly created_at: string;
}

interface TaskRow {
  readonly id: string;
  readonly title: string;
  readonly description: string;
  readonly owners_json: string;
  readonly state: string;
  readonly result_summary: string | null;
  readonly last_defect_summary: string | null;
}

interface WorktreeRow {
  readonly member: string;
  readonly conflict_files_json: string;
}

interface ApprovalRow {
  readonly id: string;
  readonly member: string;
  readonly kind: string;
  readonly summary: string;
}

interface VerificationRow {
  readonly id: number;
  readonly task_id: string | null;
  readonly verdict: string;
  readonly summary: string;
  readonly defects_json: string;
}

interface RecoveryEventRow {
  readonly id: number;
  readonly summary: string;
}

function resolveCodexSwarmStateHome(env: NodeJS.ProcessEnv = process.env): string {
  const fromEnv = env.CODEX_SWARM_HOME;
  if (fromEnv && fromEnv.trim().length > 0) {
    return NodePath.resolve(fromEnv.trim());
  }
  const xdg = env.XDG_STATE_HOME;
  const base =
    xdg && xdg.trim().length > 0 && NodePath.isAbsolute(xdg)
      ? xdg
      : NodePath.join(NodeOS.homedir(), ".local", "state");
  return NodePath.resolve(base, "codex-swarm");
}

function isRegularNonSymlink(filePath: string): boolean {
  try {
    const st = NodeFS.lstatSync(filePath);
    return !st.isSymbolicLink() && st.isFile();
  } catch {
    return false;
  }
}

function isDirNonSymlink(dirPath: string): boolean {
  try {
    const st = NodeFS.lstatSync(dirPath);
    return !st.isSymbolicLink() && st.isDirectory();
  } catch {
    return false;
  }
}

function openReadOnlyDb(stateHome: string): NodeSqlite.DatabaseSync | null {
  if (!isDirNonSymlink(stateHome)) return null;
  const dbPath = NodePath.join(stateHome, "swarm.sqlite");
  if (!isRegularNonSymlink(dbPath)) return null;
  try {
    return new NodeSqlite.DatabaseSync(dbPath, { readOnly: true });
  } catch {
    return null;
  }
}

function normalizePath(input: string): string {
  const resolved = NodePath.resolve(input);
  try {
    return NodeFS.realpathSync(resolved);
  } catch {
    return resolved.length > 1 ? resolved.replace(/\/+$/, "") : resolved;
  }
}

function parseStringArray(raw: string | null | undefined): Array<string> {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is string => typeof item === "string");
  } catch {
    return [];
  }
}

function mapMemberStatus(state: string): OrchestrationV2SwarmMemberStatus {
  if (state === "working" || state === "starting") return "working";
  if (state === "stopped" || state === "failed" || state === "retired") return "killed";
  return "waiting";
}

function mapWorkstreamState(state: string): string {
  if (state === "done" || state === "verified" || state === "complete") return "done";
  if (state === "in_progress" || state === "active") return "active";
  if (state === "verifying" || state === "review") return "review";
  if (state === "blocked") return "blocked";
  if (state === "failed" || state === "cancelled") return "failed";
  return "pending";
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildOverview(input: {
  readonly session: SessionRow;
  readonly head: number;
  readonly members: ReadonlyArray<MemberRow>;
  readonly tasks: ReadonlyArray<TaskRow>;
  readonly worktrees: ReadonlyArray<WorktreeRow>;
  readonly approvals: ReadonlyArray<ApprovalRow>;
  readonly verifications: ReadonlyArray<VerificationRow>;
  readonly recoveryEvents: ReadonlyArray<RecoveryEventRow>;
}): OrchestrationV2SwarmOverview {
  const doneCount = input.tasks.filter(
    (task) => task.state === "done" || task.state === "verified" || task.state === "complete",
  ).length;
  const headline =
    input.tasks.length > 0
      ? `${input.session.title}: ${input.session.phase} (${doneCount}/${input.tasks.length} tasks done)`
      : `${input.session.title}: ${input.session.phase}`;
  const phaseIndex = PHASE_INDEX_BY_NAME[input.session.phase] ?? null;

  const attention: Array<OrchestrationV2SwarmOverview["attention"][number]> = [];
  for (const approval of input.approvals) {
    attention.push({
      id: `approval:${approval.id}`,
      kind: "approval",
      severity: "high",
      title: approval.summary,
      why: `@${approval.member} (${approval.kind})`,
    });
  }
  for (const wt of input.worktrees) {
    const conflicts = parseStringArray(wt.conflict_files_json);
    if (conflicts.length === 0) continue;
    attention.push({
      id: `conflict:${wt.member}`,
      kind: "conflict",
      severity: "high",
      title: `Worktree conflict on @${wt.member}`,
      why: conflicts.join(", "),
    });
  }
  for (const member of input.members) {
    if (member.state !== "failed") continue;
    attention.push({
      id: `member:${member.name}`,
      kind: "failure",
      severity: "high",
      title: `@${member.name} failed`,
      why: member.failure_message ?? member.activity ?? "",
    });
  }
  for (const task of input.tasks) {
    if (task.state !== "blocked") continue;
    attention.push({
      id: `task:${task.id}`,
      kind: "blocked",
      severity: "med",
      title: task.title,
      why: task.last_defect_summary ?? "",
    });
  }

  const workstreams = input.tasks.slice(0, MAX_WORKSTREAMS).map((task) => ({
    id: task.id,
    title: task.title,
    owners: parseStringArray(task.owners_json),
    state: mapWorkstreamState(task.state),
    note: task.last_defect_summary ?? task.result_summary ?? task.description.slice(0, 140),
  }));

  const milestones: Array<OrchestrationV2SwarmOverview["milestones"][number]> = [];
  for (const task of input.tasks) {
    if (task.state === "done" || task.state === "verified" || task.state === "complete") {
      milestones.push({
        id: `task:${task.id}`,
        text: task.result_summary ? `${task.title}: ${task.result_summary}` : task.title,
      });
    }
    if (milestones.length >= MAX_SUMMARY_ITEMS) break;
  }
  for (const verification of input.verifications) {
    if (milestones.length >= MAX_SUMMARY_ITEMS) break;
    if (verification.verdict === "pass") {
      milestones.push({
        id: `verify:${verification.id}`,
        text: verification.summary,
      });
    }
  }

  const risks: Array<OrchestrationV2SwarmOverview["risks"][number]> = [];
  for (const verification of input.verifications) {
    if (risks.length >= MAX_SUMMARY_ITEMS) break;
    if (verification.verdict === "changes") {
      const defects = parseStringArray(verification.defects_json);
      risks.push({
        id: `verify:${verification.id}`,
        text:
          defects.length > 0
            ? `${verification.summary} (${defects.join("; ")})`
            : verification.summary,
      });
    }
  }
  for (const recovery of input.recoveryEvents) {
    if (risks.length >= MAX_SUMMARY_ITEMS) break;
    risks.push({
      id: `recovery:${recovery.id}`,
      text: recovery.summary,
    });
  }

  return {
    headline,
    phaseLabel: input.session.phase,
    phaseIndex,
    phaseTotal: phaseIndex !== null ? 5 : null,
    updatedAt: input.session.updated_at || null,
    asOfSeq: input.head,
    attention,
    workstreams,
    milestones,
    risks,
  };
}

function findMatchingSession(
  db: NodeSqlite.DatabaseSync,
  input: {
    readonly codexNativeIds: ReadonlyArray<string>;
    readonly candidateWorktreePaths: ReadonlyArray<string>;
    readonly candidateRepoPaths: ReadonlyArray<string>;
    readonly recentTurnItemTexts: ReadonlyArray<string>;
    readonly hasCodexProvider: boolean;
  },
): SessionRow | null {
  const selectSession = (sessionId: string): SessionRow | null =>
    (db
      .prepare(
        `SELECT id, title, goal, phase, repo_path, updated_at
           FROM sessions
          WHERE id = ?`,
      )
      .get(sessionId) as SessionRow | undefined) ?? null;

  if (input.codexNativeIds.length > 0) {
    const placeholders = input.codexNativeIds.map(() => "?").join(", ");
    const row = db
      .prepare(
        `SELECT s.id
           FROM members m
           JOIN sessions s ON s.id = m.session_id
          WHERE m.runner_handle IN (${placeholders})
          ORDER BY s.updated_at DESC
          LIMIT 1`,
      )
      .get(...input.codexNativeIds) as { id: string } | undefined;
    if (row) return selectSession(row.id);
  }

  if (input.candidateWorktreePaths.length > 0) {
    const targetPaths = new Set(input.candidateWorktreePaths.map(normalizePath));
    const rows = db
      .prepare(
        `SELECT w.session_id, w.path
           FROM worktrees w
           JOIN sessions s ON s.id = w.session_id
          ORDER BY s.updated_at DESC
          LIMIT 200`,
      )
      .all() as unknown as Array<{ session_id: string; path: string }>;
    for (const row of rows) {
      if (targetPaths.has(normalizePath(row.path))) {
        return selectSession(row.session_id);
      }
    }
  }

  if (input.recentTurnItemTexts.length > 0) {
    const recentSessions = db
      .prepare(
        `SELECT id, title, goal, phase, repo_path, updated_at
           FROM sessions
          ORDER BY updated_at DESC
          LIMIT ?`,
      )
      .all(MAX_CANDIDATE_SESSIONS) as unknown as Array<SessionRow>;
    const combined = input.recentTurnItemTexts.join("\n");
    for (const session of recentSessions) {
      if (session.id.length < 6) continue;
      const pattern = new RegExp(`(?<![A-Za-z0-9_-])${escapeRegExp(session.id)}(?![A-Za-z0-9_-])`);
      if (pattern.test(combined)) return session;
    }
  }

  if (input.hasCodexProvider && input.candidateRepoPaths.length > 0) {
    const targetRepos = new Set(input.candidateRepoPaths.map(normalizePath));
    const activeSessions = db
      .prepare(
        `SELECT id, title, goal, phase, repo_path, updated_at
           FROM sessions
          ORDER BY updated_at DESC
          LIMIT ?`,
      )
      .all(MAX_CANDIDATE_SESSIONS) as unknown as Array<SessionRow>;
    for (const session of activeSessions) {
      if (!ACTIVE_PHASES.has(session.phase)) continue;
      if (targetRepos.has(normalizePath(session.repo_path))) {
        return session;
      }
    }
  }

  return null;
}

/** Fast check used before loading recent turn items from the projection store. */
export const hasCodexSwarmSessions = Effect.fn("hasCodexSwarmSessions")(function* (
  stateHome: string = resolveCodexSwarmStateHome(),
): Effect.fn.Return<boolean> {
  return yield* Effect.sync(() => {
    const db = openReadOnlyDb(stateHome);
    if (!db) return false;
    try {
      const row = db.prepare(`SELECT 1 AS ok FROM sessions LIMIT 1`).get() as
        | { ok?: number }
        | undefined;
      return row?.ok === 1;
    } catch {
      return false;
    } finally {
      try {
        db.close();
      } catch {
        // ignore close failure
      }
    }
  });
});

/**
 * Reads a matching Codex Swarm session from `swarm.sqlite` into T3 Code's read-only
 * `OrchestrationV2SwarmBoard` shape. Returns `null` when no database or matching session exists.
 */
export const readCodexSwarmBoard = Effect.fn("readCodexSwarmBoard")(function* (input: {
  readonly stateHome?: string | undefined;
  readonly codexNativeIds: ReadonlyArray<string>;
  readonly candidateWorktreePaths: ReadonlyArray<string>;
  readonly candidateRepoPaths: ReadonlyArray<string>;
  readonly recentTurnItemTexts?: ReadonlyArray<string> | undefined;
  readonly hasCodexProvider: boolean;
}): Effect.fn.Return<OrchestrationV2SwarmBoard | null> {
  return yield* Effect.sync(() => {
    const db = openReadOnlyDb(input.stateHome ?? resolveCodexSwarmStateHome());
    if (!db) return null;
    try {
      const session = findMatchingSession(db, {
        codexNativeIds: input.codexNativeIds,
        candidateWorktreePaths: input.candidateWorktreePaths,
        candidateRepoPaths: input.candidateRepoPaths,
        recentTurnItemTexts: input.recentTurnItemTexts ?? [],
        hasCodexProvider: input.hasCodexProvider,
      });
      if (!session) return null;

      const memberRows = db
        .prepare(
          `SELECT name, role, model, state, runner_handle, wake_mode, activity, last_read_seq, failure_message
             FROM members
            WHERE session_id = ?
            ORDER BY name ASC`,
        )
        .all(session.id) as unknown as Array<MemberRow>;

      const totalRow = db
        .prepare(
          `SELECT COUNT(*) AS total, COALESCE(MAX(seq), 0) AS head FROM messages WHERE session_id = ?`,
        )
        .get(session.id) as { total?: number; head?: number } | undefined;
      const totalMessages = Number(totalRow?.total ?? 0);
      const head = Math.max(0, Math.trunc(Number(totalRow?.head ?? 0)));
      const truncated = totalMessages > MAX_MESSAGES;

      const messageRows = (
        db
          .prepare(
            `SELECT seq, channel, author, text, mentions_json, mention_all, created_at
               FROM messages
              WHERE session_id = ?
              ORDER BY seq DESC
              LIMIT ?`,
          )
          .all(session.id, MAX_MESSAGES) as unknown as Array<MessageRow>
      ).reverse();

      const channelRows = db
        .prepare(`SELECT name FROM channels WHERE session_id = ? ORDER BY name ASC`)
        .all(session.id) as unknown as Array<{ name: string }>;

      const turnRows = db
        .prepare(
          `SELECT member, COUNT(*) AS cnt
             FROM turns
            WHERE session_id = ?
            GROUP BY member`,
        )
        .all(session.id) as unknown as Array<{ member: string; cnt: number }>;
      const stepCounts = new Map<string, number>();
      for (const row of turnRows) {
        stepCounts.set(row.member, Math.max(0, Math.trunc(Number(row.cnt ?? 0))));
      }

      const postStatRows = db
        .prepare(
          `SELECT author, COUNT(*) AS cnt, MAX(seq) AS last_seq
             FROM messages
            WHERE session_id = ?
            GROUP BY author`,
        )
        .all(session.id) as unknown as Array<{ author: string; cnt: number; last_seq: number }>;
      const postCounts = new Map<string, number>();
      const lastPostSeqs = new Map<string, number>();
      for (const row of postStatRows) {
        postCounts.set(row.author, Math.max(0, Math.trunc(Number(row.cnt ?? 0))));
        lastPostSeqs.set(row.author, Math.max(0, Math.trunc(Number(row.last_seq ?? 0))));
      }

      const channels = ["main"];
      const channelSet = new Set(channels);
      for (const row of channelRows) {
        const ch = row.name.trim();
        if (ch && !channelSet.has(ch)) {
          channelSet.add(ch);
          channels.push(ch);
        }
      }

      const allMemberNames = memberRows.map((member) => member.name);
      const lastPostTimes = new Map<string, string | null>();
      const edgeStats = new Map<string, { direct: number; viaAll: number }>();

      const messages: Array<OrchestrationV2SwarmMessage> = messageRows.map((row) => {
        const channel = row.channel.trim() || "main";
        if (!channelSet.has(channel)) {
          channelSet.add(channel);
          channels.push(channel);
        }
        const mentions = parseStringArray(row.mentions_json);
        const all = row.mention_all === 1;
        const time = row.created_at || null;
        lastPostTimes.set(row.author, time);

        const directTargets = new Set(mentions);
        for (const target of directTargets) {
          if (target === row.author) continue;
          const key = `${row.author}\0${target}`;
          const prev = edgeStats.get(key) ?? { direct: 0, viaAll: 0 };
          prev.direct += 1;
          edgeStats.set(key, prev);
        }
        if (all) {
          for (const target of allMemberNames) {
            if (target === row.author || directTargets.has(target)) continue;
            const key = `${row.author}\0${target}`;
            const prev = edgeStats.get(key) ?? { direct: 0, viaAll: 0 };
            prev.viaAll += 1;
            edgeStats.set(key, prev);
          }
        }

        return {
          seq: Math.max(0, Math.trunc(row.seq)),
          agent: row.author,
          text: row.text,
          time,
          mentions,
          all,
          channel,
        };
      });

      const edges: Array<OrchestrationV2SwarmEdge> = [...edgeStats.entries()].map(
        ([key, counts]) => {
          const [from = "", to = ""] = key.split("\0");
          return {
            from,
            to,
            count: counts.direct + counts.viaAll,
            direct: counts.direct,
            viaAll: counts.viaAll,
          };
        },
      );

      const unreadStmt = db.prepare(
        `SELECT COUNT(*) AS cnt
           FROM messages
          WHERE session_id = ? AND seq > ? AND author != ?`,
      );
      const members: Array<OrchestrationV2SwarmMember> = memberRows.map((member) => {
        const unreadRow = unreadStmt.get(
          session.id,
          Math.max(0, Math.trunc(member.last_read_seq)),
          member.name,
        ) as { cnt?: number } | undefined;
        return {
          name: member.name,
          conversationId: member.runner_handle ?? "",
          role: member.role,
          model: member.model || null,
          status: mapMemberStatus(member.state),
          wakeMode: member.wake_mode || null,
          posts: postCounts.get(member.name) ?? 0,
          unread: Math.max(0, Math.trunc(Number(unreadRow?.cnt ?? 0))),
          steps: stepCounts.get(member.name) ?? 0,
          activity: member.activity ?? member.failure_message ?? null,
          lastPostSeq: lastPostSeqs.get(member.name) ?? 0,
          lastPostTime: lastPostTimes.get(member.name) ?? null,
        };
      });

      const tasks = db
        .prepare(
          `SELECT id, title, description, owners_json, state, result_summary, last_defect_summary
             FROM tasks
            WHERE session_id = ?
            ORDER BY updated_at DESC`,
        )
        .all(session.id) as unknown as Array<TaskRow>;

      const worktrees = db
        .prepare(
          `SELECT member, conflict_files_json
             FROM worktrees
            WHERE session_id = ?`,
        )
        .all(session.id) as unknown as Array<WorktreeRow>;

      const approvals = db
        .prepare(
          `SELECT id, member, kind, summary
             FROM approvals
            WHERE session_id = ? AND status = 'pending'
            ORDER BY created_at DESC`,
        )
        .all(session.id) as unknown as Array<ApprovalRow>;

      const verifications = db
        .prepare(
          `SELECT id, task_id, verdict, summary, defects_json
             FROM verifications
            WHERE session_id = ?
            ORDER BY id DESC
            LIMIT 20`,
        )
        .all(session.id) as unknown as Array<VerificationRow>;

      const recoveryEvents = db
        .prepare(
          `SELECT id, summary
             FROM recovery_events
            WHERE session_id = ?
            ORDER BY id DESC
            LIMIT 10`,
        )
        .all(session.id) as unknown as Array<RecoveryEventRow>;

      return {
        swarmId: session.id,
        title: session.title,
        head,
        members,
        messages,
        edges,
        channels,
        overview: buildOverview({
          session,
          head,
          members: memberRows,
          tasks,
          worktrees,
          approvals,
          verifications,
          recoveryEvents,
        }),
        truncated,
      };
    } catch {
      return null;
    } finally {
      try {
        db.close();
      } catch {
        // ignore close failure
      }
    }
  });
});
