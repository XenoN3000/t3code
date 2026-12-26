import {
  PLUGIN_COMMAND_DEFAULT_TIMEOUT_MS,
  PLUGIN_COMMAND_MAX_TIMEOUT_MS,
  PLUGIN_COMMAND_MIN_TIMEOUT_MS,
  PluginCommandError,
  type PluginRunCommandInput,
  type PluginRunCommandResult,
  SAFE_PLUGIN_COMMAND_PATTERN,
} from "@t3tools/contracts/plugin";
import { buildPluginCommandArgv } from "@t3tools/shared/pluginManifest";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as PlatformError from "effect/PlatformError";
import * as Stream from "effect/Stream";
import * as ChildProcess from "effect/process/ChildProcess";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import * as EnvironmentPlugins from "../environmentPlugins.ts";
import * as KnownWorkspaces from "../workspace/KnownWorkspaces.ts";

const MAX_OUTPUT_BYTES_PER_STREAM = 1024 * 1024;
const FORCE_KILL_AFTER = Duration.seconds(1);

interface BoundedStreamBuffer {
  readonly chunks: Array<Uint8Array>;
  bytes: number;
  truncated: boolean;
}

const makeBoundedStreamBuffer = (): BoundedStreamBuffer => ({
  chunks: [],
  bytes: 0,
  truncated: false,
});

const appendBoundedChunk = (buffer: BoundedStreamBuffer, chunk: Uint8Array): void => {
  if (buffer.truncated || chunk.byteLength === 0) return;
  const remaining = MAX_OUTPUT_BYTES_PER_STREAM - buffer.bytes;
  if (remaining <= 0) {
    buffer.truncated = true;
    return;
  }
  const slice = chunk.byteLength > remaining ? chunk.subarray(0, remaining) : chunk;
  buffer.chunks.push(slice);
  buffer.bytes += slice.byteLength;
  if (chunk.byteLength > remaining) {
    buffer.truncated = true;
  }
};

const decodeBoundedBuffer = (buffer: BoundedStreamBuffer): string => {
  if (buffer.bytes === 0) return "";
  const combined = Buffer.concat(buffer.chunks, buffer.bytes);
  if (buffer.truncated) {
    try {
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(combined, {
        stream: true,
      });
    } catch {
      return combined.toString("utf8");
    }
  }
  return combined.toString("utf8");
};

const drainBoundedStream = (
  stream: Stream.Stream<Uint8Array, PlatformError.PlatformError>,
  buffer: BoundedStreamBuffer,
) =>
  stream.pipe(Stream.runForEach((chunk) => Effect.sync(() => appendBoundedChunk(buffer, chunk))));

const isExecutableNotFound = (cause: unknown): boolean => {
  if (PlatformError.isPlatformError(cause)) {
    if (cause.reason._tag === "NotFound") return true;
    const inner = cause.reason.cause;
    if (
      typeof inner === "object" &&
      inner !== null &&
      "code" in inner &&
      (inner as { readonly code?: unknown }).code === "ENOENT"
    ) {
      return true;
    }
  }
  return (
    typeof cause === "object" &&
    cause !== null &&
    "code" in cause &&
    (cause as { readonly code?: unknown }).code === "ENOENT"
  );
};

const mapSpawnError = (
  cause: unknown,
  context: {
    readonly pluginId: PluginRunCommandInput["pluginId"];
    readonly commandId: PluginRunCommandInput["commandId"];
    readonly executable: string;
  },
): PluginCommandError =>
  isExecutableNotFound(cause)
    ? new PluginCommandError({
        pluginId: context.pluginId,
        commandId: context.commandId,
        reason: "executable_not_found",
        message: `Executable '${context.executable}' was not found on the host.`,
        cause,
      })
    : new PluginCommandError({
        pluginId: context.pluginId,
        commandId: context.commandId,
        reason: "spawn_failed",
        message: `Failed to execute plugin command '${context.commandId}' (${context.executable}).`,
        cause,
      });

const executeBoundedCommand = Effect.fn("PluginCommandRunner.executeBoundedCommand")(
  function* (input: {
    readonly spawner: ChildProcessSpawner.ChildProcessSpawner["Service"];
    readonly pluginId: PluginRunCommandInput["pluginId"];
    readonly commandId: PluginRunCommandInput["commandId"];
    readonly executable: string;
    readonly argv: ReadonlyArray<string>;
    readonly cwd: string;
    readonly timeoutMs: number;
  }) {
    return yield* Effect.scoped(
      Effect.gen(function* () {
        const child = yield* input.spawner
          .spawn(
            ChildProcess.make(input.executable, input.argv, {
              cwd: input.cwd,
              stdin: "ignore",
              shell: false,
              forceKillAfter: FORCE_KILL_AFTER,
            }),
          )
          .pipe(
            Effect.mapError((cause) =>
              mapSpawnError(cause, {
                pluginId: input.pluginId,
                commandId: input.commandId,
                executable: input.executable,
              }),
            ),
            Effect.catchDefect((cause) =>
              Effect.fail(
                mapSpawnError(cause, {
                  pluginId: input.pluginId,
                  commandId: input.commandId,
                  executable: input.executable,
                }),
              ),
            ),
          );

        const stdoutBuffer = makeBoundedStreamBuffer();
        const stderrBuffer = makeBoundedStreamBuffer();

        const completedExitCode = yield* Effect.all(
          [
            drainBoundedStream(child.stdout, stdoutBuffer),
            drainBoundedStream(child.stderr, stderrBuffer),
            child.exitCode,
          ],
          { concurrency: "unbounded" },
        ).pipe(
          Effect.map(([, , exitCode]) => exitCode),
          Effect.timeoutOption(Duration.millis(input.timeoutMs)),
          Effect.mapError((cause) =>
            mapSpawnError(cause, {
              pluginId: input.pluginId,
              commandId: input.commandId,
              executable: input.executable,
            }),
          ),
        );

        if (Option.isNone(completedExitCode)) {
          yield* child.kill({ forceKillAfter: FORCE_KILL_AFTER }).pipe(Effect.ignore);
          return {
            exitCode: null,
            stdout: decodeBoundedBuffer(stdoutBuffer),
            stderr: decodeBoundedBuffer(stderrBuffer),
            truncated: stdoutBuffer.truncated || stderrBuffer.truncated,
            timedOut: true,
          } satisfies PluginRunCommandResult;
        }

        return {
          exitCode: completedExitCode.value,
          stdout: decodeBoundedBuffer(stdoutBuffer),
          stderr: decodeBoundedBuffer(stderrBuffer),
          truncated: stdoutBuffer.truncated || stderrBuffer.truncated,
          timedOut: false,
        } satisfies PluginRunCommandResult;
      }),
    );
  },
);

export class PluginCommandRunner extends Context.Service<
  PluginCommandRunner,
  {
    readonly run: (
      input: PluginRunCommandInput,
    ) => Effect.Effect<PluginRunCommandResult, PluginCommandError>;
  }
>()("t3/plugins/PluginCommandRunner") {}

const make = Effect.gen(function* () {
  const environmentPlugins = yield* EnvironmentPlugins.EnvironmentPluginsService;
  const knownWorkspaces = yield* KnownWorkspaces.KnownWorkspaces;
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;

  const run: PluginCommandRunner["Service"]["run"] = Effect.fn("PluginCommandRunner.run")(
    function* (input) {
      const catalog = yield* environmentPlugins.current;
      const plugin = catalog.plugins.find((candidate) => candidate.id === input.pluginId);
      if (plugin === undefined) {
        return yield* new PluginCommandError({
          pluginId: input.pluginId,
          commandId: input.commandId,
          reason: "plugin_not_found",
          message: `Plugin '${input.pluginId}' was not found.`,
        });
      }
      if (!plugin.enabled) {
        return yield* new PluginCommandError({
          pluginId: input.pluginId,
          commandId: input.commandId,
          reason: "plugin_disabled",
          message: `Plugin '${input.pluginId}' is disabled.`,
        });
      }
      if (!plugin.permissions.includes("commands:run")) {
        return yield* new PluginCommandError({
          pluginId: input.pluginId,
          commandId: input.commandId,
          reason: "permission_denied",
          message: `Plugin '${input.pluginId}' does not declare the 'commands:run' permission.`,
        });
      }
      const command = plugin.commands.find((candidate) => candidate.id === input.commandId);
      if (command === undefined) {
        return yield* new PluginCommandError({
          pluginId: input.pluginId,
          commandId: input.commandId,
          reason: "command_not_found",
          message: `Plugin '${input.pluginId}' does not declare command '${input.commandId}'.`,
        });
      }
      if (!SAFE_PLUGIN_COMMAND_PATTERN.test(command.command)) {
        return yield* new PluginCommandError({
          pluginId: input.pluginId,
          commandId: input.commandId,
          reason: "spawn_failed",
          message: `Plugin command '${input.commandId}' has an unsafe executable name.`,
        });
      }

      yield* knownWorkspaces.assertContains(input.cwd).pipe(
        Effect.catchTags({
          UnknownWorkspaceError: (cause) =>
            Effect.fail(
              new PluginCommandError({
                pluginId: input.pluginId,
                commandId: input.commandId,
                reason: "workspace_denied",
                message: "Target working directory is not within a known workspace.",
                cause,
              }),
            ),
        }),
      );

      const argvResult = buildPluginCommandArgv(command, input.params);
      if (!argvResult.ok) {
        return yield* new PluginCommandError({
          pluginId: input.pluginId,
          commandId: input.commandId,
          reason: "invalid_params",
          message: argvResult.message,
        });
      }

      const timeoutMs = Math.min(
        Math.max(
          command.timeoutMs ?? PLUGIN_COMMAND_DEFAULT_TIMEOUT_MS,
          PLUGIN_COMMAND_MIN_TIMEOUT_MS,
        ),
        PLUGIN_COMMAND_MAX_TIMEOUT_MS,
      );

      return yield* executeBoundedCommand({
        spawner,
        pluginId: input.pluginId,
        commandId: input.commandId,
        executable: command.command,
        argv: argvResult.argv,
        cwd: input.cwd,
        timeoutMs,
      });
    },
  );

  return PluginCommandRunner.of({ run });
});

export const layer = Layer.effect(PluginCommandRunner, make);
