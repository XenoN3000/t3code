import {
  PLUGIN_MANIFEST_FILENAME,
  PluginCommandError,
  PluginCommandId,
  PluginId,
} from "@t3tools/contracts/plugin";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as Result from "effect/Result";
import * as Scope from "effect/Scope";

import * as ServerConfig from "../config.ts";
import * as EnvironmentPlugins from "../environmentPlugins.ts";
import { ServerSettingsService } from "../serverSettings.ts";
import * as KnownWorkspaces from "../workspace/KnownWorkspaces.ts";
import * as PluginCommandRunner from "./PluginCommandRunner.ts";

interface SeedPlugin {
  readonly files: Readonly<Record<string, string>>;
}

const makeRunnerHarness = <A, E>(
  seeds: Readonly<Record<string, SeedPlugin>>,
  body: (context: {
    readonly workspaceDir: string;
    readonly outsideDir: string;
  }) => Effect.Effect<
    A,
    E,
    | PluginCommandRunner.PluginCommandRunner
    | EnvironmentPlugins.EnvironmentPluginsService
    | FileSystem.FileSystem
    | Path.Path
    | Scope.Scope
  >,
  disabledPluginIds: ReadonlyArray<string> = [],
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3code-plugin-cmd-" });
    const pluginsDir = path.join(baseDir, "userdata", "plugins");
    const workspaceDir = path.join(baseDir, "workspace");
    const outsideDir = path.join(baseDir, "outside");
    yield* fs.makeDirectory(pluginsDir, { recursive: true });
    yield* fs.makeDirectory(workspaceDir, { recursive: true });
    yield* fs.makeDirectory(outsideDir, { recursive: true });

    for (const [pluginDirName, seed] of Object.entries(seeds)) {
      const dir = path.join(pluginsDir, pluginDirName);
      yield* fs.makeDirectory(dir, { recursive: true });
      for (const [relPath, contents] of Object.entries(seed.files)) {
        const fullPath = path.join(dir, relPath);
        yield* fs.makeDirectory(path.dirname(fullPath), { recursive: true });
        yield* fs.writeFileString(fullPath, contents);
      }
    }

    const realWorkspaceDir = yield* fs.realPath(workspaceDir);
    const knownWorkspacesLayer = Layer.succeed(
      KnownWorkspaces.KnownWorkspaces,
      KnownWorkspaces.KnownWorkspaces.of({
        contains: (realPath) =>
          Effect.succeed(KnownWorkspaces.isWithinRoot(path, realPath, realWorkspaceDir)),
        assertContains: (cwd) =>
          Effect.gen(function* () {
            const realCwd = yield* fs
              .realPath(path.resolve(cwd))
              .pipe(
                Effect.mapError(
                  (cause) => new KnownWorkspaces.UnknownWorkspaceError({ cwd, cause }),
                ),
              );
            if (!KnownWorkspaces.isWithinRoot(path, realCwd, realWorkspaceDir)) {
              return yield* new KnownWorkspaces.UnknownWorkspaceError({ cwd });
            }
          }),
      }),
    );

    const pluginsLayer = EnvironmentPlugins.layer.pipe(
      Layer.provideMerge(ServerConfig.layerTest(workspaceDir, baseDir)),
      Layer.provideMerge(
        ServerSettingsService.layerTest({
          disabledPluginIds: disabledPluginIds as never,
        }),
      ),
      Layer.provide(Layer.succeed(FileSystem.FileSystem, fs)),
    );

    const runnerLayer = PluginCommandRunner.layer.pipe(
      Layer.provideMerge(pluginsLayer),
      Layer.provideMerge(knownWorkspacesLayer),
    );

    return yield* body({ workspaceDir, outsideDir }).pipe(Effect.provide(runnerLayer));
  }).pipe(Effect.provide(NodeServices.layer));

describe("PluginCommandRunner", () => {
  it.live("executes valid command and returns non-zero exit code with stdout/stderr", () =>
    makeRunnerHarness(
      {
        "spec-cli": {
          files: {
            [PLUGIN_MANIFEST_FILENAME]: JSON.stringify({
              id: "spec-cli",
              name: "Spec CLI",
              version: "1.0.0",
              permissions: ["commands:run"],
              commands: [
                {
                  id: "check",
                  label: "Check",
                  command: "node",
                  baseArgs: [
                    "-e",
                    "process.stdout.write(JSON.stringify([process.argv.slice(1),process.cwd()]));process.stderr.write('warn');process.exit(1)",
                  ],
                  params: [
                    { name: "change", kind: "positional", format: "slug", required: true },
                    { name: "strict", kind: "flag", flag: "--strict", valueKind: "boolean" },
                  ],
                },
              ],
            }),
          },
        },
      },
      ({ workspaceDir }) =>
        Effect.gen(function* () {
          const runner = yield* PluginCommandRunner.PluginCommandRunner;
          const fs = yield* FileSystem.FileSystem;
          const result = yield* runner.run({
            pluginId: PluginId.make("spec-cli"),
            commandId: PluginCommandId.make("check"),
            cwd: workspaceDir,
            params: { change: "my-change", strict: true },
          });

          assert.equal(result.exitCode, 1);
          assert.equal(result.stderr, "warn");
          assert.equal(result.truncated, false);
          assert.equal(result.timedOut, false);
          assert.deepEqual(JSON.parse(result.stdout), [
            ["my-change", "--strict"],
            yield* fs.realPath(workspaceDir),
          ]);
        }),
    ),
  );

  it.effect("rejects unknown, disabled, unpermitted, and unknown-command requests", () =>
    makeRunnerHarness(
      {
        "disabled-plugin": {
          files: {
            [PLUGIN_MANIFEST_FILENAME]: JSON.stringify({
              id: "disabled-plugin",
              name: "Disabled",
              version: "1.0.0",
              permissions: ["commands:run"],
              commands: [{ id: "ping", label: "Ping", command: "node" }],
            }),
          },
        },
        "no-perm": {
          files: {
            [PLUGIN_MANIFEST_FILENAME]: JSON.stringify({
              id: "no-perm",
              name: "No Perm",
              version: "1.0.0",
              permissions: ["context:read"],
              commands: [{ id: "ping", label: "Ping", command: "node" }],
            }),
          },
        },
        "valid-plugin": {
          files: {
            [PLUGIN_MANIFEST_FILENAME]: JSON.stringify({
              id: "valid-plugin",
              name: "Valid",
              version: "1.0.0",
              permissions: ["commands:run"],
              commands: [
                {
                  id: "echo",
                  label: "Echo",
                  command: "node",
                  params: [{ name: "target", kind: "positional", format: "slug" }],
                },
              ],
            }),
          },
        },
      },
      ({ workspaceDir }) =>
        Effect.gen(function* () {
          const runner = yield* PluginCommandRunner.PluginCommandRunner;

          const missing = yield* runner
            .run({
              pluginId: PluginId.make("missing-plugin"),
              commandId: PluginCommandId.make("ping"),
              cwd: workspaceDir,
            })
            .pipe(Effect.result);
          assert.isTrue(Result.isFailure(missing));
          if (Result.isFailure(missing)) {
            assert.instanceOf(missing.failure, PluginCommandError);
            assert.equal(missing.failure.reason, "plugin_not_found");
          }

          const disabled = yield* runner
            .run({
              pluginId: PluginId.make("disabled-plugin"),
              commandId: PluginCommandId.make("ping"),
              cwd: workspaceDir,
            })
            .pipe(Effect.result);
          assert.isTrue(Result.isFailure(disabled));
          if (Result.isFailure(disabled)) {
            assert.equal(disabled.failure.reason, "plugin_disabled");
          }

          const denied = yield* runner
            .run({
              pluginId: PluginId.make("no-perm"),
              commandId: PluginCommandId.make("ping"),
              cwd: workspaceDir,
            })
            .pipe(Effect.result);
          assert.isTrue(Result.isFailure(denied));
          if (Result.isFailure(denied)) {
            assert.equal(denied.failure.reason, "permission_denied");
          }

          const unknownCommand = yield* runner
            .run({
              pluginId: PluginId.make("valid-plugin"),
              commandId: PluginCommandId.make("missing-cmd"),
              cwd: workspaceDir,
            })
            .pipe(Effect.result);
          assert.isTrue(Result.isFailure(unknownCommand));
          if (Result.isFailure(unknownCommand)) {
            assert.equal(unknownCommand.failure.reason, "command_not_found");
          }
        }),
      ["disabled-plugin"],
    ),
  );

  it.effect("rejects outside-root cwd and invalid/smuggled params before spawning", () =>
    makeRunnerHarness(
      {
        "spec-cli": {
          files: {
            [PLUGIN_MANIFEST_FILENAME]: JSON.stringify({
              id: "spec-cli",
              name: "Spec CLI",
              version: "1.0.0",
              permissions: ["commands:run"],
              commands: [
                {
                  id: "show",
                  label: "Show",
                  command: "node",
                  params: [{ name: "change", kind: "positional", format: "slug" }],
                },
              ],
            }),
          },
        },
      },
      ({ workspaceDir, outsideDir }) =>
        Effect.gen(function* () {
          const runner = yield* PluginCommandRunner.PluginCommandRunner;

          const outside = yield* runner
            .run({
              pluginId: PluginId.make("spec-cli"),
              commandId: PluginCommandId.make("show"),
              cwd: outsideDir,
              params: { change: "my-change" },
            })
            .pipe(Effect.result);
          assert.isTrue(Result.isFailure(outside));
          if (Result.isFailure(outside)) {
            assert.equal(outside.failure.reason, "workspace_denied");
          }

          const smuggled = yield* runner
            .run({
              pluginId: PluginId.make("spec-cli"),
              commandId: PluginCommandId.make("show"),
              cwd: workspaceDir,
              params: { change: "--force" },
            })
            .pipe(Effect.result);
          assert.isTrue(Result.isFailure(smuggled));
          if (Result.isFailure(smuggled)) {
            assert.equal(smuggled.failure.reason, "invalid_params");
          }

          const undeclared = yield* runner
            .run({
              pluginId: PluginId.make("spec-cli"),
              commandId: PluginCommandId.make("show"),
              cwd: workspaceDir,
              params: { unknownFlag: true },
            })
            .pipe(Effect.result);
          assert.isTrue(Result.isFailure(undeclared));
          if (Result.isFailure(undeclared)) {
            assert.equal(undeclared.failure.reason, "invalid_params");
          }
        }),
    ),
  );

  it.live("maps missing executable to executable_not_found", () =>
    makeRunnerHarness(
      {
        "missing-bin": {
          files: {
            [PLUGIN_MANIFEST_FILENAME]: JSON.stringify({
              id: "missing-bin",
              name: "Missing Bin",
              version: "1.0.0",
              permissions: ["commands:run"],
              commands: [
                {
                  id: "run",
                  label: "Run",
                  command: "t3-nonexistent-plugin-command-xyz",
                },
              ],
            }),
          },
        },
      },
      ({ workspaceDir }) =>
        Effect.gen(function* () {
          const runner = yield* PluginCommandRunner.PluginCommandRunner;
          const result = yield* runner
            .run({
              pluginId: PluginId.make("missing-bin"),
              commandId: PluginCommandId.make("run"),
              cwd: workspaceDir,
            })
            .pipe(Effect.result);

          assert.isTrue(Result.isFailure(result));
          if (Result.isFailure(result)) {
            assert.equal(result.failure.reason, "executable_not_found");
          }
        }),
    ),
  );

  it.live("truncates stdout and stderr past 1 MiB while draining the child cleanly", () =>
    makeRunnerHarness(
      {
        "noisy-cli": {
          files: {
            [PLUGIN_MANIFEST_FILENAME]: JSON.stringify({
              id: "noisy-cli",
              name: "Noisy CLI",
              version: "1.0.0",
              permissions: ["commands:run"],
              commands: [
                {
                  id: "flood",
                  label: "Flood",
                  command: "node",
                  baseArgs: [
                    "-e",
                    "process.stdout.write('a'.repeat(1024 * 1024 + 4096)); process.stderr.write('b'.repeat(1024 * 1024 + 2048));",
                  ],
                },
              ],
            }),
          },
        },
      },
      ({ workspaceDir }) =>
        Effect.gen(function* () {
          const runner = yield* PluginCommandRunner.PluginCommandRunner;
          const result = yield* runner.run({
            pluginId: PluginId.make("noisy-cli"),
            commandId: PluginCommandId.make("flood"),
            cwd: workspaceDir,
          });

          assert.equal(result.exitCode, 0);
          assert.equal(result.timedOut, false);
          assert.equal(result.truncated, true);
          assert.equal(Buffer.byteLength(result.stdout, "utf8"), 1024 * 1024);
          assert.equal(Buffer.byteLength(result.stderr, "utf8"), 1024 * 1024);
        }),
    ),
  );

  it.live("terminates timed-out commands and returns partial output with timedOut true", () =>
    makeRunnerHarness(
      {
        "slow-cli": {
          files: {
            [PLUGIN_MANIFEST_FILENAME]: JSON.stringify({
              id: "slow-cli",
              name: "Slow CLI",
              version: "1.0.0",
              permissions: ["commands:run"],
              commands: [
                {
                  id: "hang",
                  label: "Hang",
                  command: "node",
                  baseArgs: [
                    "-e",
                    "process.stdout.write('partial-out'); process.stderr.write('partial-err'); setTimeout(() => {}, 10000);",
                  ],
                  timeoutMs: 1_000,
                },
              ],
            }),
          },
        },
      },
      ({ workspaceDir }) =>
        Effect.gen(function* () {
          const runner = yield* PluginCommandRunner.PluginCommandRunner;
          const result = yield* runner.run({
            pluginId: PluginId.make("slow-cli"),
            commandId: PluginCommandId.make("hang"),
            cwd: workspaceDir,
          });

          assert.equal(result.exitCode, null);
          assert.equal(result.timedOut, true);
          assert.equal(result.truncated, false);
          assert.equal(result.stdout, "partial-out");
          assert.equal(result.stderr, "partial-err");
        }),
    ),
  );
});
