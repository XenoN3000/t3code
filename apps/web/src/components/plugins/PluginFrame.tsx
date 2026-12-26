import { scopeThreadRef } from "@t3tools/client-runtime/environment";
import { pluginAssetResource } from "@t3tools/client-runtime/plugins";
import {
  makePluginPanelHost,
  PluginBridgeHostError,
  type PluginPanelHost,
  type PluginPanelHostOptions,
  type PluginPanelStorage,
} from "@t3tools/client-runtime/plugins/host";
import { executeAtomQuery, squashAtomCommandFailure } from "@t3tools/client-runtime/state/runtime";
import {
  AuthFilesystemReadScope,
  AuthFilesystemWriteScope,
  AuthOrchestrationOperateScope,
  AuthTerminalOperateScope,
} from "@t3tools/contracts/auth";
import { ThreadId, type EnvironmentId, type ProjectId } from "@t3tools/contracts/baseSchemas";
import type { EditorId } from "@t3tools/contracts/editor";
import type { ScopedThreadRef } from "@t3tools/contracts/environment";
import type { PluginDescriptor, PluginId, PluginPanelDescriptor } from "@t3tools/contracts/plugin";
import { ProjectWriteFileError } from "@t3tools/contracts/project";
import {
  DEFAULT_PROVIDER_INTERACTION_MODE,
  DEFAULT_RUNTIME_MODE,
} from "@t3tools/contracts/providerPolicy";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { fileContentRevision } from "@t3tools/shared/fileContentRevision";
import { MCP_APP_COLOR_SCHEME_PARAM } from "@t3tools/shared/mcpApp";
import { isAbsolutePath } from "@t3tools/shared/path";
import {
  isAllowedPluginExternalUrl,
  PLUGIN_STORAGE_MAX_KEYS,
  type PluginBridgeHostContext,
  type PluginBridgeOpenFileParams,
  type PluginBridgeSendPromptParams,
  type PluginBridgeThemeSnapshot,
} from "@t3tools/shared/pluginBridge";
import { PLUGIN_IFRAME_SANDBOX } from "@t3tools/shared/pluginSandbox";
import { useAtomValue } from "@effect/atom-react";
import { mSource, msg, T, useGT, Var } from "gt-react";
import { useEffect, useRef, useState } from "react";

import { useLongLivedAssetUrl } from "~/assets/longLivedAssetUrls";
import { toastManager } from "~/components/ui/toast";
import { usePreferredEditor } from "~/editorPreferences";
import { useHtmlRenderTheme } from "~/hooks/useHtmlRenderTheme";
import { useStableCallback } from "~/hooks/useStableCallback";
import { useOwnerWindow } from "~/lib/ownerWindow";
import { cn, newMessageId } from "~/lib/utils";
import { readLocalApi } from "~/localApi";
import { useRightPanelStore } from "~/rightPanelStore";
import { appAtomRegistry } from "~/rpc/atomRegistry";
import { useProjects } from "~/state/entities";
import { useEnvironment } from "~/state/environments";
import { projectEnvironment } from "~/state/projects";
import { serverEnvironment } from "~/state/server";
import { readEnvironmentScope } from "~/state/session";
import { shellEnvironment } from "~/state/shell";
import { threadEnvironment } from "~/state/threads";
import { useAtomCommand } from "~/state/use-atom-command";
import { useOrchestrationCommand } from "~/state/use-orchestration-command";

export interface PluginFrameProps {
  readonly environmentId: EnvironmentId;
  readonly plugin: PluginDescriptor;
  readonly panel: PluginPanelDescriptor;
  readonly projectId?: ProjectId | null;
  readonly projectName?: string | null;
  readonly projectCwd?: string | null;
  readonly threadId?: ThreadId | null;
  readonly threadTitle?: string | null;
  readonly worktreePath?: string | null;
  readonly panelThreadRef?: ScopedThreadRef | null;
  readonly onOpenFile?: (params: PluginBridgeOpenFileParams) => Promise<void> | void;
  readonly onSendPrompt?:
    | ((params: PluginBridgeSendPromptParams) => Promise<void> | void)
    | undefined;
  readonly storage?: PluginPanelStorage;
  readonly className?: string;
}

export interface PluginSandboxFrameProps {
  readonly plugin: PluginDescriptor;
  readonly panel: PluginPanelDescriptor;
  readonly assetUrl: string | null;
  readonly assetFailed?: boolean;
  readonly themeSnapshot: PluginBridgeThemeSnapshot;
  readonly hostContext: PluginBridgeHostContext;
  readonly listProjects?: PluginPanelHostOptions["listProjects"];
  readonly showToast?: PluginPanelHostOptions["showToast"];
  readonly openFile?: PluginPanelHostOptions["openFile"];
  readonly sendPrompt?: PluginPanelHostOptions["sendPrompt"];
  readonly openExternal?: PluginPanelHostOptions["openExternal"];
  readonly workspaceListEntries?: PluginPanelHostOptions["workspaceListEntries"];
  readonly workspaceReadFile?: PluginPanelHostOptions["workspaceReadFile"];
  readonly workspaceWriteFile?: PluginPanelHostOptions["workspaceWriteFile"];
  readonly runCommand?: PluginPanelHostOptions["runCommand"];
  readonly storage?: PluginPanelStorage | undefined;
  readonly canOperateOrchestration?: (() => boolean) | undefined;
  readonly canReadFilesystem?: (() => boolean) | undefined;
  readonly canWriteFilesystem?: (() => boolean) | undefined;
  readonly canOperateTerminal?: (() => boolean) | undefined;
  readonly className?: string | undefined;
}

function readLocalStorageSafely(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

function listPrefixedKeys(storage: Storage, prefix: string): Array<string> {
  const keys: Array<string> = [];
  for (let index = 0; index < storage.length; index++) {
    const key = storage.key(index);
    if (key !== null && key.startsWith(prefix)) {
      keys.push(key.slice(prefix.length));
    }
  }
  return keys;
}

function createBrowserPluginStorage(pluginId: PluginId): PluginPanelStorage {
  const prefix = `t3code:plugin-storage:${pluginId}:`;
  return {
    get: (key) => {
      const storage = readLocalStorageSafely();
      if (storage === null) return null;
      try {
        return storage.getItem(`${prefix}${key}`);
      } catch {
        return null;
      }
    },
    set: (key, value) => {
      const storage = readLocalStorageSafely();
      if (storage === null) return;
      const keys = listPrefixedKeys(storage, prefix);
      if (!keys.includes(key) && keys.length >= PLUGIN_STORAGE_MAX_KEYS) {
        throw new Error(
          mSource(msg`Plugin storage key limit (${{ limit: PLUGIN_STORAGE_MAX_KEYS }}) reached.`),
        );
      }
      storage.setItem(`${prefix}${key}`, value);
    },
    delete: (key) => {
      const storage = readLocalStorageSafely();
      if (storage === null) return;
      try {
        storage.removeItem(`${prefix}${key}`);
      } catch {
        return;
      }
    },
    keys: () => {
      const storage = readLocalStorageSafely();
      if (storage === null) return [];
      try {
        return listPrefixedKeys(storage, prefix);
      } catch {
        return [];
      }
    },
  };
}

function joinWorkspacePath(baseDir: string, relativePath: string): string {
  const normalizedBase =
    baseDir.endsWith("/") || baseDir.endsWith("\\") ? baseDir.slice(0, -1) : baseDir;
  const separator = normalizedBase.includes("\\") && !normalizedBase.includes("/") ? "\\" : "/";
  const trimmedRelative = relativePath.replace(/^[./\\]+/, "");
  return trimmedRelative.length === 0
    ? normalizedBase
    : `${normalizedBase}${separator}${trimmedRelative}`;
}

export function PluginSandboxFrame({
  plugin,
  panel,
  assetUrl,
  assetFailed = false,
  themeSnapshot,
  hostContext,
  listProjects,
  showToast,
  openFile,
  sendPrompt,
  openExternal,
  workspaceListEntries,
  workspaceReadFile,
  workspaceWriteFile,
  runCommand,
  storage,
  canOperateOrchestration,
  canReadFilesystem,
  canWriteFilesystem,
  canOperateTerminal,
  className,
}: PluginSandboxFrameProps) {
  const gt = useGT();
  const view = useOwnerWindow();
  const [initialAppearanceState, setInitialAppearanceState] = useState<{
    readonly key: string;
    readonly appearance: "light" | "dark";
  } | null>(null);
  const frameKey = `${hostContext.environmentId}:${plugin.id}:${panel.id}:${assetUrl ?? ""}`;
  if (
    assetUrl !== null &&
    (initialAppearanceState === null || initialAppearanceState.key !== frameKey)
  ) {
    setInitialAppearanceState({ key: frameKey, appearance: themeSnapshot.theme });
  }

  const iframeSrc = (() => {
    if (assetUrl === null || initialAppearanceState === null) return null;
    try {
      const url = new URL(assetUrl, window.location.origin);
      if (url.protocol === "http:" || url.protocol === "https:") {
        url.searchParams.set(MCP_APP_COLOR_SCHEME_PARAM, initialAppearanceState.appearance);
      }
      return url.href;
    } catch {
      return assetUrl;
    }
  })();

  const hostRef = useRef<PluginPanelHost | null>(null);
  const readLive = useStableCallback(() => ({
    plugin,
    panel,
    storage,
    listProjects,
    showToast,
    openFile,
    sendPrompt,
    openExternal,
    workspaceListEntries,
    workspaceReadFile,
    workspaceWriteFile,
    runCommand,
    canOperateOrchestration,
    canReadFilesystem,
    canWriteFilesystem,
    canOperateTerminal,
    themeSnapshot,
    hostContext,
  }));

  const attachFrame = useStableCallback((frame: HTMLIFrameElement) => {
    const current = readLive();
    const resolvedStorage = current.storage ?? createBrowserPluginStorage(current.plugin.id);

    const host = makePluginPanelHost({
      pluginId: current.plugin.id,
      panelId: current.panel.id,
      grantedPermissions: () => readLive().plugin.permissions,
      post: (message) => {
        frame.contentWindow?.postMessage(message, "*");
      },
      getTheme: () => readLive().themeSnapshot,
      getContext: () => readLive().hostContext,
      ...(current.listProjects !== undefined
        ? {
            listProjects: () => {
              const fn = readLive().listProjects;
              if (fn === undefined) {
                throw new PluginBridgeHostError(
                  "UNSUPPORTED_IN_CONTEXT",
                  gt`Listing projects is unavailable in this host.`,
                );
              }
              return fn();
            },
          }
        : {}),
      showToast: async (params) => {
        const live = readLive();
        if (live.showToast !== undefined) {
          await live.showToast(params);
          return;
        }
        toastManager.add({
          type: params.tone ?? "info",
          title: params.title ?? live.plugin.name,
          description: params.message,
        });
      },
      openFile: async (params) => {
        const live = readLive();
        if (live.openFile !== undefined) {
          await live.openFile(params);
          return;
        }
        throw new Error(gt`Opening files is unavailable in this view.`);
      },
      sendPrompt: async (params) => {
        const live = readLive();
        if (live.sendPrompt !== undefined) {
          await live.sendPrompt(params);
          return;
        }
        throw new Error(gt`Sending prompts is unavailable in this view.`);
      },
      openExternal: async (params) => {
        if (!isAllowedPluginExternalUrl(params.url)) {
          throw new Error(gt`External plugin links must use http(s).`);
        }
        const live = readLive();
        if (live.openExternal !== undefined) {
          await live.openExternal(params);
          return;
        }
        const api = readLocalApi();
        if (api !== undefined) {
          await api.shell.openExternal(params.url);
          return;
        }
        view.open(params.url, "_blank", "noopener,noreferrer");
      },
      ...(current.workspaceListEntries !== undefined
        ? {
            workspaceListEntries: (params) => {
              const fn = readLive().workspaceListEntries;
              if (fn === undefined) {
                throw new PluginBridgeHostError(
                  "UNSUPPORTED_IN_CONTEXT",
                  gt`Listing workspace entries is unavailable in this host.`,
                );
              }
              return fn(params);
            },
          }
        : {}),
      ...(current.workspaceReadFile !== undefined
        ? {
            workspaceReadFile: (params) => {
              const fn = readLive().workspaceReadFile;
              if (fn === undefined) {
                throw new PluginBridgeHostError(
                  "UNSUPPORTED_IN_CONTEXT",
                  gt`Reading workspace files is unavailable in this host.`,
                );
              }
              return fn(params);
            },
          }
        : {}),
      ...(current.workspaceWriteFile !== undefined
        ? {
            workspaceWriteFile: (params) => {
              const fn = readLive().workspaceWriteFile;
              if (fn === undefined) {
                throw new PluginBridgeHostError(
                  "UNSUPPORTED_IN_CONTEXT",
                  gt`Writing workspace files is unavailable in this host.`,
                );
              }
              return fn(params);
            },
          }
        : {}),
      ...(current.runCommand !== undefined
        ? {
            runCommand: (params) => {
              const fn = readLive().runCommand;
              if (fn === undefined) {
                throw new PluginBridgeHostError(
                  "UNSUPPORTED_IN_CONTEXT",
                  gt`Running plugin commands is unavailable in this host.`,
                );
              }
              return fn(params);
            },
          }
        : {}),
      storage: resolvedStorage,
      canOperateOrchestration: () => readLive().canOperateOrchestration?.() ?? false,
      canReadFilesystem: () => readLive().canReadFilesystem?.() ?? false,
      canWriteFilesystem: () => readLive().canWriteFilesystem?.() ?? false,
      canOperateTerminal: () => readLive().canOperateTerminal?.() ?? false,
    });

    const handleMessage = (event: MessageEvent) => {
      if (event.source === null || event.source !== frame.contentWindow) return;
      void host.onMessage(event.data);
    };
    const handleLoad = () => {
      host.notifyThemeChanged(readLive().themeSnapshot);
      host.notifyContextChanged(readLive().hostContext);
    };

    hostRef.current = host;
    view.addEventListener("message", handleMessage);
    frame.addEventListener("load", handleLoad);
    return () => {
      view.removeEventListener("message", handleMessage);
      frame.removeEventListener("load", handleLoad);
      hostRef.current = null;
      host.dispose();
    };
  });

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- pushes live theme CSS variable updates to the sandboxed plugin iframe without reloading it
  useEffect(() => {
    hostRef.current?.notifyThemeChanged(themeSnapshot);
  }, [themeSnapshot]);

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- pushes active environment/project/thread context updates to the sandboxed plugin iframe
  useEffect(() => {
    hostRef.current?.notifyContextChanged(hostContext);
  }, [hostContext]);

  if (assetFailed) {
    return (
      <div className={cn("flex size-full items-center justify-center p-4 text-center", className)}>
        <p className="text-muted-foreground text-xs">
          <T>
            Unable to load <Var>{panel.title}</Var> (<Var>{plugin.name}</Var>)
          </T>
        </p>
      </div>
    );
  }

  if (iframeSrc === null) {
    return (
      <div className={cn("flex size-full items-center justify-center p-4", className)}>
        <p className="text-muted-foreground text-xs">
          <T>Loading plugin…</T>
        </p>
      </div>
    );
  }

  return (
    <iframe
      ref={attachFrame}
      src={iframeSrc}
      referrerPolicy="no-referrer"
      sandbox={PLUGIN_IFRAME_SANDBOX}
      title={gt`${{ plugin: plugin.name }}: ${{ panel: panel.title }}`}
      className={cn("block size-full border-0 bg-background", className)}
      style={{ colorScheme: themeSnapshot.theme }}
    />
  );
}

const decodeThreadId = Schema.decodeUnknownOption(ThreadId);
const isProjectWriteFileError = Schema.is(ProjectWriteFileError);

export function resolvePluginPromptTargetThreadId(
  requestedThreadId: string | undefined,
  activeThreadId: ThreadId | null,
): ThreadId | null {
  return requestedThreadId !== undefined
    ? Option.getOrNull(decodeThreadId(requestedThreadId))
    : activeThreadId;
}

export function PluginFrame({
  environmentId,
  plugin,
  panel,
  projectId = null,
  projectName = null,
  projectCwd = null,
  threadId = null,
  threadTitle = null,
  worktreePath = null,
  panelThreadRef = null,
  onOpenFile,
  onSendPrompt,
  storage,
  className,
}: PluginFrameProps) {
  const gt = useGT();
  const theme = useHtmlRenderTheme();
  const environment = useEnvironment(environmentId);
  const projects = useProjects();
  const serverConfig = useAtomValue(serverEnvironment.configValueAtom(environmentId));
  const availableEditors: ReadonlyArray<EditorId> = serverConfig?.availableEditors ?? [];
  const [preferredEditor] = usePreferredEditor(availableEditors);
  const openInEditor = useAtomCommand(shellEnvironment.openInEditor, { reportFailure: false });
  const writeProjectFile = useAtomCommand(projectEnvironment.writeFile, { reportFailure: false });
  const runPluginCommand = useAtomCommand(serverEnvironment.runPluginCommand, {
    reportFailure: false,
  });
  const startThreadTurn = useOrchestrationCommand(threadEnvironment.startTurn, {
    reportFailure: false,
  });
  const asset = useLongLivedAssetUrl(environmentId, pluginAssetResource(plugin.id, panel.entry));

  const themeSnapshot: PluginBridgeThemeSnapshot = {
    theme: theme.appearance,
    cssVariables: theme.variables,
  };
  const hostContext: PluginBridgeHostContext = {
    environmentId,
    ...(environment?.label !== undefined ? { environmentName: environment.label } : {}),
    ...(projectId !== null ? { projectId } : {}),
    ...(projectName !== null ? { projectName } : {}),
    ...(projectCwd !== null ? { projectCwd } : {}),
    ...(threadId !== null ? { threadId } : {}),
    ...(threadTitle !== null ? { threadTitle } : {}),
    ...(worktreePath !== null ? { worktreePath } : {}),
    theme: theme.appearance,
  };
  const baseCwd = worktreePath ?? projectCwd;

  return (
    <PluginSandboxFrame
      plugin={plugin}
      panel={panel}
      assetUrl={asset._tag === "Success" ? asset.url : null}
      assetFailed={asset._tag === "Failure"}
      themeSnapshot={themeSnapshot}
      hostContext={hostContext}
      storage={storage}
      className={className}
      canOperateOrchestration={() =>
        readEnvironmentScope(environmentId, AuthOrchestrationOperateScope)
      }
      canReadFilesystem={() => readEnvironmentScope(environmentId, AuthFilesystemReadScope)}
      canWriteFilesystem={() => readEnvironmentScope(environmentId, AuthFilesystemWriteScope)}
      canOperateTerminal={() => readEnvironmentScope(environmentId, AuthTerminalOperateScope)}
      listProjects={() =>
        projects
          .filter((entry) => entry.environmentId === environmentId)
          .map((entry) => ({
            projectId: entry.id,
            name: entry.title,
            cwd: entry.workspaceRoot,
          }))
      }
      workspaceListEntries={async ({ cwd, directoryPath }) => {
        const result = await executeAtomQuery(
          appAtomRegistry,
          projectEnvironment.listEntries({
            environmentId,
            input: {
              cwd,
              ...(directoryPath !== undefined ? { directoryPath } : {}),
            },
          }),
          { refresh: true, signal: AbortSignal.timeout(15_000) },
        );
        if (result._tag === "Failure") {
          throw squashAtomCommandFailure(result);
        }
        return result.value;
      }}
      workspaceReadFile={async ({ cwd, relativePath, allowMissing }) => {
        const result = await executeAtomQuery(
          appAtomRegistry,
          projectEnvironment.readFile({
            environmentId,
            input: {
              cwd,
              relativePath,
              ...(allowMissing !== undefined ? { allowMissing } : {}),
            },
          }),
          { refresh: true, signal: AbortSignal.timeout(15_000) },
        );
        if (result._tag === "Failure") {
          throw squashAtomCommandFailure(result);
        }
        const value = result.value;
        return {
          ...value,
          ...(value.exists !== false && !value.truncated
            ? { revision: fileContentRevision(value.contents) }
            : {}),
        };
      }}
      workspaceWriteFile={async ({ cwd, relativePath, contents, ifRevisions }) => {
        const result = await writeProjectFile({
          environmentId,
          input: {
            cwd,
            relativePath,
            contents,
            ...(ifRevisions !== undefined ? { ifRevisions } : {}),
          },
        });
        if (result._tag === "Failure") {
          const failure = squashAtomCommandFailure(result);
          if (isProjectWriteFileError(failure)) {
            if (failure.failure === "changed_on_disk") {
              throw new PluginBridgeHostError("CONFLICT", failure.message);
            }
            throw failure;
          }
          if (
            typeof failure === "object" &&
            failure !== null &&
            "failure" in failure &&
            failure.failure === "changed_on_disk"
          ) {
            const message =
              "message" in failure && typeof failure.message === "string"
                ? failure.message
                : gt`File changed on disk.`;
            throw new PluginBridgeHostError("CONFLICT", message);
          }
          throw failure instanceof Error ? failure : new Error(gt`Could not write file.`);
        }
        return result.value;
      }}
      runCommand={async ({ commandId, cwd, params }) => {
        const result = await runPluginCommand({
          environmentId,
          input: {
            pluginId: plugin.id,
            commandId,
            cwd,
            ...(params !== undefined ? { params } : {}),
          },
        });
        if (result._tag === "Failure") {
          throw squashAtomCommandFailure(result);
        }
        return result.value;
      }}
      openFile={async (params) => {
        if (onOpenFile !== undefined) {
          await onOpenFile(params);
          return;
        }
        const targetPanelRef =
          panelThreadRef ?? (threadId !== null ? scopeThreadRef(environmentId, threadId) : null);
        if (
          params.editor === undefined &&
          targetPanelRef !== null &&
          !isAbsolutePath(params.path)
        ) {
          useRightPanelStore.getState().openFile(targetPanelRef, params.path, params.line);
          return;
        }
        if (!readEnvironmentScope(environmentId, AuthOrchestrationOperateScope)) {
          throw new Error(gt`This connection cannot open files in an external editor.`);
        }
        const editor = params.editor ?? preferredEditor;
        if (editor === null) {
          throw new Error(gt`No available editor found to open this file.`);
        }
        const targetPath =
          isAbsolutePath(params.path) || baseCwd === null
            ? params.path
            : joinWorkspacePath(baseCwd, params.path);
        const result = await openInEditor({
          environmentId,
          input: {
            cwd: targetPath,
            editor,
            position:
              params.line === undefined
                ? {}
                : {
                    line: params.line,
                    ...(params.column === undefined ? {} : { column: params.column }),
                  },
          },
        });
        if (result._tag === "Failure") {
          const failure = squashAtomCommandFailure(result);
          throw failure instanceof Error ? failure : new Error(gt`Could not open file.`);
        }
      }}
      sendPrompt={async (params) => {
        if (
          onSendPrompt !== undefined &&
          (params.threadId === undefined || params.threadId === threadId)
        ) {
          await onSendPrompt(params);
          return;
        }
        if (!readEnvironmentScope(environmentId, AuthOrchestrationOperateScope)) {
          throw new Error(gt`This connection cannot send prompts to a thread.`);
        }
        const targetThreadId = resolvePluginPromptTargetThreadId(params.threadId, threadId);
        if (targetThreadId === null) {
          throw new Error(gt`Select or start a thread before sending a prompt.`);
        }
        const result = await startThreadTurn({
          environmentId,
          input: {
            threadId: targetThreadId,
            message: {
              messageId: newMessageId(),
              role: "user",
              text: params.text,
              attachments: [],
            },
            runtimeMode: DEFAULT_RUNTIME_MODE,
            interactionMode: DEFAULT_PROVIDER_INTERACTION_MODE,
            dispatchMode: "queue",
          },
        });
        if (result._tag === "Failure") {
          const failure = squashAtomCommandFailure(result);
          throw failure instanceof Error ? failure : new Error(gt`Could not send prompt.`);
        }
      }}
    />
  );
}
