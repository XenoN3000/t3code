import { mSource, msg } from "gt-i18n";
import type {
  PluginCommandId,
  PluginId,
  PluginPanelId,
  PluginPermission,
  PluginRunCommandParams,
  PluginRunCommandResult,
} from "@t3tools/contracts/plugin";
import {
  createPluginBridgeContextNotification,
  createPluginBridgeErrorResponse,
  createPluginBridgeSuccessResponse,
  createPluginBridgeThemeNotification,
  decodePluginBridgeRequest,
  hasPluginBridgePermission,
  isPluginBridgeMessageCandidate,
  PLUGIN_STORAGE_MAX_KEYS,
  type PluginBridgeErrorCode,
  type PluginBridgeHostContext,
  type PluginBridgeOpenExternalParams,
  type PluginBridgeOpenFileParams,
  type PluginBridgeRequestEnvelope,
  type PluginBridgeSendPromptParams,
  type PluginBridgeShowToastParams,
  type PluginBridgeThemeSnapshot,
  requiredPermissionForPluginBridgeMethod,
} from "@t3tools/shared/pluginBridge";

export interface PluginPanelStorage {
  readonly get: (key: string) => Promise<string | null> | string | null;
  readonly set: (key: string, value: string) => Promise<void> | void;
  readonly delete: (key: string) => Promise<void> | void;
  readonly keys: () => Promise<ReadonlyArray<string>> | ReadonlyArray<string>;
}

export interface PluginPanelProjectSummary {
  readonly projectId: string;
  readonly name: string;
  readonly cwd: string;
}

// oxlint-disable-next-line effecttsgo/extends-native-error -- Thrown across Promise/sync host callbacks rather than Effect failure channels.
export class PluginBridgeHostError extends Error {
  readonly code: PluginBridgeErrorCode;

  constructor(code: PluginBridgeErrorCode, message: string) {
    super(message);
    this.name = "PluginBridgeHostError";
    this.code = code;
  }
}

export interface PluginPanelHostOptions {
  readonly pluginId: PluginId;
  readonly panelId: PluginPanelId;
  readonly grantedPermissions:
    | ReadonlyArray<PluginPermission>
    | (() => ReadonlyArray<PluginPermission>);
  readonly post: (message: unknown) => void;
  readonly getTheme: () => PluginBridgeThemeSnapshot;
  readonly getContext: () => PluginBridgeHostContext;
  readonly listProjects?: () =>
    | Promise<ReadonlyArray<PluginPanelProjectSummary>>
    | ReadonlyArray<PluginPanelProjectSummary>;
  readonly showToast?: (params: PluginBridgeShowToastParams) => Promise<void> | void;
  readonly openFile?: (params: PluginBridgeOpenFileParams) => Promise<void> | void;
  readonly sendPrompt?: (params: PluginBridgeSendPromptParams) => Promise<void> | void;
  readonly openExternal?: (params: PluginBridgeOpenExternalParams) => Promise<void> | void;
  readonly workspaceListEntries?: (params: {
    readonly cwd: string;
    readonly directoryPath?: string;
  }) => Promise<unknown> | unknown;
  readonly workspaceReadFile?: (params: {
    readonly cwd: string;
    readonly relativePath: string;
    readonly allowMissing?: boolean;
  }) => Promise<unknown> | unknown;
  readonly workspaceWriteFile?: (params: {
    readonly cwd: string;
    readonly relativePath: string;
    readonly contents: string;
    readonly ifRevisions?: ReadonlyArray<string>;
  }) => Promise<unknown> | unknown;
  readonly runCommand?: (params: {
    readonly commandId: PluginCommandId;
    readonly cwd: string;
    readonly params?: PluginRunCommandParams;
  }) => Promise<PluginRunCommandResult> | PluginRunCommandResult;
  readonly storage?: PluginPanelStorage;
  readonly canOperateOrchestration?: () => boolean;
  readonly canReadFilesystem?: () => boolean;
  readonly canWriteFilesystem?: () => boolean;
  readonly canOperateTerminal?: () => boolean;
}

export interface PluginPanelHost {
  readonly onMessage: (rawData: unknown) => Promise<void>;
  readonly notifyThemeChanged: (theme: PluginBridgeThemeSnapshot) => void;
  readonly notifyContextChanged: (context: PluginBridgeHostContext) => void;
  readonly dispose: () => void;
}

export function createMemoryPluginPanelStorage(): PluginPanelStorage {
  const store = new Map<string, string>();
  return {
    get: (key) => store.get(key) ?? null,
    set: (key, value) => {
      if (!store.has(key) && store.size >= PLUGIN_STORAGE_MAX_KEYS) {
        throw new Error(
          mSource(msg`Plugin storage key limit (${{ limit: PLUGIN_STORAGE_MAX_KEYS }}) reached.`),
        );
      }
      store.set(key, value);
    },
    delete: (key) => {
      store.delete(key);
    },
    keys: () => Array.from(store.keys()),
  };
}

function errorMessage(error: unknown): string {
  return error instanceof Error && error.message.trim().length > 0
    ? error.message.trim()
    : mSource(msg("Plugin host request failed."));
}

type DispatchOutcome =
  | { readonly _tag: "ok"; readonly result: unknown }
  | {
      readonly _tag: "error";
      readonly code: PluginBridgeErrorCode;
      readonly message: string;
    };

export function makePluginPanelHost(options: PluginPanelHostOptions): PluginPanelHost {
  let disposed = false;
  const storage = options.storage ?? createMemoryPluginPanelStorage();
  const readGrantedPermissions = (): ReadonlyArray<PluginPermission> =>
    typeof options.grantedPermissions === "function"
      ? options.grantedPermissions()
      : options.grantedPermissions;

  const postIfLive = (message: unknown) => {
    if (!disposed) {
      options.post(message);
    }
  };

  const replyError = (
    id: string,
    code: PluginBridgeErrorCode,
    message: string,
    missingPermission?: PluginPermission,
  ) => {
    postIfLive(
      createPluginBridgeErrorResponse(id, {
        code,
        message,
        ...(missingPermission === undefined ? {} : { missingPermission }),
      }),
    );
  };

  const resolveCwd = (requestedCwd: string | undefined): string | null => {
    const trimmed = requestedCwd?.trim();
    if (trimmed) {
      return trimmed;
    }
    const context = options.getContext();
    const candidate = context.worktreePath?.trim() || context.projectCwd?.trim();
    return candidate ? candidate : null;
  };

  const dispatchRequest = async (req: PluginBridgeRequestEnvelope): Promise<DispatchOutcome> => {
    switch (req.method) {
      case "ping":
        return {
          _tag: "ok",
          result: {
            pluginId: options.pluginId,
            panelId: options.panelId,
            permissions: readGrantedPermissions(),
          },
        };
      case "getTheme":
        return { _tag: "ok", result: options.getTheme() };
      case "getContext":
        return { _tag: "ok", result: options.getContext() };
      case "listProjects":
        if (options.listProjects === undefined) {
          return {
            _tag: "error",
            code: "UNSUPPORTED_IN_CONTEXT",
            message: mSource(msg("Listing projects is unavailable in this host.")),
          };
        }
        return { _tag: "ok", result: { projects: await options.listProjects() } };
      case "showToast":
        if (options.showToast === undefined) {
          return {
            _tag: "error",
            code: "UNSUPPORTED_IN_CONTEXT",
            message: mSource(msg("Toast notifications are unavailable in this host.")),
          };
        }
        await options.showToast(req.params);
        return { _tag: "ok", result: { shown: true } };
      case "openFile":
        if (options.openFile === undefined) {
          return {
            _tag: "error",
            code: "UNSUPPORTED_IN_CONTEXT",
            message: mSource(msg("Opening files is unavailable in this host.")),
          };
        }
        await options.openFile(req.params);
        return { _tag: "ok", result: { opened: true } };
      case "sendPrompt":
        if (options.canOperateOrchestration?.() === false) {
          return {
            _tag: "error",
            code: "PERMISSION_DENIED",
            message: mSource(msg("Current session lacks orchestration:operate scope.")),
          };
        }
        if (options.sendPrompt === undefined) {
          return {
            _tag: "error",
            code: "UNSUPPORTED_IN_CONTEXT",
            message: mSource(msg("Sending prompts is unavailable in this host.")),
          };
        }
        await options.sendPrompt(req.params);
        return { _tag: "ok", result: { sent: true } };
      case "openExternal":
        if (options.openExternal === undefined) {
          return {
            _tag: "error",
            code: "UNSUPPORTED_IN_CONTEXT",
            message: mSource(msg("Opening external URLs is unavailable in this host.")),
          };
        }
        await options.openExternal(req.params);
        return { _tag: "ok", result: { opened: true } };
      case "storageGet":
        return { _tag: "ok", result: { value: await storage.get(req.params.key) } };
      case "storageSet": {
        const existingKeys = await storage.keys();
        if (
          !existingKeys.includes(req.params.key) &&
          existingKeys.length >= PLUGIN_STORAGE_MAX_KEYS
        ) {
          return {
            _tag: "error",
            code: "INVALID_ARGUMENT",
            message: mSource(
              msg`Plugin storage key limit (${{ limit: PLUGIN_STORAGE_MAX_KEYS }}) reached.`,
            ),
          };
        }
        await storage.set(req.params.key, req.params.value);
        return { _tag: "ok", result: { saved: true } };
      }
      case "storageDelete":
        await storage.delete(req.params.key);
        return { _tag: "ok", result: { deleted: true } };
      case "storageKeys":
        return { _tag: "ok", result: { keys: await storage.keys() } };
      case "workspaceListEntries": {
        if (options.canReadFilesystem?.() === false) {
          return {
            _tag: "error",
            code: "PERMISSION_DENIED",
            message: mSource(msg("Current session lacks filesystem:read scope.")),
          };
        }
        if (options.workspaceListEntries === undefined) {
          return {
            _tag: "error",
            code: "UNSUPPORTED_IN_CONTEXT",
            message: mSource(msg("Listing workspace entries is unavailable in this host.")),
          };
        }
        const cwd = resolveCwd(req.params.cwd);
        if (cwd === null) {
          return {
            _tag: "error",
            code: "INVALID_ARGUMENT",
            message: mSource(msg("No active workspace root is available for this request.")),
          };
        }
        return {
          _tag: "ok",
          result: await options.workspaceListEntries({
            cwd,
            ...(req.params.directoryPath !== undefined
              ? { directoryPath: req.params.directoryPath }
              : {}),
          }),
        };
      }
      case "workspaceReadFile": {
        if (options.canReadFilesystem?.() === false) {
          return {
            _tag: "error",
            code: "PERMISSION_DENIED",
            message: mSource(msg("Current session lacks filesystem:read scope.")),
          };
        }
        if (options.workspaceReadFile === undefined) {
          return {
            _tag: "error",
            code: "UNSUPPORTED_IN_CONTEXT",
            message: mSource(msg("Reading workspace files is unavailable in this host.")),
          };
        }
        const cwd = resolveCwd(req.params.cwd);
        if (cwd === null) {
          return {
            _tag: "error",
            code: "INVALID_ARGUMENT",
            message: mSource(msg("No active workspace root is available for this request.")),
          };
        }
        return {
          _tag: "ok",
          result: await options.workspaceReadFile({
            cwd,
            relativePath: req.params.relativePath,
            ...(req.params.allowMissing !== undefined
              ? { allowMissing: req.params.allowMissing }
              : {}),
          }),
        };
      }
      case "workspaceWriteFile": {
        if (options.canWriteFilesystem?.() === false) {
          return {
            _tag: "error",
            code: "PERMISSION_DENIED",
            message: mSource(msg("Current session lacks filesystem:write scope.")),
          };
        }
        if (options.workspaceWriteFile === undefined) {
          return {
            _tag: "error",
            code: "UNSUPPORTED_IN_CONTEXT",
            message: mSource(msg("Writing workspace files is unavailable in this host.")),
          };
        }
        const cwd = resolveCwd(req.params.cwd);
        if (cwd === null) {
          return {
            _tag: "error",
            code: "INVALID_ARGUMENT",
            message: mSource(msg("No active workspace root is available for this request.")),
          };
        }
        return {
          _tag: "ok",
          result: await options.workspaceWriteFile({
            cwd,
            relativePath: req.params.relativePath,
            contents: req.params.contents,
            ...(req.params.ifRevisions !== undefined
              ? { ifRevisions: req.params.ifRevisions }
              : {}),
          }),
        };
      }
      case "runCommand": {
        if (options.canOperateTerminal?.() === false) {
          return {
            _tag: "error",
            code: "PERMISSION_DENIED",
            message: mSource(msg("Current session lacks terminal:operate scope.")),
          };
        }
        if (options.runCommand === undefined) {
          return {
            _tag: "error",
            code: "UNSUPPORTED_IN_CONTEXT",
            message: mSource(msg("Running plugin commands is unavailable in this host.")),
          };
        }
        const cwd = resolveCwd(req.params.cwd);
        if (cwd === null) {
          return {
            _tag: "error",
            code: "INVALID_ARGUMENT",
            message: mSource(msg("No active workspace root is available for this request.")),
          };
        }
        return {
          _tag: "ok",
          result: await options.runCommand({
            commandId: req.params.commandId,
            cwd,
            ...(req.params.params !== undefined ? { params: req.params.params } : {}),
          }),
        };
      }
    }
  };

  return {
    onMessage: async (rawData) => {
      if (disposed || !isPluginBridgeMessageCandidate(rawData) || rawData.kind !== "request") {
        return;
      }
      const req = decodePluginBridgeRequest(rawData);
      if (req === undefined) {
        const rawRecord = rawData as Record<string, unknown>;
        const candidateId = typeof rawRecord.id === "string" ? rawRecord.id : "unknown";
        replyError(
          candidateId,
          "INVALID_REQUEST",
          mSource(msg("Malformed plugin bridge request.")),
        );
        return;
      }

      const grantedPermissions = readGrantedPermissions();
      const requiredPermission = requiredPermissionForPluginBridgeMethod(req.method);
      if (!hasPluginBridgePermission(grantedPermissions, req.method)) {
        replyError(
          req.id,
          "PERMISSION_DENIED",
          mSource(
            msg`Plugin '${{ pluginId: options.pluginId }}' is missing required permission '${{ permission: requiredPermission ?? "" }}'.`,
          ),
          requiredPermission ?? undefined,
        );
        return;
      }

      try {
        const outcome = await dispatchRequest(req);
        if (outcome._tag === "error") {
          replyError(req.id, outcome.code, outcome.message);
          return;
        }
        postIfLive(createPluginBridgeSuccessResponse(req.id, outcome.result));
      } catch (error) {
        if (error instanceof PluginBridgeHostError) {
          replyError(req.id, error.code, error.message);
          return;
        }
        replyError(req.id, "HOST_ERROR", errorMessage(error));
      }
    },
    notifyThemeChanged: (theme) => {
      postIfLive(createPluginBridgeThemeNotification(theme));
    },
    notifyContextChanged: (context) => {
      if (!readGrantedPermissions().includes("context:read")) {
        return;
      }
      postIfLive(createPluginBridgeContextNotification(context));
    },
    dispose: () => {
      disposed = true;
    },
  };
}
