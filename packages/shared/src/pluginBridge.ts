import { PositiveInt, TrimmedNonEmptyString } from "@t3tools/contracts/baseSchemas";
import { EditorId } from "@t3tools/contracts/editor";
import {
  PluginCommandId,
  PluginPermission,
  PluginRunCommandParams,
} from "@t3tools/contracts/plugin";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";

export const PLUGIN_BRIDGE_CHANNEL = "t3-plugin-bridge" as const;
export const PLUGIN_BRIDGE_VERSION = 1 as const;
const PLUGIN_STORAGE_MAX_KEY_LENGTH = 128;
export const PLUGIN_STORAGE_MAX_VALUE_BYTES = 16 * 1024;
export const PLUGIN_STORAGE_MAX_KEYS = 64;
const PLUGIN_BRIDGE_FILE_PATH_MAX_LENGTH = 4096;

export const PluginBridgeThemeMode = Schema.Literals(["light", "dark"]);
export type PluginBridgeThemeMode = typeof PluginBridgeThemeMode.Type;

export const PluginBridgeThemeSnapshot = Schema.Struct({
  theme: PluginBridgeThemeMode,
  cssVariables: Schema.optionalKey(Schema.Record(Schema.String, Schema.String)),
});
export type PluginBridgeThemeSnapshot = typeof PluginBridgeThemeSnapshot.Type;

export const PluginBridgeHostContext = Schema.Struct({
  environmentId: TrimmedNonEmptyString,
  environmentName: Schema.optionalKey(Schema.String),
  projectId: Schema.optionalKey(TrimmedNonEmptyString),
  projectName: Schema.optionalKey(Schema.String),
  projectCwd: Schema.optionalKey(Schema.String),
  threadId: Schema.optionalKey(TrimmedNonEmptyString),
  threadTitle: Schema.optionalKey(Schema.String),
  worktreePath: Schema.optionalKey(Schema.String),
  theme: PluginBridgeThemeMode,
});
export type PluginBridgeHostContext = typeof PluginBridgeHostContext.Type;

export const PluginBridgeToastTone = Schema.Literals(["info", "success", "warning", "error"]);
export type PluginBridgeToastTone = typeof PluginBridgeToastTone.Type;

export const isAllowedPluginExternalUrl = (rawUrl: string): boolean => {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > 2048) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    return (
      (parsed.protocol === "https:" || parsed.protocol === "http:") &&
      parsed.hostname.length > 0 &&
      parsed.username.length === 0 &&
      parsed.password.length === 0
    );
  } catch {
    return false;
  }
};

export const PluginBridgeShowToastParams = Schema.Struct({
  message: TrimmedNonEmptyString.check(Schema.isMaxLength(500)),
  title: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(120))),
  tone: Schema.optionalKey(PluginBridgeToastTone),
});
export type PluginBridgeShowToastParams = typeof PluginBridgeShowToastParams.Type;

export const PluginBridgeOpenFileParams = Schema.Struct({
  path: TrimmedNonEmptyString.check(Schema.isMaxLength(4096)),
  line: Schema.optionalKey(PositiveInt),
  column: Schema.optionalKey(PositiveInt),
  editor: Schema.optionalKey(EditorId),
});
export type PluginBridgeOpenFileParams = typeof PluginBridgeOpenFileParams.Type;

export const PluginBridgeSendPromptParams = Schema.Struct({
  text: TrimmedNonEmptyString.check(Schema.isMaxLength(32_768)),
  threadId: Schema.optionalKey(TrimmedNonEmptyString),
});
export type PluginBridgeSendPromptParams = typeof PluginBridgeSendPromptParams.Type;

export const PluginBridgeOpenExternalParams = Schema.Struct({
  url: TrimmedNonEmptyString.check(
    Schema.isMaxLength(2048),
    Schema.makeFilter(
      (url) => isAllowedPluginExternalUrl(url) || "External plugin links must use http(s).",
    ),
  ),
});
export type PluginBridgeOpenExternalParams = typeof PluginBridgeOpenExternalParams.Type;

export const PluginBridgeStorageKeyParams = Schema.Struct({
  key: TrimmedNonEmptyString.check(Schema.isMaxLength(PLUGIN_STORAGE_MAX_KEY_LENGTH)),
});
export type PluginBridgeStorageKeyParams = typeof PluginBridgeStorageKeyParams.Type;

export const PluginBridgeStorageSetParams = Schema.Struct({
  key: TrimmedNonEmptyString.check(Schema.isMaxLength(PLUGIN_STORAGE_MAX_KEY_LENGTH)),
  value: Schema.String.check(
    Schema.makeFilter(
      (value) =>
        new TextEncoder().encode(value).byteLength <= PLUGIN_STORAGE_MAX_VALUE_BYTES ||
        `Plugin storage value exceeds ${PLUGIN_STORAGE_MAX_VALUE_BYTES} bytes.`,
    ),
  ),
});
export type PluginBridgeStorageSetParams = typeof PluginBridgeStorageSetParams.Type;

export const PluginBridgeWorkspaceListEntriesParams = Schema.Struct({
  cwd: Schema.optionalKey(TrimmedNonEmptyString),
  directoryPath: Schema.optionalKey(Schema.String),
});
export type PluginBridgeWorkspaceListEntriesParams =
  typeof PluginBridgeWorkspaceListEntriesParams.Type;

export const PluginBridgeWorkspaceReadFileParams = Schema.Struct({
  cwd: Schema.optionalKey(TrimmedNonEmptyString),
  relativePath: Schema.NonEmptyString.check(Schema.isMaxLength(PLUGIN_BRIDGE_FILE_PATH_MAX_LENGTH)),
  allowMissing: Schema.optionalKey(Schema.Boolean),
});
export type PluginBridgeWorkspaceReadFileParams = typeof PluginBridgeWorkspaceReadFileParams.Type;

export const PluginBridgeWorkspaceWriteFileParams = Schema.Struct({
  cwd: Schema.optionalKey(TrimmedNonEmptyString),
  relativePath: Schema.NonEmptyString.check(Schema.isMaxLength(PLUGIN_BRIDGE_FILE_PATH_MAX_LENGTH)),
  contents: Schema.String,
  ifRevisions: Schema.optionalKey(Schema.Array(Schema.String)),
});
export type PluginBridgeWorkspaceWriteFileParams = typeof PluginBridgeWorkspaceWriteFileParams.Type;

export const PluginBridgeRunCommandParams = Schema.Struct({
  commandId: PluginCommandId,
  cwd: Schema.optionalKey(TrimmedNonEmptyString),
  params: Schema.optionalKey(PluginRunCommandParams),
});
export type PluginBridgeRunCommandParams = typeof PluginBridgeRunCommandParams.Type;

const RequestBaseFields = {
  channel: Schema.Literal(PLUGIN_BRIDGE_CHANNEL),
  version: Schema.Literal(PLUGIN_BRIDGE_VERSION),
  kind: Schema.Literal("request"),
  id: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
};

const EmptyObjectOrOmitted = Schema.optionalKey(Schema.Struct({}));

export const PluginBridgeRequestEnvelope = Schema.Union([
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("ping"),
    params: EmptyObjectOrOmitted,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("getTheme"),
    params: EmptyObjectOrOmitted,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("getContext"),
    params: EmptyObjectOrOmitted,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("listProjects"),
    params: EmptyObjectOrOmitted,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("showToast"),
    params: PluginBridgeShowToastParams,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("openFile"),
    params: PluginBridgeOpenFileParams,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("sendPrompt"),
    params: PluginBridgeSendPromptParams,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("openExternal"),
    params: PluginBridgeOpenExternalParams,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("storageGet"),
    params: PluginBridgeStorageKeyParams,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("storageSet"),
    params: PluginBridgeStorageSetParams,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("storageDelete"),
    params: PluginBridgeStorageKeyParams,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("storageKeys"),
    params: EmptyObjectOrOmitted,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("workspaceListEntries"),
    params: PluginBridgeWorkspaceListEntriesParams.pipe(
      Schema.withDecodingDefault(Effect.succeed({})),
    ),
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("workspaceReadFile"),
    params: PluginBridgeWorkspaceReadFileParams,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("workspaceWriteFile"),
    params: PluginBridgeWorkspaceWriteFileParams,
  }),
  Schema.Struct({
    ...RequestBaseFields,
    method: Schema.Literal("runCommand"),
    params: PluginBridgeRunCommandParams,
  }),
]);
export type PluginBridgeRequestEnvelope = typeof PluginBridgeRequestEnvelope.Type;
export type PluginBridgeMethod = PluginBridgeRequestEnvelope["method"];

const PLUGIN_BRIDGE_METHOD_PERMISSION: Readonly<
  Record<PluginBridgeMethod, PluginPermission | null>
> = {
  ping: null,
  getTheme: null,
  getContext: "context:read",
  listProjects: "context:read",
  showToast: "notifications",
  openFile: "files:open",
  sendPrompt: "threads:sendPrompt",
  openExternal: "external:open",
  storageGet: "storage",
  storageSet: "storage",
  storageDelete: "storage",
  storageKeys: "storage",
  workspaceListEntries: "workspace:read",
  workspaceReadFile: "workspace:read",
  workspaceWriteFile: "workspace:write",
  runCommand: "commands:run",
};

export function requiredPermissionForPluginBridgeMethod(
  method: PluginBridgeMethod,
): PluginPermission | null {
  return PLUGIN_BRIDGE_METHOD_PERMISSION[method];
}

export function hasPluginBridgePermission(
  grantedPermissions: ReadonlyArray<PluginPermission>,
  method: PluginBridgeMethod,
): boolean {
  const required = requiredPermissionForPluginBridgeMethod(method);
  return required === null || grantedPermissions.includes(required);
}

export const PluginBridgeErrorCode = Schema.Literals([
  "INVALID_REQUEST",
  "PERMISSION_DENIED",
  "UNSUPPORTED_METHOD",
  "UNSUPPORTED_IN_CONTEXT",
  "INVALID_ARGUMENT",
  "CONFLICT",
  "HOST_ERROR",
]);
export type PluginBridgeErrorCode = typeof PluginBridgeErrorCode.Type;

export const PluginBridgeError = Schema.Struct({
  code: PluginBridgeErrorCode,
  message: TrimmedNonEmptyString,
  missingPermission: Schema.optionalKey(PluginPermission),
});
export type PluginBridgeError = typeof PluginBridgeError.Type;

export const PluginBridgeSuccessResponse = Schema.Struct({
  channel: Schema.Literal(PLUGIN_BRIDGE_CHANNEL),
  version: Schema.Literal(PLUGIN_BRIDGE_VERSION),
  kind: Schema.Literal("response"),
  id: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  ok: Schema.Literal(true),
  result: Schema.Unknown,
});
export type PluginBridgeSuccessResponse = typeof PluginBridgeSuccessResponse.Type;

export const PluginBridgeErrorResponse = Schema.Struct({
  channel: Schema.Literal(PLUGIN_BRIDGE_CHANNEL),
  version: Schema.Literal(PLUGIN_BRIDGE_VERSION),
  kind: Schema.Literal("response"),
  id: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  ok: Schema.Literal(false),
  error: PluginBridgeError,
});
export type PluginBridgeErrorResponse = typeof PluginBridgeErrorResponse.Type;

export const PluginBridgeResponseEnvelope = Schema.Union([
  PluginBridgeSuccessResponse,
  PluginBridgeErrorResponse,
]);
export type PluginBridgeResponseEnvelope = typeof PluginBridgeResponseEnvelope.Type;

export const PluginBridgeNotificationEnvelope = Schema.Union([
  Schema.Struct({
    channel: Schema.Literal(PLUGIN_BRIDGE_CHANNEL),
    version: Schema.Literal(PLUGIN_BRIDGE_VERSION),
    kind: Schema.Literal("notification"),
    event: Schema.Literal("themeChanged"),
    payload: PluginBridgeThemeSnapshot,
  }),
  Schema.Struct({
    channel: Schema.Literal(PLUGIN_BRIDGE_CHANNEL),
    version: Schema.Literal(PLUGIN_BRIDGE_VERSION),
    kind: Schema.Literal("notification"),
    event: Schema.Literal("contextChanged"),
    payload: PluginBridgeHostContext,
  }),
]);
export type PluginBridgeNotificationEnvelope = typeof PluginBridgeNotificationEnvelope.Type;

const decodePluginBridgeRequestExit = Schema.decodeUnknownExit(PluginBridgeRequestEnvelope);
export const decodePluginBridgeResponseExit = Schema.decodeUnknownExit(
  PluginBridgeResponseEnvelope,
);
export const decodePluginBridgeNotificationExit = Schema.decodeUnknownExit(
  PluginBridgeNotificationEnvelope,
);

export function isPluginBridgeMessageCandidate(value: unknown): value is {
  readonly channel: typeof PLUGIN_BRIDGE_CHANNEL;
  readonly version: typeof PLUGIN_BRIDGE_VERSION;
  readonly kind: string;
} {
  return (
    Predicate.isObject(value) &&
    value.channel === PLUGIN_BRIDGE_CHANNEL &&
    value.version === PLUGIN_BRIDGE_VERSION &&
    typeof value.kind === "string"
  );
}

export function decodePluginBridgeRequest(value: unknown): PluginBridgeRequestEnvelope | undefined {
  if (!isPluginBridgeMessageCandidate(value) || value.kind !== "request") {
    return undefined;
  }
  const exit = decodePluginBridgeRequestExit(value);
  return Exit.isSuccess(exit) ? exit.value : undefined;
}

export function createPluginBridgeSuccessResponse(
  id: string,
  result: unknown,
): PluginBridgeSuccessResponse {
  return {
    channel: PLUGIN_BRIDGE_CHANNEL,
    version: PLUGIN_BRIDGE_VERSION,
    kind: "response",
    id,
    ok: true,
    result,
  };
}

export function createPluginBridgeErrorResponse(
  id: string,
  error: PluginBridgeError,
): PluginBridgeErrorResponse {
  return {
    channel: PLUGIN_BRIDGE_CHANNEL,
    version: PLUGIN_BRIDGE_VERSION,
    kind: "response",
    id,
    ok: false,
    error,
  };
}

export function createPluginBridgeThemeNotification(
  payload: PluginBridgeThemeSnapshot,
): PluginBridgeNotificationEnvelope {
  return {
    channel: PLUGIN_BRIDGE_CHANNEL,
    version: PLUGIN_BRIDGE_VERSION,
    kind: "notification",
    event: "themeChanged",
    payload,
  };
}

export function createPluginBridgeContextNotification(
  payload: PluginBridgeHostContext,
): PluginBridgeNotificationEnvelope {
  return {
    channel: PLUGIN_BRIDGE_CHANNEL,
    version: PLUGIN_BRIDGE_VERSION,
    kind: "notification",
    event: "contextChanged",
    payload,
  };
}
