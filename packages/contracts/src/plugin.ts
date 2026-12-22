import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { TrimmedNonEmptyString } from "./baseSchemas.ts";
import { EditorId, EditorLaunchStyle, isBuiltInEditorId } from "./editor.ts";

const PLUGIN_API_VERSION = 1 as const;
export const PLUGIN_MANIFEST_FILENAME = "plugin.json" as const;
export const PLUGIN_MANIFEST_MAX_BYTES = 256 * 1024;
const PLUGIN_MAX_CONTRIBUTIONS_PER_PLUGIN = 32;

const PLUGIN_ID_PATTERN = /^[a-z0-9][a-z0-9-]*$/;
const PLUGIN_PANEL_ID_PATTERN = /^[a-z0-9][a-z0-9-]*$/;
const PLUGIN_RELATIVE_PATH_PATTERN =
  /^(?!.*(?:^|\/)\.\.?(?:\/|$))(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+$/;
const PLUGIN_REMOTE_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*$/;
export const PLUGIN_CSP_DOMAIN_PATTERN =
  /^(?:https?|wss?):\/\/(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*(?::\d{1,5})?$/i;

const BLOCKED_PLUGIN_REMOTE_SCHEMES: ReadonlySet<string> = new Set([
  "http",
  "https",
  "ws",
  "wss",
  "file",
  "javascript",
  "data",
  "blob",
  "vbscript",
  "about",
  "ftp",
]);

const PLUGIN_PERMISSION_VALUES = [
  "context:read",
  "notifications",
  "files:open",
  "threads:sendPrompt",
  "external:open",
  "storage",
  "workspace:read",
  "workspace:write",
  "commands:run",
] as const;

const PLUGIN_COMMAND_ID_PATTERN = /^[a-z0-9][a-z0-9-]*$/;
const PLUGIN_COMMAND_PARAM_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;
const PLUGIN_COMMAND_FLAG_PATTERN = /^--?[A-Za-z0-9][A-Za-z0-9-]*$/;
export const PLUGIN_COMMAND_DEFAULT_TIMEOUT_MS = 30_000;
export const PLUGIN_COMMAND_MIN_TIMEOUT_MS = 1_000;
export const PLUGIN_COMMAND_MAX_TIMEOUT_MS = 120_000;
export const PLUGIN_COMMAND_PARAM_DEFAULT_MAX_LENGTH = 256;
export const PLUGIN_COMMAND_PARAM_MAX_LENGTH = 2048;

export const PluginCommandId = TrimmedNonEmptyString.check(
  Schema.isMaxLength(64),
  Schema.isPattern(PLUGIN_COMMAND_ID_PATTERN),
);
export type PluginCommandId = typeof PluginCommandId.Type;

export const PluginCommandParamFormat = Schema.Literals([
  "slug",
  "identifier",
  "comma-list",
  "language",
  "text",
]);
export type PluginCommandParamFormat = typeof PluginCommandParamFormat.Type;

export const PluginCommandFlagValueKind = Schema.Literals([
  "boolean",
  "string",
  "enum",
  "stringList",
]);
export type PluginCommandFlagValueKind = typeof PluginCommandFlagValueKind.Type;

const PluginCommandParamName = TrimmedNonEmptyString.check(
  Schema.isMaxLength(64),
  Schema.isPattern(PLUGIN_COMMAND_PARAM_NAME_PATTERN),
);

const PluginCommandParamAllowedValues = Schema.NonEmptyArray(
  TrimmedNonEmptyString.check(
    Schema.isMaxLength(PLUGIN_COMMAND_PARAM_MAX_LENGTH),
    Schema.isPattern(/^[^\r\n\0]+$/),
  ),
).check(Schema.isMaxLength(64));

export const PluginCommandPositionalParam = Schema.Struct({
  name: PluginCommandParamName,
  kind: Schema.Literal("positional"),
  required: Schema.optionalKey(Schema.Boolean),
  format: Schema.optionalKey(PluginCommandParamFormat),
  maxLength: Schema.optionalKey(
    Schema.Int.check(
      Schema.isGreaterThanOrEqualTo(1),
      Schema.isLessThanOrEqualTo(PLUGIN_COMMAND_PARAM_MAX_LENGTH),
    ),
  ),
  values: Schema.optionalKey(PluginCommandParamAllowedValues),
});
export type PluginCommandPositionalParam = typeof PluginCommandPositionalParam.Type;

export const PluginCommandFlagParam = Schema.Struct({
  name: PluginCommandParamName,
  kind: Schema.Literal("flag"),
  flag: TrimmedNonEmptyString.check(
    Schema.isMaxLength(64),
    Schema.isPattern(PLUGIN_COMMAND_FLAG_PATTERN),
  ),
  valueKind: PluginCommandFlagValueKind,
  required: Schema.optionalKey(Schema.Boolean),
  format: Schema.optionalKey(PluginCommandParamFormat),
  maxLength: Schema.optionalKey(
    Schema.Int.check(
      Schema.isGreaterThanOrEqualTo(1),
      Schema.isLessThanOrEqualTo(PLUGIN_COMMAND_PARAM_MAX_LENGTH),
    ),
  ),
  values: Schema.optionalKey(PluginCommandParamAllowedValues),
  equalsStyle: Schema.optionalKey(Schema.Boolean),
}).check(
  Schema.makeFilter((param) => {
    if (param.valueKind === "enum" && param.values === undefined) {
      return `Flag parameter '${param.name}' with valueKind 'enum' must define non-empty 'values'.`;
    }
    if (
      param.valueKind === "boolean" &&
      (param.values !== undefined ||
        param.format !== undefined ||
        param.maxLength !== undefined ||
        param.equalsStyle !== undefined)
    ) {
      return `Boolean flag parameter '${param.name}' cannot specify 'values', 'format', 'maxLength', or 'equalsStyle'.`;
    }
    return true;
  }),
);
export type PluginCommandFlagParam = typeof PluginCommandFlagParam.Type;

export const PluginCommandParam = Schema.Union([
  PluginCommandPositionalParam,
  PluginCommandFlagParam,
]);
export type PluginCommandParam = typeof PluginCommandParam.Type;

export const PluginId = TrimmedNonEmptyString.check(
  Schema.isMaxLength(64),
  Schema.isPattern(PLUGIN_ID_PATTERN),
);
export type PluginId = typeof PluginId.Type;

export const PluginPanelId = TrimmedNonEmptyString.check(
  Schema.isMaxLength(64),
  Schema.isPattern(PLUGIN_PANEL_ID_PATTERN),
);
export type PluginPanelId = typeof PluginPanelId.Type;

export const PluginRelativePath = TrimmedNonEmptyString.check(
  Schema.isMaxLength(512),
  Schema.isPattern(PLUGIN_RELATIVE_PATH_PATTERN),
);
export type PluginRelativePath = typeof PluginRelativePath.Type;

export const PluginRelativeHtmlPath = PluginRelativePath.check(Schema.isPattern(/\.(?:html?)$/i));
export type PluginRelativeHtmlPath = typeof PluginRelativeHtmlPath.Type;

export const PluginRelativeIconPath = PluginRelativePath.check(
  Schema.isPattern(/\.(?:svg|png|jpe?g|webp|ico)$/i),
);
export type PluginRelativeIconPath = typeof PluginRelativeIconPath.Type;

export const PluginRemoteScheme = TrimmedNonEmptyString.check(
  Schema.isMaxLength(32),
  Schema.isPattern(PLUGIN_REMOTE_SCHEME_PATTERN),
  Schema.makeFilter(
    (scheme) =>
      !BLOCKED_PLUGIN_REMOTE_SCHEMES.has(scheme.toLowerCase()) ||
      `Editor remoteScheme '${scheme}' is not allowed.`,
  ),
);
export type PluginRemoteScheme = typeof PluginRemoteScheme.Type;

export const PluginPermission = Schema.Literals(PLUGIN_PERMISSION_VALUES);
export type PluginPermission = typeof PluginPermission.Type;

export const PluginPanelLocation = Schema.Literals(["right-panel", "sidebar"]);
export type PluginPanelLocation = typeof PluginPanelLocation.Type;

export const PluginCspDomain = TrimmedNonEmptyString.check(
  Schema.isMaxLength(256),
  Schema.isPattern(PLUGIN_CSP_DOMAIN_PATTERN),
);
export type PluginCspDomain = typeof PluginCspDomain.Type;

export const PluginCsp = Schema.Struct({
  connectDomains: Schema.optionalKey(Schema.Array(PluginCspDomain).check(Schema.isMaxLength(16))),
  resourceDomains: Schema.optionalKey(Schema.Array(PluginCspDomain).check(Schema.isMaxLength(16))),
  frameDomains: Schema.optionalKey(Schema.Array(PluginCspDomain).check(Schema.isMaxLength(16))),
  baseUriDomains: Schema.optionalKey(Schema.Array(PluginCspDomain).check(Schema.isMaxLength(16))),
});
export type PluginCsp = typeof PluginCsp.Type;

export const SAFE_PLUGIN_COMMAND_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;

const PluginEditorCommand = TrimmedNonEmptyString.check(
  Schema.isMaxLength(128),
  Schema.isPattern(/^[^\r\n\0]+$/),
);

const PluginEditorBaseFields = {
  id: EditorId,
  label: TrimmedNonEmptyString.check(Schema.isMaxLength(80)),
  commands: Schema.NonEmptyArray(PluginEditorCommand).check(Schema.isMaxLength(8)),
  baseArgs: Schema.optionalKey(
    Schema.Array(Schema.String.check(Schema.isMaxLength(128))).check(Schema.isMaxLength(16)),
  ),
  installNames: Schema.optionalKey(
    Schema.Array(TrimmedNonEmptyString.check(Schema.isMaxLength(128))).check(
      Schema.isMaxLength(16),
    ),
  ),
  remoteScheme: Schema.optionalKey(PluginRemoteScheme),
  jetbrainsProductCode: Schema.optionalKey(
    TrimmedNonEmptyString.check(Schema.isMaxLength(16), Schema.isPattern(/^[A-Z0-9]{1,16}$/)),
  ),
};

export const PluginEditorContribution = Schema.Struct({
  ...PluginEditorBaseFields,
  launchStyle: EditorLaunchStyle.pipe(Schema.withDecodingDefault(Effect.succeed("direct-path"))),
  icon: Schema.optionalKey(PluginRelativeIconPath),
}).check(
  Schema.makeFilter(
    (entry) =>
      !isBuiltInEditorId(entry.id) ||
      `Plugin editor id '${entry.id}' conflicts with a built-in editor.`,
  ),
);
export type PluginEditorContribution = typeof PluginEditorContribution.Type;

export const PluginPanelContribution = Schema.Struct({
  id: PluginPanelId,
  title: TrimmedNonEmptyString.check(Schema.isMaxLength(80)),
  location: PluginPanelLocation,
  entry: PluginRelativeHtmlPath,
  icon: Schema.optionalKey(PluginRelativeIconPath),
  description: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(200))),
});
export type PluginPanelContribution = typeof PluginPanelContribution.Type;

const PluginCommandExecutable = TrimmedNonEmptyString.check(
  Schema.isMaxLength(128),
  Schema.isPattern(SAFE_PLUGIN_COMMAND_PATTERN),
);

const PluginCommandBaseArg = Schema.String.check(
  Schema.isMaxLength(128),
  Schema.isPattern(/^[^\r\n\0]*$/),
);

const PluginCommandBaseFields = {
  id: PluginCommandId,
  label: TrimmedNonEmptyString.check(Schema.isMaxLength(80)),
  description: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(200))),
  command: PluginCommandExecutable,
  params: Schema.optionalKey(Schema.Array(PluginCommandParam).check(Schema.isMaxLength(16))),
};

const PluginCommandTimeoutMs = Schema.Int.check(
  Schema.isBetween({
    minimum: PLUGIN_COMMAND_MIN_TIMEOUT_MS,
    maximum: PLUGIN_COMMAND_MAX_TIMEOUT_MS,
  }),
);

export const PluginCommandContribution = Schema.Struct({
  ...PluginCommandBaseFields,
  baseArgs: Schema.Array(PluginCommandBaseArg)
    .check(Schema.isMaxLength(16))
    .pipe(Schema.withDecodingDefault(Effect.succeed([]))),
  timeoutMs: PluginCommandTimeoutMs.pipe(
    Schema.withDecodingDefault(Effect.succeed(PLUGIN_COMMAND_DEFAULT_TIMEOUT_MS)),
  ),
}).check(
  Schema.makeFilter((command) => {
    if (command.params === undefined) return true;
    const names = new Set<string>();
    for (const param of command.params) {
      if (names.has(param.name)) {
        return `Duplicate parameter name '${param.name}' in plugin command '${command.id}'.`;
      }
      names.add(param.name);
    }
    return true;
  }),
);
export type PluginCommandContribution = typeof PluginCommandContribution.Type;

export const PluginManifest = Schema.Struct({
  apiVersion: Schema.Literal(PLUGIN_API_VERSION).pipe(
    Schema.withDecodingDefault(Effect.succeed(PLUGIN_API_VERSION)),
  ),
  id: PluginId,
  name: TrimmedNonEmptyString.check(Schema.isMaxLength(80)),
  version: TrimmedNonEmptyString.check(Schema.isMaxLength(64)),
  description: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(400))),
  author: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(120))),
  homepage: Schema.optionalKey(
    TrimmedNonEmptyString.check(Schema.isMaxLength(512), Schema.isPattern(/^https?:\/\/./i)),
  ),
  permissions: Schema.Array(PluginPermission)
    .check(Schema.isMaxLength(16))
    .pipe(Schema.withDecodingDefault(Effect.succeed([]))),
  csp: Schema.optionalKey(PluginCsp),
  editors: Schema.Array(PluginEditorContribution)
    .check(Schema.isMaxLength(PLUGIN_MAX_CONTRIBUTIONS_PER_PLUGIN))
    .pipe(Schema.withDecodingDefault(Effect.succeed([]))),
  panels: Schema.Array(PluginPanelContribution)
    .check(Schema.isMaxLength(PLUGIN_MAX_CONTRIBUTIONS_PER_PLUGIN))
    .pipe(Schema.withDecodingDefault(Effect.succeed([]))),
  commands: Schema.Array(PluginCommandContribution)
    .check(Schema.isMaxLength(PLUGIN_MAX_CONTRIBUTIONS_PER_PLUGIN))
    .pipe(Schema.withDecodingDefault(Effect.succeed([]))),
}).check(
  Schema.makeFilter((manifest) => {
    const editorIds = new Set<string>();
    for (const editor of manifest.editors) {
      if (editorIds.has(editor.id)) {
        return `Duplicate plugin editor contribution id '${editor.id}'.`;
      }
      editorIds.add(editor.id);
    }
    const panelIds = new Set<string>();
    for (const panel of manifest.panels) {
      if (panelIds.has(panel.id)) {
        return `Duplicate plugin panel contribution id '${panel.id}'.`;
      }
      panelIds.add(panel.id);
    }
    const commandIds = new Set<string>();
    for (const command of manifest.commands) {
      if (commandIds.has(command.id)) {
        return `Duplicate plugin command contribution id '${command.id}'.`;
      }
      commandIds.add(command.id);
    }
    return true;
  }),
);
export type PluginManifest = typeof PluginManifest.Type;

export const PluginEditorDescriptor = Schema.Struct({
  pluginId: PluginId,
  ...PluginEditorBaseFields,
  launchStyle: EditorLaunchStyle,
  iconRelativePath: Schema.optionalKey(PluginRelativeIconPath),
});
export type PluginEditorDescriptor = typeof PluginEditorDescriptor.Type;

export const PluginPanelDescriptor = Schema.Struct({
  pluginId: PluginId,
  id: PluginPanelId,
  title: TrimmedNonEmptyString.check(Schema.isMaxLength(80)),
  location: PluginPanelLocation,
  entry: PluginRelativeHtmlPath,
  iconRelativePath: Schema.optionalKey(PluginRelativeIconPath),
  description: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(200))),
});
export type PluginPanelDescriptor = typeof PluginPanelDescriptor.Type;

export const PluginCommandDescriptor = Schema.Struct({
  pluginId: PluginId,
  ...PluginCommandBaseFields,
  baseArgs: Schema.Array(PluginCommandBaseArg).check(Schema.isMaxLength(16)),
  timeoutMs: PluginCommandTimeoutMs,
});
export type PluginCommandDescriptor = typeof PluginCommandDescriptor.Type;

export const PluginDescriptor = Schema.Struct({
  id: PluginId,
  name: TrimmedNonEmptyString.check(Schema.isMaxLength(80)),
  version: TrimmedNonEmptyString.check(Schema.isMaxLength(64)),
  description: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(400))),
  author: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(120))),
  homepage: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(512))),
  enabled: Schema.Boolean,
  permissions: Schema.Array(PluginPermission),
  csp: Schema.optionalKey(PluginCsp),
  editors: Schema.Array(PluginEditorDescriptor),
  panels: Schema.Array(PluginPanelDescriptor),
  commands: Schema.Array(PluginCommandDescriptor),
  directoryPath: Schema.optionalKey(TrimmedNonEmptyString),
});
export type PluginDescriptor = typeof PluginDescriptor.Type;

export const PluginDiagnosticSeverity = Schema.Literals(["error", "warning"]);
export type PluginDiagnosticSeverity = typeof PluginDiagnosticSeverity.Type;

export const PluginDiagnosticPhase = Schema.Literals([
  "discovery",
  "manifest",
  "activation",
  "conflict",
]);
export type PluginDiagnosticPhase = typeof PluginDiagnosticPhase.Type;

export const PluginDiagnostic = Schema.Struct({
  pluginId: Schema.optionalKey(PluginId),
  directoryName: Schema.optionalKey(TrimmedNonEmptyString),
  filePath: Schema.optionalKey(TrimmedNonEmptyString),
  severity: PluginDiagnosticSeverity,
  phase: PluginDiagnosticPhase,
  message: TrimmedNonEmptyString,
});
export type PluginDiagnostic = typeof PluginDiagnostic.Type;

export const ServerPluginsCatalog = Schema.Struct({
  plugins: Schema.Array(PluginDescriptor),
  pluginEditors: Schema.Array(PluginEditorDescriptor),
  diagnostics: Schema.Array(PluginDiagnostic),
  pluginsDirectoryPath: Schema.optionalKey(TrimmedNonEmptyString),
});
export type ServerPluginsCatalog = typeof ServerPluginsCatalog.Type;

export const ServerSetPluginEnabledInput = Schema.Struct({
  pluginId: PluginId,
  enabled: Schema.Boolean,
});
export type ServerSetPluginEnabledInput = typeof ServerSetPluginEnabledInput.Type;

export const ServerSetPluginEnabledResult = Schema.Struct({
  pluginId: PluginId,
  enabled: Schema.Boolean,
});
export type ServerSetPluginEnabledResult = typeof ServerSetPluginEnabledResult.Type;

export const PluginRunCommandParamValue = Schema.Union([
  Schema.Boolean,
  Schema.String,
  Schema.Array(Schema.String),
]);
export type PluginRunCommandParamValue = typeof PluginRunCommandParamValue.Type;

export const PluginRunCommandParams = Schema.Record(
  TrimmedNonEmptyString.check(Schema.isMaxLength(64)),
  PluginRunCommandParamValue,
);
export type PluginRunCommandParams = typeof PluginRunCommandParams.Type;

export const PluginRunCommandInput = Schema.Struct({
  pluginId: PluginId,
  commandId: PluginCommandId,
  cwd: TrimmedNonEmptyString,
  params: Schema.optionalKey(PluginRunCommandParams),
});
export type PluginRunCommandInput = typeof PluginRunCommandInput.Type;

export const PluginRunCommandResult = Schema.Struct({
  exitCode: Schema.NullOr(Schema.Int),
  stdout: Schema.String,
  stderr: Schema.String,
  truncated: Schema.Boolean,
  timedOut: Schema.Boolean,
});
export type PluginRunCommandResult = typeof PluginRunCommandResult.Type;

export const PluginCommandErrorReason = Schema.Literals([
  "plugin_not_found",
  "plugin_disabled",
  "permission_denied",
  "command_not_found",
  "workspace_denied",
  "invalid_params",
  "executable_not_found",
  "spawn_failed",
]);
export type PluginCommandErrorReason = typeof PluginCommandErrorReason.Type;

export class PluginCommandError extends Schema.TaggedError<PluginCommandError>()(
  "PluginCommandError",
  {
    pluginId: Schema.optionalKey(PluginId),
    commandId: Schema.optionalKey(PluginCommandId),
    reason: PluginCommandErrorReason,
    message: TrimmedNonEmptyString,
    cause: Schema.optional(Schema.Defect()),
  },
) {}
