import {
  PLUGIN_COMMAND_PARAM_DEFAULT_MAX_LENGTH,
  PLUGIN_COMMAND_PARAM_MAX_LENGTH,
  PLUGIN_MANIFEST_MAX_BYTES,
  type PluginCommandContribution,
  type PluginCommandDescriptor,
  type PluginCommandParam,
  type PluginCommandParamFormat,
  type PluginDescriptor,
  type PluginDiagnostic,
  type PluginEditorDescriptor,
  PluginId,
  PluginManifest,
  type PluginPanelDescriptor,
  type PluginRunCommandParamValue,
} from "@t3tools/contracts/plugin";
import * as Cause from "effect/Cause";
import * as Exit from "effect/Exit";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";

const decodePluginManifestExit = Schema.decodeUnknownExit(PluginManifest);
const decodePluginIdExit = Schema.decodeUnknownExit(PluginId);

export type PluginManifestValidationResult =
  | { readonly ok: true; readonly manifest: PluginManifest }
  | { readonly ok: false; readonly diagnostics: ReadonlyArray<PluginDiagnostic> };

export interface ParsePluginManifestOptions {
  readonly expectedPluginId?: string;
  readonly directoryName?: string;
  readonly filePath?: string;
  readonly maxBytes?: number;
}

export function normalizePluginRelativePathInput(rawPath: string): string {
  const trimmed = rawPath.trim();
  return trimmed.startsWith("./") ? trimmed.slice(2) : trimmed;
}

function normalizeManifestInput(raw: unknown): unknown {
  if (!Predicate.isObject(raw)) {
    return raw;
  }
  const copy: Record<string, unknown> = { ...raw };
  if (Array.isArray(copy.editors)) {
    copy.editors = copy.editors.map((entry) => {
      if (!Predicate.isObject(entry)) return entry;
      const next = { ...entry };
      if (typeof next.icon === "string") {
        next.icon = normalizePluginRelativePathInput(next.icon);
      }
      return next;
    });
  }
  if (Array.isArray(copy.panels)) {
    copy.panels = copy.panels.map((entry) => {
      if (!Predicate.isObject(entry)) return entry;
      const next = { ...entry };
      if (typeof next.entry === "string") {
        next.entry = normalizePluginRelativePathInput(next.entry);
      }
      if (typeof next.icon === "string") {
        next.icon = normalizePluginRelativePathInput(next.icon);
      }
      return next;
    });
  }
  return copy;
}

function makeManifestDiagnostic(
  message: string,
  options?: ParsePluginManifestOptions,
  pluginId?: string,
  phase: PluginDiagnostic["phase"] = "manifest",
): PluginDiagnostic {
  const parsedPluginId =
    pluginId !== undefined && Exit.isSuccess(decodePluginIdExit(pluginId)) ? pluginId : undefined;
  return {
    ...(parsedPluginId !== undefined ? { pluginId: parsedPluginId } : {}),
    ...(options?.directoryName !== undefined ? { directoryName: options.directoryName } : {}),
    ...(options?.filePath !== undefined ? { filePath: options.filePath } : {}),
    severity: "error",
    phase,
    message,
  };
}

function formatManifestCause(cause: Cause.Cause<unknown>): string {
  const squashed = Cause.squash(cause);
  if (Schema.isSchemaError(squashed)) {
    return squashed.message.replace(/\s*\n\s*/g, " ");
  }
  if (squashed instanceof Error && squashed.message.trim().length > 0) {
    return squashed.message.trim();
  }
  return Cause.pretty(cause).replace(/\s*\n\s*/g, " ");
}

function parsePluginManifest(
  raw: unknown,
  options?: ParsePluginManifestOptions,
): PluginManifestValidationResult {
  const normalized = normalizeManifestInput(raw);
  const exit = decodePluginManifestExit(normalized);
  if (Exit.isFailure(exit)) {
    const candidateId =
      Predicate.isObject(normalized) && typeof normalized.id === "string"
        ? normalized.id.trim()
        : options?.expectedPluginId;
    return {
      ok: false,
      diagnostics: [makeManifestDiagnostic(formatManifestCause(exit.cause), options, candidateId)],
    };
  }
  const manifest = exit.value;
  if (options?.expectedPluginId !== undefined && manifest.id !== options.expectedPluginId) {
    return {
      ok: false,
      diagnostics: [
        makeManifestDiagnostic(
          `Plugin manifest id '${manifest.id}' does not match plugin directory '${options.expectedPluginId}'.`,
          options,
          manifest.id,
          "discovery",
        ),
      ],
    };
  }
  return { ok: true, manifest };
}

export function parsePluginManifestJson(
  rawJsonText: string,
  options?: ParsePluginManifestOptions,
): PluginManifestValidationResult {
  const maxBytes = options?.maxBytes ?? PLUGIN_MANIFEST_MAX_BYTES;
  const byteLength = new TextEncoder().encode(rawJsonText).byteLength;
  if (byteLength > maxBytes) {
    return {
      ok: false,
      diagnostics: [
        makeManifestDiagnostic(
          `Plugin manifest exceeds the ${maxBytes}-byte size limit (${byteLength} bytes).`,
          options,
          options?.expectedPluginId,
        ),
      ],
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJsonText);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      diagnostics: [
        makeManifestDiagnostic(
          `Invalid plugin manifest JSON: ${detail}`,
          options,
          options?.expectedPluginId,
        ),
      ],
    };
  }
  return parsePluginManifest(parsed, options);
}

export function manifestToPluginDescriptor(
  manifest: PluginManifest,
  options: {
    readonly enabled: boolean;
    readonly directoryPath?: string;
  },
): PluginDescriptor {
  const editors: ReadonlyArray<PluginEditorDescriptor> = manifest.editors.map((editor) => ({
    pluginId: manifest.id,
    id: editor.id,
    label: editor.label,
    commands: editor.commands,
    ...(editor.baseArgs !== undefined ? { baseArgs: editor.baseArgs } : {}),
    ...(editor.installNames !== undefined ? { installNames: editor.installNames } : {}),
    launchStyle: editor.launchStyle,
    ...(editor.remoteScheme !== undefined ? { remoteScheme: editor.remoteScheme } : {}),
    ...(editor.jetbrainsProductCode !== undefined
      ? { jetbrainsProductCode: editor.jetbrainsProductCode }
      : {}),
    ...(editor.icon !== undefined ? { iconRelativePath: editor.icon } : {}),
  }));
  const panels: ReadonlyArray<PluginPanelDescriptor> = manifest.panels.map((panel) => ({
    pluginId: manifest.id,
    id: panel.id,
    title: panel.title,
    location: panel.location,
    entry: panel.entry,
    ...(panel.icon !== undefined ? { iconRelativePath: panel.icon } : {}),
    ...(panel.description !== undefined ? { description: panel.description } : {}),
  }));
  const commands: ReadonlyArray<PluginCommandDescriptor> = manifest.commands.map((command) => ({
    pluginId: manifest.id,
    id: command.id,
    label: command.label,
    ...(command.description !== undefined ? { description: command.description } : {}),
    command: command.command,
    baseArgs: command.baseArgs,
    ...(command.params !== undefined ? { params: command.params } : {}),
    timeoutMs: command.timeoutMs,
  }));
  return {
    id: manifest.id,
    name: manifest.name,
    version: manifest.version,
    ...(manifest.description !== undefined ? { description: manifest.description } : {}),
    ...(manifest.author !== undefined ? { author: manifest.author } : {}),
    ...(manifest.homepage !== undefined ? { homepage: manifest.homepage } : {}),
    enabled: options.enabled,
    permissions: manifest.permissions,
    ...(manifest.csp !== undefined ? { csp: manifest.csp } : {}),
    editors,
    panels,
    commands,
    ...(options.directoryPath !== undefined ? { directoryPath: options.directoryPath } : {}),
  };
}

const CONTROL_CHAR_PATTERN = /[\0\r\n]/;

const COMMAND_PARAM_FORMAT_PATTERNS: Readonly<
  Record<Exclude<PluginCommandParamFormat, "text">, RegExp>
> = {
  slug: /^[a-z0-9][a-z0-9-]*$/,
  identifier: /^[A-Za-z0-9][A-Za-z0-9._-]*$/,
  "comma-list": /^[A-Za-z0-9][A-Za-z0-9._-]*(?:,[A-Za-z0-9][A-Za-z0-9._-]*)*$/,
  language: /^[A-Za-z]{2,8}(?:[-_][A-Za-z0-9]{1,8})*$/,
};

const COMMAND_PARAM_MAX_LIST_ITEMS = 64;

function validateCommandStringValue(
  param: PluginCommandParam,
  value: string,
  maxLength: number,
): string | null {
  if (CONTROL_CHAR_PATTERN.test(value)) {
    return `Parameter '${param.name}' cannot contain NUL or newline characters.`;
  }
  if (value.trim().length === 0) {
    return `Parameter '${param.name}' cannot be empty.`;
  }
  if (value.length > maxLength) {
    return `Parameter '${param.name}' exceeds maximum length of ${maxLength}.`;
  }
  if (param.values !== undefined && !param.values.includes(value)) {
    return `Parameter '${param.name}' value '${value}' is not in allowed values.`;
  }
  if (param.format !== undefined && param.format !== "text") {
    const pattern = COMMAND_PARAM_FORMAT_PATTERNS[param.format];
    if (!pattern.test(value)) {
      return `Parameter '${param.name}' does not match format '${param.format}'.`;
    }
  }
  return null;
}

function appendFlagValue(
  argv: Array<string>,
  flag: string,
  value: string,
  equalsStyle: boolean | undefined,
): void {
  if (equalsStyle === true) {
    argv.push(`${flag}=${value}`);
  } else {
    argv.push(flag, value);
  }
}

function appendCommandParamArgv(
  argv: Array<string>,
  param: PluginCommandParam,
  rawValue: PluginRunCommandParamValue,
): string | null {
  const maxLength = Math.min(
    param.maxLength ?? PLUGIN_COMMAND_PARAM_DEFAULT_MAX_LENGTH,
    PLUGIN_COMMAND_PARAM_MAX_LENGTH,
  );

  if (param.kind === "positional") {
    if (typeof rawValue !== "string") {
      return `Positional parameter '${param.name}' must be a string.`;
    }
    const validationError = validateCommandStringValue(param, rawValue, maxLength);
    if (validationError !== null) {
      return validationError;
    }
    if (rawValue.startsWith("-") && !(param.values?.includes(rawValue) ?? false)) {
      return `Positional parameter '${param.name}' cannot start with '-'.`;
    }
    argv.push(rawValue);
    return null;
  }

  switch (param.valueKind) {
    case "boolean": {
      if (typeof rawValue !== "boolean") {
        return `Boolean flag parameter '${param.name}' must be a boolean.`;
      }
      if (rawValue) {
        argv.push(param.flag);
      }
      return null;
    }
    case "enum": {
      if (typeof rawValue !== "string") {
        return `Enum flag parameter '${param.name}' must be a string.`;
      }
      if (param.values === undefined || param.values.length === 0) {
        return `Enum flag parameter '${param.name}' has no allowed values.`;
      }
      const validationError = validateCommandStringValue(param, rawValue, maxLength);
      if (validationError !== null) {
        return validationError;
      }
      appendFlagValue(argv, param.flag, rawValue, param.equalsStyle);
      return null;
    }
    case "string": {
      if (typeof rawValue !== "string") {
        return `Flag parameter '${param.name}' must be a string.`;
      }
      const validationError = validateCommandStringValue(param, rawValue, maxLength);
      if (validationError !== null) {
        return validationError;
      }
      appendFlagValue(argv, param.flag, rawValue, param.equalsStyle);
      return null;
    }
    case "stringList": {
      if (!Array.isArray(rawValue)) {
        return `Flag parameter '${param.name}' must be an array of strings.`;
      }
      if (rawValue.length === 0) {
        return param.required === true
          ? `Flag parameter '${param.name}' requires at least one value.`
          : null;
      }
      if (rawValue.length > COMMAND_PARAM_MAX_LIST_ITEMS) {
        return `Flag parameter '${param.name}' exceeds ${COMMAND_PARAM_MAX_LIST_ITEMS} items.`;
      }
      const items: Array<string> = [];
      for (const item of rawValue) {
        if (typeof item !== "string") {
          return `Flag parameter '${param.name}' items must be strings.`;
        }
        if (item.includes(",")) {
          return `Flag parameter '${param.name}' items cannot contain commas.`;
        }
        const validationError = validateCommandStringValue(param, item, maxLength);
        if (validationError !== null) {
          return validationError;
        }
        items.push(item);
      }
      const joined = items.join(",");
      if (joined.length > PLUGIN_COMMAND_PARAM_MAX_LENGTH) {
        return `Flag parameter '${param.name}' exceeds maximum combined length of ${PLUGIN_COMMAND_PARAM_MAX_LENGTH}.`;
      }
      appendFlagValue(argv, param.flag, joined, param.equalsStyle);
      return null;
    }
  }
}

export type BuildPluginCommandArgvResult =
  | { readonly ok: true; readonly argv: ReadonlyArray<string> }
  | { readonly ok: false; readonly message: string };

/**
 * Validates `rawParams` against `command.params` and builds argv starting with `command.baseArgs`.
 * `stringList` flags validate every item and emit a single comma-joined value (matching CLIs like `openspec init --tools a,b`).
 */
export function buildPluginCommandArgv(
  command: Pick<PluginCommandContribution, "baseArgs" | "params">,
  rawParams?: Readonly<Record<string, PluginRunCommandParamValue>>,
): BuildPluginCommandArgvResult {
  const argv: Array<string> = [];
  for (const baseArg of command.baseArgs) {
    if (CONTROL_CHAR_PATTERN.test(baseArg)) {
      return { ok: false, message: "Command base arguments cannot contain control characters." };
    }
    argv.push(baseArg);
  }

  const params = command.params ?? [];
  const declaredNames = new Set(params.map((param) => param.name));
  if (rawParams !== undefined) {
    if (!Predicate.isObject(rawParams)) {
      return { ok: false, message: "Command parameters must be an object." };
    }
    for (const key of Object.keys(rawParams)) {
      if (!declaredNames.has(key)) {
        return { ok: false, message: `Undeclared command parameter '${key}'.` };
      }
    }
  }

  for (const param of params) {
    const rawValue = rawParams?.[param.name];
    if (rawValue === undefined) {
      if (param.required === true) {
        return { ok: false, message: `Missing required parameter '${param.name}'.` };
      }
      continue;
    }
    const error = appendCommandParamArgv(argv, param, rawValue);
    if (error !== null) {
      return { ok: false, message: error };
    }
  }

  return { ok: true, argv };
}
