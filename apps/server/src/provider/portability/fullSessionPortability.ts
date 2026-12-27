import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";

import {
  ProviderInstanceEnvironmentVariableName,
  type ProviderDriverKind,
  type ProviderInstanceEnvironment,
  type ProviderInstanceEnvironmentVariable,
  type ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import {
  PortabilityError,
  PortabilityFullSessionBundle,
  T3_ACCOUNTS_MAX_AUTH_FILES_PER_ENTRY,
  T3_ACCOUNTS_MAX_AUTH_FILE_BYTES,
  isSafeRelativeAuthPath,
  type PortabilityAuthFileTargetRoot,
  type PortabilityExportedAuthFile,
  type PortabilityExportedResolvedSecret,
  type PortabilityExportedSecretReference,
} from "@t3tools/contracts/providerPortability";
import type { SecretReference } from "@t3tools/contracts/secretReference";
import { isSecretReference } from "@t3tools/contracts/settingsSecretValue";
import { expandHomePath } from "@t3tools/provider-core/server/pathExpansion";
import * as SecretResolver from "@t3tools/secret-provider-core/server/SecretResolver";

import { SECRET_REDACTED } from "../../settingsSecrets.ts";

const MAX_TOTAL_RAW_AUTH_BYTES_PER_ENTRY = 256 * 1024;
const MAX_ENV_VAR_VALUE_LENGTH = 16_384;
const MAX_RESOLVED_SECRETS = 16;
const decodeBundle = Schema.decodeUnknownSync(PortabilityFullSessionBundle);
const decodeEnvVarName = Schema.decodeUnknownOption(ProviderInstanceEnvironmentVariableName);

interface DriverAuthFileCandidate {
  readonly relativePath: string;
  readonly targetRoot: PortabilityAuthFileTargetRoot;
}

interface DriverFullSessionSpec {
  readonly rotatingSession: boolean;
  readonly isolationEnvVar?: string;
  readonly setsConfigHomePath?: boolean;
  readonly ambientEnvVars: ReadonlyArray<string>;
  readonly configSecretFields: ReadonlyArray<string>;
  readonly fileCandidates: ReadonlyArray<DriverAuthFileCandidate>;
  readonly note: string;
  readonly keychainCaveat?: string;
}

const DRIVER_FULL_SESSION_SPECS: Readonly<Record<string, DriverFullSessionSpec>> = {
  codex: {
    rotatingSession: true,
    isolationEnvVar: "CODEX_HOME",
    setsConfigHomePath: true,
    ambientEnvVars: ["OPENAI_API_KEY"],
    configSecretFields: ["apiKey"],
    fileCandidates: [{ relativePath: "auth.json", targetRoot: "provider_home" }],
    note: "Copies Codex auth.json and OPENAI_API_KEY into an isolated folder on the destination.",
    keychainCaveat:
      "Rotating OAuth tokens in auth.json can sign out the other device if both stay online and refresh at once.",
  },
  claudeAgent: {
    rotatingSession: true,
    isolationEnvVar: "CLAUDE_CONFIG_DIR",
    setsConfigHomePath: true,
    ambientEnvVars: ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"],
    configSecretFields: ["apiKey"],
    fileCandidates: [
      { relativePath: ".credentials.json", targetRoot: "provider_home" },
      { relativePath: "credentials.json", targetRoot: "provider_home" },
    ],
    note: "Copies Claude credential files and Anthropic env keys into an isolated config folder on the destination.",
    keychainCaveat:
      "On macOS, Claude stores some subscription logins in Keychain rather than a file; those require signing in again if no credential file exists.",
  },
  cursor: {
    rotatingSession: true,
    isolationEnvVar: "CURSOR_CONFIG_DIR",
    ambientEnvVars: ["CURSOR_API_KEY", "CURSOR_API_ENDPOINT"],
    configSecretFields: ["apiKey"],
    fileCandidates: [
      { relativePath: "auth.json", targetRoot: "provider_home" },
      { relativePath: "credentials.json", targetRoot: "provider_home" },
      { relativePath: "cli-config.json", targetRoot: "provider_home" },
    ],
    note: "Copies Grok Build (cursor) auth files and CURSOR_API_KEY into an isolated config folder.",
    keychainCaveat:
      "Vendor keychain entries are not portable files; rotating sessions may log out the other device if used concurrently.",
  },
  antigravity: {
    rotatingSession: true,
    isolationEnvVar: "ANTIGRAVITY_DATA_DIR",
    ambientEnvVars: ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
    configSecretFields: ["apiKey"],
    fileCandidates: [
      { relativePath: "oauth_creds.json", targetRoot: "provider_home" },
      { relativePath: "google_accounts.json", targetRoot: "provider_home" },
      { relativePath: "auth.json", targetRoot: "provider_home" },
      { relativePath: "credentials.json", targetRoot: "provider_home" },
    ],
    note: "Copies Antigravity auth files and Gemini/Google API keys into an isolated data folder.",
    keychainCaveat:
      "OAuth sessions can rotate and invalidate the other device; host ADC files outside the provider folder are not copied.",
  },
  githubCopilot: {
    rotatingSession: true,
    isolationEnvVar: "COPILOT_HOME",
    ambientEnvVars: ["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"],
    configSecretFields: [],
    fileCandidates: [
      { relativePath: "config.json", targetRoot: "provider_home" },
      { relativePath: "hosts.json", targetRoot: "provider_home" },
      { relativePath: "apps.json", targetRoot: "provider_home" },
    ],
    note: "Copies Copilot file-stored auth and GitHub tokens scoped only to this provider instance (repo gh/git stays unchanged).",
    keychainCaveat:
      "Logins stored only in the OS keychain cannot be copied as plain files; use an instance token or sign in on destination if no file exists.",
  },
  opencode: {
    rotatingSession: false,
    isolationEnvVar: "XDG_DATA_HOME",
    ambientEnvVars: ["OPENCODE_AUTH_CONTENT"],
    configSecretFields: ["serverPassword"],
    fileCandidates: [{ relativePath: "opencode/auth.json", targetRoot: "xdg_data" }],
    note: "Copies OpenCode auth.json, serverPassword, and OPENCODE_AUTH_CONTENT into an isolated XDG data folder.",
  },
  pi: {
    rotatingSession: true,
    isolationEnvVar: "PI_CODING_AGENT_DIR",
    ambientEnvVars: [],
    configSecretFields: [],
    fileCandidates: [
      { relativePath: "auth.json", targetRoot: "provider_home" },
      { relativePath: "credentials.json", targetRoot: "provider_home" },
    ],
    note: "Copies Pi auth files into an isolated PI_CODING_AGENT_DIR folder on the destination.",
  },
  fx: {
    rotatingSession: true,
    isolationEnvVar: "FX_HOME",
    ambientEnvVars: [],
    configSecretFields: [],
    fileCandidates: [
      { relativePath: "auth.json", targetRoot: "provider_home" },
      { relativePath: "credentials.json", targetRoot: "provider_home" },
    ],
    note: "Copies fx auth files into an isolated FX_HOME folder on the destination.",
  },
  kiro: {
    rotatingSession: true,
    isolationEnvVar: "XDG_DATA_HOME",
    ambientEnvVars: [],
    configSecretFields: [],
    fileCandidates: [
      { relativePath: "kiro-cli/auth.json", targetRoot: "xdg_data" },
      { relativePath: "kiro-cli/credentials.json", targetRoot: "xdg_data" },
      { relativePath: "kiro-cli/sso-cache.json", targetRoot: "xdg_data" },
    ],
    note: "Copies Kiro file-stored auth into an isolated XDG data folder when present.",
    keychainCaveat: "Logins kept only in the OS keychain are not portable files.",
  },
  muse: {
    rotatingSession: true,
    isolationEnvVar: "MUSE_HOME",
    ambientEnvVars: ["META_API_KEY"],
    configSecretFields: [],
    fileCandidates: [
      { relativePath: "auth.json", targetRoot: "provider_home" },
      { relativePath: "credentials.json", targetRoot: "provider_home" },
    ],
    note: "Copies Muse Code auth files and META_API_KEY into an isolated MUSE_HOME folder.",
  },
};

export interface FullSessionEligibilityInfo {
  readonly canExportFullSession: boolean;
  readonly fullSessionRequiresRotatingWarning: boolean;
  readonly fullSessionNote?: string;
}

export function getFullSessionEligibility(driver: ProviderDriverKind): FullSessionEligibilityInfo {
  const spec = DRIVER_FULL_SESSION_SPECS[driver];
  if (spec === undefined) {
    return {
      canExportFullSession: false,
      fullSessionRequiresRotatingWarning: false,
    };
  }
  return {
    canExportFullSession: true,
    fullSessionRequiresRotatingWarning: spec.rotatingSession,
    fullSessionNote: spec.note,
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isUsableSecretString(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (value === SECRET_REDACTED || value.includes(SECRET_REDACTED)) return false;
  const trimmed = value.trim();
  return trimmed.length > 0 && trimmed.length <= MAX_ENV_VAR_VALUE_LENGTH;
}

function envValue(
  instanceEnv: ProviderInstanceEnvironment | undefined,
  hostEnv: NodeJS.ProcessEnv,
  name: string,
): string | undefined {
  const fromInstance = instanceEnv?.find(
    (variable) =>
      variable.name === name &&
      variable.valueRedacted !== true &&
      typeof variable.value === "string" &&
      !isSecretReference(variable.value) &&
      isUsableSecretString(variable.value),
  )?.value;
  if (typeof fromInstance === "string") return fromInstance.trim();
  const fromHost = hostEnv[name];
  return isUsableSecretString(fromHost) ? fromHost.trim() : undefined;
}

function resolveSourceDirs(input: {
  readonly driver: ProviderDriverKind;
  readonly config: unknown;
  readonly instanceEnv: ProviderInstanceEnvironment | undefined;
  readonly hostEnv: NodeJS.ProcessEnv;
  readonly homeDir: string;
  readonly path: Path.Path;
  readonly extraRoots?: ReadonlyArray<string>;
}): Partial<Record<PortabilityAuthFileTargetRoot, ReadonlyArray<string>>> {
  const { driver, config, instanceEnv, hostEnv, homeDir, path } = input;
  const cfg = isPlainRecord(config) ? config : {};
  const configHome = typeof cfg.homePath === "string" ? cfg.homePath.trim() : "";
  const expand = (dir: string) => path.resolve(expandHomePath(dir, homeDir));
  const xdgData =
    envValue(instanceEnv, hostEnv, "XDG_DATA_HOME") || path.join(homeDir, ".local", "share");
  const xdgConfig =
    envValue(instanceEnv, hostEnv, "XDG_CONFIG_HOME") || path.join(homeDir, ".config");

  const unique = (dirs: ReadonlyArray<string>) =>
    Array.from(new Set(dirs.filter((dir) => dir.trim().length > 0).map(expand)));

  switch (driver) {
    case "codex": {
      const codexEnvHome = envValue(instanceEnv, hostEnv, "CODEX_HOME");
      return {
        provider_home: unique([
          ...(input.extraRoots ?? []),
          ...(configHome ? [configHome] : []),
          ...(codexEnvHome ? [codexEnvHome] : []),
          path.join(homeDir, ".codex"),
        ]),
      };
    }
    case "claudeAgent": {
      const claudeEnvHome = envValue(instanceEnv, hostEnv, "CLAUDE_CONFIG_DIR");
      return {
        provider_home: unique([
          ...(input.extraRoots ?? []),
          ...(configHome ? [configHome] : []),
          ...(claudeEnvHome ? [claudeEnvHome] : []),
          path.join(homeDir, ".claude"),
        ]),
      };
    }
    case "cursor": {
      const cursorEnvHome = envValue(instanceEnv, hostEnv, "CURSOR_CONFIG_DIR");
      return {
        provider_home: unique([
          ...(input.extraRoots ?? []),
          ...(cursorEnvHome ? [cursorEnvHome] : []),
          path.join(xdgConfig, "cursor"),
        ]),
      };
    }
    case "antigravity": {
      const agData = envValue(instanceEnv, hostEnv, "ANTIGRAVITY_DATA_DIR")
        ?.split(",")
        .map((segment) => segment.trim())
        .filter(Boolean);
      return {
        provider_home: unique([
          ...(input.extraRoots ?? []),
          ...(agData ?? []),
          path.join(homeDir, ".gemini", "antigravity-cli"),
          path.join(homeDir, ".gemini", "antigravity"),
          path.join(homeDir, ".gemini"),
          path.join(xdgConfig, "antigravity"),
        ]),
      };
    }
    case "githubCopilot": {
      const copilotEnvHome = envValue(instanceEnv, hostEnv, "COPILOT_HOME");
      return {
        provider_home: unique([
          ...(input.extraRoots ?? []),
          ...(copilotEnvHome ? [copilotEnvHome] : []),
          path.join(homeDir, ".copilot"),
        ]),
      };
    }
    case "opencode": {
      return {
        xdg_data: unique([xdgData]),
      };
    }
    case "pi": {
      const piEnvHome = envValue(instanceEnv, hostEnv, "PI_CODING_AGENT_DIR");
      return {
        provider_home: unique([
          ...(input.extraRoots ?? []),
          ...(piEnvHome ? [piEnvHome] : []),
          path.join(homeDir, ".pi", "agent"),
        ]),
      };
    }
    case "fx": {
      const fxEnvHome = envValue(instanceEnv, hostEnv, "FX_HOME");
      return {
        provider_home: unique([
          ...(input.extraRoots ?? []),
          ...(fxEnvHome ? [fxEnvHome] : []),
          path.join(homeDir, ".fx"),
        ]),
      };
    }
    case "kiro": {
      return {
        xdg_data: unique([xdgData]),
      };
    }
    case "muse": {
      const museEnvHome = envValue(instanceEnv, hostEnv, "MUSE_HOME");
      return {
        provider_home: unique([
          ...(input.extraRoots ?? []),
          ...(museEnvHome ? [museEnvHome] : []),
          path.join(homeDir, ".muse"),
        ]),
      };
    }
    default:
      return {};
  }
}

export function collectInstanceSecretReferences(input: {
  readonly config: unknown;
  readonly environment: ProviderInstanceEnvironment | undefined;
  readonly existing?: ReadonlyArray<PortabilityExportedSecretReference>;
}): Array<PortabilityExportedSecretReference> {
  const result: Array<PortabilityExportedSecretReference> = [];
  const seen = new Set<string>();
  const push = (entry: PortabilityExportedSecretReference) => {
    if (result.length >= MAX_RESOLVED_SECRETS) return;
    const key = `${entry.reference.provider}\0${entry.reference.reference}\0${entry.envVarName ?? ""}\0${entry.targetField ?? ""}`;
    if (seen.has(key)) return;
    seen.add(key);
    result.push(entry);
  };

  for (const ref of input.existing ?? []) {
    push(ref);
  }
  for (const variable of input.environment ?? []) {
    if (!isSecretReference(variable.value)) continue;
    push({
      reference: variable.value,
      envVarName: variable.name,
    });
  }
  if (isPlainRecord(input.config)) {
    for (const [key, value] of Object.entries(input.config)) {
      if (!isSecretReference(value)) continue;
      push({
        reference: value,
        targetField: key,
      });
    }
  }
  return result;
}

export interface CaptureFullSessionInput {
  readonly driver: ProviderDriverKind;
  readonly instanceId: ProviderInstanceId;
  readonly config: unknown;
  readonly environment: ProviderInstanceEnvironment | undefined;
  readonly includeFullSession: boolean;
  readonly includeResolvedVaultSecrets: boolean;
  readonly secretReferences?: ReadonlyArray<PortabilityExportedSecretReference>;
  readonly hostEnv: NodeJS.ProcessEnv;
  readonly homeDir: string;
  readonly extraAuthRoots?: ReadonlyArray<string>;
}

export interface CaptureFullSessionResult {
  readonly bundle?: PortabilityFullSessionBundle;
  readonly redactValues: ReadonlyArray<string>;
  readonly warnings: ReadonlyArray<string>;
}

export const captureFullSessionBundle = Effect.fn("FullSessionPortability.capture")(function* (
  input: CaptureFullSessionInput,
): Effect.fn.Return<CaptureFullSessionResult, PortabilityError, FileSystem.FileSystem | Path.Path> {
  const spec = DRIVER_FULL_SESSION_SPECS[input.driver];
  const redactValues: Array<string> = [];
  const warnings: Array<string> = [];
  const authFiles: Array<PortabilityExportedAuthFile> = [];
  const envVars: Record<string, string> = {};
  const configFields: Record<string, string> = {};
  const resolvedSecrets: Array<PortabilityExportedResolvedSecret> = [];

  if (input.includeFullSession && spec !== undefined) {
    const fs = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const sourceDirs = resolveSourceDirs({
      driver: input.driver,
      config: input.config,
      instanceEnv: input.environment,
      hostEnv: input.hostEnv,
      homeDir: input.homeDir,
      path,
      ...(input.extraAuthRoots !== undefined ? { extraRoots: input.extraAuthRoots } : {}),
    });

    let totalRawBytes = 0;
    const seenRelativePaths = new Set<string>();

    for (const candidate of spec.fileCandidates) {
      if (authFiles.length >= T3_ACCOUNTS_MAX_AUTH_FILES_PER_ENTRY) break;
      if (!isSafeRelativeAuthPath(candidate.relativePath)) continue;
      if (seenRelativePaths.has(`${candidate.targetRoot}:${candidate.relativePath}`)) continue;

      const dirs = sourceDirs[candidate.targetRoot] ?? [];
      for (const dir of dirs) {
        const candidatePath = path.join(dir, candidate.relativePath);
        const resolvedRoot = path.resolve(dir);
        const resolvedPath = path.resolve(candidatePath);
        if (!resolvedPath.startsWith(`${resolvedRoot}${path.sep}`)) continue;

        const isSymlink = yield* fs.readLink(resolvedPath).pipe(
          Effect.as(true),
          Effect.orElseSucceed(() => false),
        );
        if (isSymlink) continue;

        const info = yield* fs.stat(resolvedPath).pipe(Effect.option);
        if (Option.isNone(info) || info.value.type !== "File") continue;
        const sizeBytes = Number(info.value.size);
        if (!Number.isFinite(sizeBytes) || sizeBytes <= 0) continue;
        if (sizeBytes > T3_ACCOUNTS_MAX_AUTH_FILE_BYTES) {
          warnings.push(
            `Skipped ${candidate.relativePath}: exceeds ${Math.round(T3_ACCOUNTS_MAX_AUTH_FILE_BYTES / 1024)} KiB limit.`,
          );
          break;
        }
        if (totalRawBytes + sizeBytes > MAX_TOTAL_RAW_AUTH_BYTES_PER_ENTRY) {
          warnings.push(`Skipped ${candidate.relativePath}: entry auth file budget reached.`);
          break;
        }

        const rawBytes = yield* fs.readFile(resolvedPath).pipe(Effect.option);
        if (Option.isNone(rawBytes)) continue;
        totalRawBytes += rawBytes.value.byteLength;
        seenRelativePaths.add(`${candidate.targetRoot}:${candidate.relativePath}`);
        authFiles.push({
          relativePath: candidate.relativePath,
          targetRoot: candidate.targetRoot,
          contentBase64: Buffer.from(rawBytes.value).toString("base64"),
          mode: 0o600,
        });
        break;
      }
    }

    for (const varName of spec.ambientEnvVars) {
      const value = envValue(input.environment, input.hostEnv, varName);
      if (value === undefined) continue;
      envVars[varName] = value;
      if (value.length >= 3) redactValues.push(value);
    }

    if (isPlainRecord(input.config)) {
      for (const field of spec.configSecretFields) {
        const value = input.config[field];
        if (!isUsableSecretString(value)) continue;
        configFields[field] = value.trim();
        if (value.trim().length >= 3) redactValues.push(value.trim());
      }
    }

    if (
      authFiles.length === 0 &&
      Object.keys(envVars).length === 0 &&
      Object.keys(configFields).length === 0
    ) {
      warnings.push(
        spec.keychainCaveat ??
          "No readable local auth files or ambient API keys were found for this account; sign-in on the destination may still be required.",
      );
    } else if (spec.keychainCaveat !== undefined) {
      warnings.push(spec.keychainCaveat);
    }
  }

  if (input.includeResolvedVaultSecrets) {
    const refs = collectInstanceSecretReferences({
      config: input.config,
      environment: input.environment,
      ...(input.secretReferences !== undefined ? { existing: input.secretReferences } : {}),
    });
    if (refs.length > 0) {
      const secretResolverOpt = yield* Effect.serviceOption(SecretResolver.SecretResolver);
      if (Option.isNone(secretResolverOpt)) {
        warnings.push("Secret resolver is unavailable; vault references were kept unresolved.");
      } else {
        const values = yield* secretResolverOpt.value.read(
          refs.map((entry) => entry.reference satisfies SecretReference),
          { fresh: false },
        );
        for (let index = 0; index < refs.length; index += 1) {
          const ref = refs[index]!;
          const resolved = values[index];
          if (!isUsableSecretString(resolved)) {
            warnings.push(
              `Could not resolve secret reference ${ref.reference.provider}:${ref.reference.reference}; left unresolved.`,
            );
            continue;
          }
          const trimmed = resolved.trim();
          resolvedSecrets.push({
            reference: ref.reference,
            ...(ref.targetField !== undefined ? { targetField: ref.targetField } : {}),
            ...(ref.envVarName !== undefined ? { envVarName: ref.envVarName } : {}),
            value: trimmed,
          });
          if (trimmed.length >= 3) redactValues.push(trimmed);
        }
      }
    }
  }

  const hasContent =
    authFiles.length > 0 ||
    Object.keys(envVars).length > 0 ||
    Object.keys(configFields).length > 0 ||
    resolvedSecrets.length > 0;

  if (!hasContent) {
    return { redactValues, warnings };
  }

  const rotatingSession =
    (spec?.rotatingSession === true && authFiles.length > 0) ||
    (input.driver === "codex" && authFiles.length > 0);

  const bundle = yield* Effect.try({
    try: () =>
      decodeBundle({
        ...(authFiles.length > 0 ? { authFiles } : {}),
        ...(Object.keys(envVars).length > 0 ? { envVars } : {}),
        ...(Object.keys(configFields).length > 0 ? { configFields } : {}),
        ...(resolvedSecrets.length > 0 ? { resolvedSecrets } : {}),
        rotatingSession,
        warnings,
      }),
    catch: () =>
      new PortabilityError({
        reason: "invalid_archive",
        message: "Captured full-session bundle failed strict schema validation.",
        retryable: false,
      }),
  });

  return { bundle, redactValues, warnings };
});

function sanitizePathSegment(value: string): string {
  const cleaned = value.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 96);
  return cleaned.length > 0 ? cleaned : "default";
}

export interface RestoreFullSessionResult {
  readonly configPatch: Record<string, unknown>;
  readonly environment: ProviderInstanceEnvironment | undefined;
  readonly isolatedHomeDir?: string;
}

export const restoreFullSessionBundle = Effect.fn("FullSessionPortability.restore")(
  function* (input: {
    readonly stateDir: string;
    readonly driver: ProviderDriverKind;
    readonly instanceId: ProviderInstanceId;
    readonly bundle: PortabilityFullSessionBundle;
    readonly existingConfig: unknown;
    readonly existingEnvironment: ProviderInstanceEnvironment | undefined;
  }): Effect.fn.Return<
    RestoreFullSessionResult,
    PortabilityError,
    FileSystem.FileSystem | Path.Path
  > {
    const fs = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const spec = DRIVER_FULL_SESSION_SPECS[input.driver];

    const configPatch: Record<string, unknown> = isPlainRecord(input.existingConfig)
      ? { ...input.existingConfig }
      : {};
    const envMap = new Map<string, ProviderInstanceEnvironmentVariable>();
    for (const variable of input.existingEnvironment ?? []) {
      envMap.set(variable.name, variable);
    }

    let isolatedHomeDir: string | undefined;
    const authFiles = input.bundle.authFiles ?? [];
    if (authFiles.length > 0) {
      const baseRoot = path.resolve(
        input.stateDir,
        "portability-homes",
        sanitizePathSegment(input.driver),
        sanitizePathSegment(input.instanceId),
      );
      yield* fs.makeDirectory(baseRoot, { recursive: true, mode: 0o700 }).pipe(
        Effect.mapError(
          (cause) =>
            new PortabilityError({
              reason: "storage",
              message: "Failed to create isolated provider auth directory.",
              retryable: false,
              cause,
            }),
        ),
      );
      isolatedHomeDir = baseRoot;

      const rootDirByTarget = new Map<PortabilityAuthFileTargetRoot, string>([
        ["provider_home", baseRoot],
        ["xdg_data", path.join(baseRoot, "xdg-data")],
        ["xdg_config", path.join(baseRoot, "xdg-config")],
        ["user_home", path.join(baseRoot, "home")],
      ]);

      for (const file of authFiles) {
        if (!isSafeRelativeAuthPath(file.relativePath)) {
          return yield* new PortabilityError({
            reason: "invalid_archive",
            message: "Auth file path in backup failed safety validation.",
            retryable: false,
          });
        }
        const targetRootDir = path.resolve(rootDirByTarget.get(file.targetRoot) ?? baseRoot);
        const destPath = path.resolve(targetRootDir, file.relativePath);
        if (!destPath.startsWith(`${targetRootDir}${path.sep}`)) {
          return yield* new PortabilityError({
            reason: "invalid_archive",
            message: "Auth file destination escaped isolated provider directory.",
            retryable: false,
          });
        }
        const bytes = Buffer.from(file.contentBase64, "base64");
        if (bytes.byteLength === 0 || bytes.byteLength > T3_ACCOUNTS_MAX_AUTH_FILE_BYTES) {
          return yield* new PortabilityError({
            reason: "invalid_archive",
            message: "Auth file payload in backup exceeds allowed bounds.",
            retryable: false,
          });
        }
        const parentDir = path.dirname(destPath);
        yield* fs.makeDirectory(parentDir, { recursive: true, mode: 0o700 }).pipe(
          Effect.mapError(
            (cause) =>
              new PortabilityError({
                reason: "storage",
                message: "Failed to create isolated auth subdirectory.",
                retryable: false,
                cause,
              }),
          ),
        );
        const nowMs = yield* Clock.currentTimeMillis;
        const tempPath = `${destPath}.tmp-${nowMs}-${sanitizePathSegment(file.relativePath)}`;
        const writeEffect = fs.writeFile(tempPath, bytes, { mode: 0o600 }).pipe(
          Effect.andThen(fs.rename(tempPath, destPath)),
          Effect.onError(() => fs.remove(tempPath).pipe(Effect.ignore)),
        );
        yield* writeEffect.pipe(
          Effect.mapError(
            (cause) =>
              new PortabilityError({
                reason: "storage",
                message: "Failed to write restored provider auth file.",
                retryable: false,
                cause,
              }),
          ),
        );
      }

      if (spec?.isolationEnvVar !== undefined) {
        const envName = decodeEnvVarName(spec.isolationEnvVar);
        const isolatedTarget =
          spec.isolationEnvVar === "XDG_DATA_HOME"
            ? path.join(baseRoot, "xdg-data")
            : spec.isolationEnvVar === "XDG_CONFIG_HOME"
              ? path.join(baseRoot, "xdg-config")
              : baseRoot;
        if (Option.isSome(envName)) {
          envMap.set(envName.value, {
            name: envName.value,
            value: isolatedTarget,
            sensitive: false,
            valueRedacted: false,
          });
        }
      }
      if (spec?.setsConfigHomePath === true) {
        configPatch.homePath = baseRoot;
      }
    }

    for (const [key, value] of Object.entries(input.bundle.envVars ?? {})) {
      const envName = decodeEnvVarName(key);
      if (Option.isNone(envName) || !isUsableSecretString(value)) continue;
      envMap.set(envName.value, {
        name: envName.value,
        value: value.trim(),
        sensitive: true,
        valueRedacted: false,
      });
    }

    for (const [key, value] of Object.entries(input.bundle.configFields ?? {})) {
      if (!isUsableSecretString(value)) continue;
      configPatch[key] = value.trim();
    }

    for (const secret of input.bundle.resolvedSecrets ?? []) {
      if (!isUsableSecretString(secret.value)) continue;
      if (secret.envVarName !== undefined) {
        envMap.set(secret.envVarName, {
          name: secret.envVarName,
          value: secret.value.trim(),
          sensitive: true,
          valueRedacted: false,
        });
      } else if (secret.targetField !== undefined) {
        configPatch[secret.targetField] = secret.value.trim();
      }
    }

    const nextEnvironment = envMap.size > 0 ? Array.from(envMap.values()) : undefined;

    return {
      configPatch,
      environment: nextEnvironment,
      ...(isolatedHomeDir !== undefined ? { isolatedHomeDir } : {}),
    };
  },
);
