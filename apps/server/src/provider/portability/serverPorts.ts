import {
  AuthAdministrativeClientScopes,
  mcpClientScopes,
  type AuthEnvironmentScope,
} from "@t3tools/contracts/auth";
import { EnvironmentId, PositiveInt, TrimmedNonEmptyString } from "@t3tools/contracts/baseSchemas";
import {
  ProviderDriverKind,
  ProviderInstanceId,
  type ProviderInstanceConfig,
  type ProviderInstanceEnvironment,
  type ProviderInstanceEnvironmentVariable,
} from "@t3tools/contracts/providerInstance";
import {
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityEligibilityListResult,
  PortabilityError,
  PortabilityExportedCredential,
  PortabilityHandoffReview,
  type LinkedExecutionMode,
  type PortabilityEnvironmentHint,
  type PortabilityErrorReason,
  type PortabilityIdentityHint,
  type PortabilityOperationId,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId } from "@t3tools/contracts/secretReference";
import { WarmUpPrompt } from "@t3tools/contracts/warmUp";
import type { AnyProviderDriver } from "@t3tools/provider-core/server/driver";
import type {
  PortabilityDriverDescriptor,
  ProviderPortabilityApplyCredentialResult,
} from "@t3tools/provider-core/server/portability";
import * as FeatureFlags from "@t3tools/shared/FeatureFlags";
import {
  isLocalLoopbackHost,
  isSharedAddressSpaceHost,
  isTailnetHost,
} from "@t3tools/shared/hostClassification";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Context from "effect/Context";
import * as Digest from "effect/crypto/Digest";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpServerRequest from "effect/http/HttpServerRequest";
import * as SqlClient from "effect/sql/SqlClient";
import * as NodeNet from "node:net";

import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import { isTailscalePeerRequest } from "../../auth/utils.ts";
import * as ServerConfig from "../../config.ts";
import * as ServerEnvironment from "../../environment/ServerEnvironment.ts";
import * as ProjectStore from "../../orchestration-v2/ProjectStore.ts";
import * as PeerLinks from "../../peer/PeerLinks.ts";
import { requestUrl } from "../../requestUrl.ts";
import * as ServerSettings from "../../serverSettings.ts";
import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import * as WarmUpService from "../../warmUp/WarmUpService.ts";
import { BUILT_IN_DRIVERS, type BuiltInDriversEnv } from "../builtInDrivers.ts";
import { deriveProviderInstanceConfigMap } from "../ProviderInstanceRegistryHydration.ts";
import * as ProviderRegistry from "../ProviderRegistry.ts";
import * as ArchiveCodec from "./archiveCodec.ts";
import * as AutomationPortabilityService from "./automationPortabilityService.ts";
import * as CredentialPortability from "./credentialPortability.ts";
import * as ExportService from "./exportService.ts";
import * as FullSessionPortability from "./fullSessionPortability.ts";
import * as ImportCommitService from "./importCommitService.ts";
import * as ImportPlanner from "./importPlanner.ts";
import * as LinkedAccountGrantService from "./linkedAccountGrantService.ts";
import * as LinkedHostExecutionRouter from "./linkedHostExecutionRouter.ts";
import * as LocalHostAuthService from "./localHostAuthService.ts";
import * as PassiveVerifier from "./passiveVerifier.ts";
import * as PeerTransportAdapters from "./peerTransportAdapters.ts";
import * as PortabilityRpcFacade from "./portabilityRpcFacade.ts";
import * as ReviewService from "./reviewService.ts";
import * as SingleOwnerTransfer from "./singleOwnerTransfer.ts";
import * as SqliteStores from "./sqliteStores.ts";
import * as TransportSecurity from "./transportSecurity.ts";
import * as WarmUpMapper from "./warmUpMapper.ts";

const hasSqliteTable = (sql: SqlClient.SqlClient, tableName: string) =>
  sql<{ readonly ok: number }>`
    SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = ${tableName} LIMIT 1
  `.pipe(
    Effect.map((rows) => rows.length > 0),
    Effect.orElseSucceed(() => false),
  );

const MAX_REVIEW_INTENTS = 64;
const FORWARDING_HEADER_NAMES = [
  "x-forwarded-for",
  "x-forwarded-proto",
  "x-forwarded-host",
  "x-forwarded-port",
  "forwarded",
  "x-real-ip",
  "cf-ray",
  "via",
] as const;

const decodeSecretProviderId = Schema.decodeUnknownOption(SecretProviderId);
const decodeTrimmedNonEmpty = Schema.decodeUnknownOption(TrimmedNonEmptyString);
const ExportedCredentialJson = Schema.fromJsonString(PortabilityExportedCredential);
const decodeExportedCredentialJson = Schema.decodeEffect(ExportedCredentialJson);
const encodeExportedCredentialJson = Schema.encodeEffect(ExportedCredentialJson);
const decodeEligibilityResult = Schema.decodeUnknownEffect(PortabilityEligibilityListResult);
const decodeHandoffReview = Schema.decodeUnknownEffect(PortabilityHandoffReview);
const isPortabilityError = Schema.is(PortabilityError);

function makePortabilityError(
  reason: PortabilityErrorReason,
  message: string,
  retryable = false,
): PortabilityError {
  return new PortabilityError({ reason, message: message.slice(0, 512), retryable });
}

function normalizeRemoteAddress(raw: string | null | undefined): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (trimmed.length === 0) return undefined;
  return trimmed.startsWith("::ffff:") ? trimmed.slice("::ffff:".length) : trimmed;
}

function isLoopbackIp(address: string): boolean {
  return (NodeNet.isIPv4(address) && address.startsWith("127.")) || address === "::1";
}

function readSocketMetadata(source: unknown): {
  readonly remoteAddress?: string;
  readonly encrypted?: boolean;
  readonly authorized?: boolean;
} {
  if (source === null || typeof source !== "object") {
    return {};
  }
  const candidate = source as {
    readonly remoteAddress?: string | null;
    readonly socket?: {
      readonly remoteAddress?: string | null;
      readonly encrypted?: boolean;
      readonly authorized?: boolean;
    };
  };
  const remoteAddress = normalizeRemoteAddress(
    candidate.socket?.remoteAddress ?? candidate.remoteAddress,
  );
  return {
    ...(remoteAddress !== undefined ? { remoteAddress } : {}),
    ...(candidate.socket?.encrypted === true ? { encrypted: true } : {}),
    ...(candidate.socket?.authorized === true ? { authorized: true } : {}),
  };
}

/**
 * Derives fail-closed transport security metadata from an incoming HTTP/WS upgrade request
 * without trusting unverified forwarding headers or spoofing loopback/TLS claims.
 */
export function derivePortabilityTransportContext(
  request: HttpServerRequest.HttpServerRequest,
): PortabilityRpcFacade.PortabilityRpcTransportContext {
  const socket = readSocketMetadata(request.source);
  const hasForwardingHeaders = FORWARDING_HEADER_NAMES.some(
    (name) => request.headers[name] !== undefined,
  );
  const forwardedClientIp = normalizeRemoteAddress(
    request.headers["x-forwarded-for"]?.split(",").at(-1),
  );
  const isTailscalePeer = isTailscalePeerRequest(request);
  const isTrustedTailscaleServe =
    socket.remoteAddress !== undefined &&
    isLoopbackIp(socket.remoteAddress) &&
    request.headers["cf-ray"] === undefined &&
    request.headers["x-forwarded-proto"] === "https" &&
    forwardedClientIp !== undefined &&
    NodeNet.isIP(forwardedClientIp) !== 0 &&
    (isTailnetHost(forwardedClientIp) || isSharedAddressSpaceHost(forwardedClientIp));

  const parsedUrl = requestUrl(request);
  const urlIndicatesLoopback =
    Option.isSome(parsedUrl) && isLocalLoopbackHost(parsedUrl.value.hostname);
  const isLoopback =
    socket.remoteAddress !== undefined
      ? isLoopbackIp(socket.remoteAddress) && !hasForwardingHeaders
      : urlIndicatesLoopback && !hasForwardingHeaders;

  const isSocketTls = socket.encrypted === true || request.protocol === "https";
  const isTls = isSocketTls || isTailscalePeer || isTrustedTailscaleServe;
  const peerVerified =
    isTailscalePeer || isTrustedTailscaleServe || (isSocketTls && socket.authorized === true);
  const verifiedPeerIdentity = isTailscalePeer
    ? socket.remoteAddress
    : isTrustedTailscaleServe
      ? forwardedClientIp
      : undefined;

  return {
    scheme: isTls ? "https" : "http",
    isLoopback,
    ...(socket.remoteAddress !== undefined ? { remoteAddress: socket.remoteAddress } : {}),
    isTls,
    peerVerified,
    ...(verifiedPeerIdentity !== undefined ? { verifiedPeerIdentity } : {}),
    relayVerified: false,
    trustedProxyVerified: isTrustedTailscaleServe,
    headers: request.headers,
  };
}

// Built-in driver portability hooks remain strictly passive without extra runtime dependencies.
function asPassiveDriver(
  driver: AnyProviderDriver<BuiltInDriversEnv>,
): PortabilityDriverDescriptor<unknown, never> {
  return driver as unknown as PortabilityDriverDescriptor<unknown, never>;
}

const PASSIVE_BUILT_IN_DRIVERS: ReadonlyArray<PortabilityDriverDescriptor<unknown, never>> =
  BUILT_IN_DRIVERS.map(asPassiveDriver);

const BUILT_IN_DRIVER_BY_KIND = new Map<
  ProviderDriverKind,
  PortabilityDriverDescriptor<unknown, never>
>(PASSIVE_BUILT_IN_DRIVERS.map((driver) => [driver.driverKind, driver]));

const DRIVER_CONFIG_NORMALIZERS = new Map<ProviderDriverKind, (rawConfig: unknown) => unknown>(
  BUILT_IN_DRIVERS.map((driver) => {
    const decodeConfig = Schema.decodeUnknownOption(
      driver.configSchema as unknown as Parameters<typeof Schema.decodeUnknownOption>[0],
    );
    const defaultConfig =
      "defaultConfig" in driver && typeof driver.defaultConfig === "function"
        ? (driver.defaultConfig as () => unknown)
        : undefined;
    return [
      driver.driverKind,
      (rawConfig: unknown) => {
        const decoded = decodeConfig(rawConfig ?? {});
        if (Option.isSome(decoded)) return decoded.value;
        return defaultConfig ? defaultConfig() : (rawConfig ?? {});
      },
    ] as const;
  }),
);

function normalizeDriverConfig(driverKind: ProviderDriverKind, rawConfig: unknown): unknown {
  const normalizer = DRIVER_CONFIG_NORMALIZERS.get(driverKind);
  return normalizer ? normalizer(rawConfig) : (rawConfig ?? {});
}

function platformToEnvironmentOs(
  platform: NodeJS.Platform,
): ReviewService.PortabilityEnvironmentOs {
  switch (platform) {
    case "darwin":
      return "darwin";
    case "linux":
      return "linux";
    case "win32":
      return "windows";
    default:
      return "unknown";
  }
}

function normalizeMaterializedEnvironment(
  environment: ProviderInstanceEnvironment | undefined,
): ProviderInstanceEnvironment | undefined {
  if (environment === undefined) return undefined;
  return environment.map((variable) => {
    if (
      variable.valueRedacted === true &&
      typeof variable.value === "string" &&
      variable.value.trim().length > 0 &&
      variable.value !== SECRET_REDACTED &&
      !variable.value.includes(SECRET_REDACTED)
    ) {
      const { valueRedacted: _omit, ...rest } = variable;
      return rest;
    }
    return variable;
  });
}

function mergeRestoredEnvironment(
  base: ProviderInstanceEnvironment | undefined,
  extra: ProviderInstanceEnvironment | undefined,
): ProviderInstanceEnvironment | undefined {
  if (extra === undefined || extra.length === 0) return base;
  const merged = new Map<string, ProviderInstanceEnvironmentVariable>();
  for (const variable of base ?? []) {
    merged.set(variable.name, variable);
  }
  for (const variable of extra) {
    merged.set(variable.name, variable);
  }
  return Array.from(merged.values());
}

function mergeRestoredInstanceConfig(
  instance: ProviderInstanceConfig,
  patch: ProviderPortabilityApplyCredentialResult<unknown> | undefined,
): ProviderInstanceConfig {
  if (patch === undefined) return instance;
  const nextEnvironment = mergeRestoredEnvironment(instance.environment, patch.environment);
  const nextConfig =
    patch.config !== undefined &&
    typeof patch.config === "object" &&
    patch.config !== null &&
    !Array.isArray(patch.config)
      ? {
          ...(instance.config !== undefined &&
          typeof instance.config === "object" &&
          instance.config !== null &&
          !Array.isArray(instance.config)
            ? (instance.config as Record<string, unknown>)
            : {}),
          ...patch.config,
        }
      : instance.config;

  return {
    ...instance,
    ...(nextEnvironment !== undefined ? { environment: nextEnvironment } : {}),
    ...(nextConfig !== undefined ? { config: nextConfig } : {}),
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function driverSupportsLocalHostAuth(driverKind: ProviderDriverKind): boolean {
  const driver = BUILT_IN_DRIVER_BY_KIND.get(driverKind);
  return (
    driver?.portability?.methods?.some(
      (method) => typeof method.executeLocalHostAuth === "function",
    ) === true
  );
}

function buildSnapshotIdentityHint(snapshot: {
  readonly auth: {
    readonly email?: string | undefined;
    readonly profileId?: string | undefined;
    readonly workspaceId?: string | undefined;
  };
}): PortabilityIdentityHint | undefined {
  const accountEmail =
    snapshot.auth.email !== undefined && decodeTrimmedNonEmpty(snapshot.auth.email)._tag === "Some"
      ? snapshot.auth.email.trim()
      : undefined;
  const profileId =
    snapshot.auth.profileId !== undefined &&
    decodeTrimmedNonEmpty(snapshot.auth.profileId)._tag === "Some"
      ? snapshot.auth.profileId.trim()
      : undefined;
  const workspaceId =
    snapshot.auth.workspaceId !== undefined &&
    decodeTrimmedNonEmpty(snapshot.auth.workspaceId)._tag === "Some"
      ? snapshot.auth.workspaceId.trim()
      : undefined;
  if (accountEmail === undefined && profileId === undefined && workspaceId === undefined) {
    return undefined;
  }
  return {
    ...(accountEmail !== undefined ? { accountEmail } : {}),
    ...(profileId !== undefined ? { profileId } : {}),
    ...(workspaceId !== undefined ? { workspaceId } : {}),
  };
}

function driverExecutionModes(driverKind: ProviderDriverKind): ReadonlyArray<LinkedExecutionMode> {
  const driver = BUILT_IN_DRIVER_BY_KIND.get(driverKind);
  const modes = new Set<LinkedExecutionMode>(["host"]);
  for (const method of driver?.portability?.methods ?? []) {
    for (const mode of method.executionModes ?? []) {
      modes.add(mode);
    }
  }
  return Array.from(modes);
}

interface PendingCredentialPatches {
  readonly consumePatch: (
    driver: ProviderDriverKind,
    instanceId: ProviderInstanceId,
  ) => Effect.Effect<ProviderPortabilityApplyCredentialResult<unknown> | undefined>;
}

class PendingPortabilityCredentialPatches extends Context.Service<
  PendingPortabilityCredentialPatches,
  PendingCredentialPatches
>()("t3/provider/portability/serverPorts/PendingPortabilityCredentialPatches") {}

function resolveApplyCredentialMethodId(
  driver: PortabilityDriverDescriptor<unknown, never>,
  normalizedConfig: unknown,
  credential: PortabilityExportedCredential,
  stagedMethodId: string | undefined,
): string {
  if (stagedMethodId !== undefined && stagedMethodId.trim().length > 0) {
    return stagedMethodId.trim();
  }
  if (isRecord(normalizedConfig) && typeof normalizedConfig.authMethod === "string") {
    const trimmed = normalizedConfig.authMethod.trim();
    if (trimmed.length > 0) return trimmed;
  }
  const exportableMethods = (driver.portability?.methods ?? []).filter(
    (method) => method.credentialExportable === true,
  );
  if (credential.kind === "reusable_secret" && exportableMethods.length > 1) {
    const fieldKeys = new Set(Object.keys(credential.fields));
    const matching = exportableMethods.filter((method) =>
      (method.allowedExportEnvVarNames ?? []).some((envName) => fieldKeys.has(envName)),
    );
    if (matching.length === 1 && matching[0] !== undefined) {
      return matching[0].methodId;
    }
  }
  if (exportableMethods.length === 1 && exportableMethods[0] !== undefined) {
    return exportableMethods[0].methodId;
  }
  return driver.driverKind;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

const layerPortabilityImportCommitPorts = Layer.effectContext(
  Effect.gen(function* () {
    const credentialPortability = yield* CredentialPortability.CredentialPortability;
    const serverSettings = yield* ServerSettings.ServerSettingsService;
    const sqlOpt = yield* Effect.serviceOption(SqlClient.SqlClient);
    const secretStoreOpt = yield* Effect.serviceOption(ServerSecretStore.ServerSecretStore);
    const digestOpt = yield* Effect.serviceOption(Digest.Digest);

    const sqliteJournal =
      Option.isSome(sqlOpt) &&
      (yield* hasSqliteTable(sqlOpt.value, "portability_commit_operations"))
        ? yield* SqliteStores.makeSqlitePortabilityImportJournal().pipe(
            Effect.provideService(SqlClient.SqlClient, sqlOpt.value),
          )
        : undefined;
    const secretStoreBackups =
      Option.isSome(secretStoreOpt) && Option.isSome(digestOpt)
        ? yield* SqliteStores.makeSecretStoreBindingBackupHelper().pipe(
            Effect.provideService(ServerSecretStore.ServerSecretStore, secretStoreOpt.value),
            Effect.provideService(Digest.Digest, digestOpt.value),
          )
        : undefined;

    const operationsRef = yield* Ref.make(
      new Map<string, ImportCommitService.PortabilityCommitOperationRecord>(),
    );
    const entriesRef = yield* Ref.make(
      new Map<string, ImportCommitService.PortabilityCommitEntryJournalRecord>(),
    );
    const backupsRef = yield* Ref.make(new Map<string, Uint8Array>());
    const stagedMethodIdsRef = yield* Ref.make(new Map<string, string>());
    const patchesRef = yield* Ref.make(
      new Map<string, ProviderPortabilityApplyCredentialResult<unknown>>(),
    );
    const publishedOpsRef = yield* Ref.make(new Map<string, PortabilityOperationId>());

    const keyFor = (driver: ProviderDriverKind, instanceId: ProviderInstanceId) =>
      `${driver}:${instanceId}`;
    const stagingKeyFor = (
      driver: ProviderDriverKind,
      instanceId: ProviderInstanceId,
      stagingId: string,
    ) => `${driver}:${instanceId}:${stagingId}`;

    const commitPorts = ImportCommitService.PortabilityImportCommitPorts.of({
      journal: sqliteJournal ?? {
        loadOperation: (operationId) =>
          Ref.get(operationsRef).pipe(
            Effect.map((map) => Option.fromUndefinedOr(map.get(operationId))),
          ),
        saveOperation: (record) =>
          Ref.update(operationsRef, (current) => {
            const next = new Map(current);
            next.set(record.operationId, record);
            return next;
          }),
        saveEntryJournal: (record) =>
          Ref.update(entriesRef, (current) => {
            const next = new Map(current);
            next.set(`${record.operationId}:${record.archiveLocalId}`, record);
            return next;
          }),
        listPendingEntries: () =>
          Ref.get(entriesRef).pipe(
            Effect.map((map) =>
              Array.from(map.values()).filter(
                (entry) => entry.phase !== "complete" && entry.phase !== "failed",
              ),
            ),
          ),
      },
      bindings: {
        stageCredential: Effect.fn("PortabilityServerPorts.stageCredential")(function* (input) {
          const binding = yield* credentialPortability.openStagedBinding(
            input.driver,
            input.targetInstanceId,
            input.stagingId,
          );
          const encodedJson = yield* encodeExportedCredentialJson(input.credential).pipe(
            Effect.mapError(
              (cause) =>
                new PortabilityError({
                  reason: "storage",
                  message: "Staged credential payload could not be encoded.",
                  retryable: false,
                  cause,
                }),
            ),
          );
          yield* binding.set(textEncoder.encode(encodedJson));
          const methodId = input.authMethodId?.trim();
          if (methodId !== undefined && methodId.length > 0) {
            yield* Ref.update(stagedMethodIdsRef, (current) => {
              const next = new Map(current);
              next.set(
                stagingKeyFor(input.driver, input.targetInstanceId, input.stagingId),
                methodId,
              );
              return next;
            });
          }
        }),
        promoteStagedBinding: Effect.fn("PortabilityServerPorts.promoteStagedBinding")(
          function* (input) {
            const stagedBinding = yield* credentialPortability.openStagedBinding(
              input.driver,
              input.targetInstanceId,
              input.stagingId,
            );
            const activeBinding = yield* credentialPortability.openInstanceBinding(
              input.driver,
              input.targetInstanceId,
            );
            const previousActive = yield* activeBinding.get;
            if (Option.isSome(previousActive)) {
              if (secretStoreBackups !== undefined) {
                yield* secretStoreBackups.saveBackup({
                  driver: input.driver,
                  targetInstanceId: input.targetInstanceId,
                  backupId: input.backupId,
                  credentials: previousActive.value,
                });
              } else {
                yield* Ref.update(backupsRef, (current) => {
                  const next = new Map(current);
                  next.set(input.backupId, previousActive.value);
                  return next;
                });
              }
            }

            const stagedBytes = yield* stagedBinding.get;
            if (Option.isSome(stagedBytes)) {
              const stagedJson = yield* Effect.try({
                try: () => textDecoder.decode(stagedBytes.value),
                catch: (cause) =>
                  new PortabilityError({
                    reason: "storage",
                    message: "Staged credential payload could not be decoded.",
                    retryable: false,
                    cause,
                  }),
              });
              const credential = yield* decodeExportedCredentialJson(stagedJson).pipe(
                Effect.mapError(
                  (cause) =>
                    new PortabilityError({
                      reason: "storage",
                      message: "Staged credential payload failed schema validation.",
                      retryable: false,
                      cause,
                    }),
                ),
              );

              const driver = BUILT_IN_DRIVER_BY_KIND.get(input.driver) ?? {
                driverKind: input.driver,
                metadata: { displayName: input.driver },
              };
              const settings = yield* serverSettings.getSettings.pipe(
                Effect.mapError(() =>
                  makePortabilityError(
                    "storage",
                    "Failed to read settings during credential promotion.",
                  ),
                ),
              );
              const existingConfig =
                deriveProviderInstanceConfigMap(settings)[input.targetInstanceId];
              const normalizedConfig = normalizeDriverConfig(input.driver, existingConfig?.config);
              const stagedMethodId = (yield* Ref.get(stagedMethodIdsRef)).get(
                stagingKeyFor(input.driver, input.targetInstanceId, input.stagingId),
              );
              const methodId = resolveApplyCredentialMethodId(
                driver,
                normalizedConfig,
                credential,
                stagedMethodId,
              );
              const result = yield* credentialPortability.applyRestoredCredential({
                driver,
                instanceId: input.targetInstanceId,
                instance: {
                  displayName: existingConfig?.displayName,
                  accentColor: existingConfig?.accentColor,
                  environment: existingConfig?.environment,
                  enabled: existingConfig?.enabled,
                  usageAccess: existingConfig?.usageAccess,
                  config: normalizedConfig,
                },
                methodId,
                credential,
              });
              if (result.config !== undefined || result.environment !== undefined) {
                yield* Ref.update(patchesRef, (current) => {
                  const next = new Map(current);
                  next.set(keyFor(input.driver, input.targetInstanceId), result);
                  return next;
                });
              }
            }

            return {
              backupId: input.backupId,
              hadPreviousBinding: Option.isSome(previousActive),
            };
          },
        ),
        rollbackBinding: Effect.fn("PortabilityServerPorts.rollbackBinding")(function* (input) {
          yield* Ref.update(patchesRef, (current) => {
            const next = new Map(current);
            next.delete(keyFor(input.driver, input.targetInstanceId));
            return next;
          });
          const activeBinding = yield* credentialPortability.openInstanceBinding(
            input.driver,
            input.targetInstanceId,
          );
          if (input.backupId !== undefined && input.hadPreviousBinding) {
            if (secretStoreBackups !== undefined) {
              const previous = yield* secretStoreBackups.loadBackup({
                driver: input.driver,
                targetInstanceId: input.targetInstanceId,
                backupId: input.backupId,
              });
              if (Option.isSome(previous)) {
                yield* activeBinding.set(previous.value);
              }
            } else {
              const previous = (yield* Ref.get(backupsRef)).get(input.backupId);
              if (previous !== undefined) {
                yield* activeBinding.set(previous);
              }
            }
          } else if (input.hadPreviousBinding === false) {
            yield* activeBinding.remove;
          }
          if (input.stagingId !== undefined) {
            const stagingKey = stagingKeyFor(input.driver, input.targetInstanceId, input.stagingId);
            yield* Ref.update(stagedMethodIdsRef, (current) => {
              const next = new Map(current);
              next.delete(stagingKey);
              return next;
            });
            const staged = yield* credentialPortability.openStagedBinding(
              input.driver,
              input.targetInstanceId,
              input.stagingId,
            );
            yield* staged.remove;
          }
        }),
        cleanupStagedBinding: Effect.fn("PortabilityServerPorts.cleanupStagedBinding")(
          function* (input) {
            const stagingKey = stagingKeyFor(input.driver, input.targetInstanceId, input.stagingId);
            yield* Ref.update(stagedMethodIdsRef, (current) => {
              const next = new Map(current);
              next.delete(stagingKey);
              return next;
            });
            const staged = yield* credentialPortability.openStagedBinding(
              input.driver,
              input.targetInstanceId,
              input.stagingId,
            );
            yield* staged.remove;
          },
        ),
        discardBackup: (input) =>
          secretStoreBackups !== undefined
            ? secretStoreBackups.discardBackup({
                driver: input.driver,
                targetInstanceId: input.targetInstanceId,
                backupId: input.backupId,
              })
            : Ref.update(backupsRef, (current) => {
                const next = new Map(current);
                next.delete(input.backupId);
                return next;
              }),
      },
      settings: {
        publishEntry: (input) =>
          Ref.update(publishedOpsRef, (current) => {
            const next = new Map(current);
            next.set(keyFor(input.driver, input.targetInstanceId), input.operationId);
            return next;
          }),
        readEntryState: Effect.fn("PortabilityServerPorts.readEntryState")(function* ({
          driver,
          targetInstanceId,
        }) {
          const settings = yield* serverSettings.getSettings.pipe(
            Effect.mapError(
              (cause) =>
                new PortabilityError({
                  reason: "storage",
                  message: "Failed to read published provider settings.",
                  retryable: false,
                  cause,
                }),
            ),
          );
          const found = deriveProviderInstanceConfigMap(settings)[targetInstanceId];
          const lastOperationId = (yield* Ref.get(publishedOpsRef)).get(
            keyFor(driver, targetInstanceId),
          );
          if (found === undefined && lastOperationId === undefined) {
            return { exists: false };
          }
          return {
            exists: true,
            ...(lastOperationId !== undefined ? { lastOperationId } : {}),
            ...(found?.enabled !== undefined ? { enabled: found.enabled } : {}),
          };
        }),
      },
    });

    const pendingPatches: PendingCredentialPatches = {
      consumePatch: (driver, instanceId) =>
        Ref.modify(patchesRef, (current) => {
          const key = keyFor(driver, instanceId);
          const found = current.get(key);
          if (found === undefined) return [undefined, current] as const;
          const next = new Map(current);
          next.delete(key);
          return [found, next] as const;
        }),
    };

    return Context.make(ImportCommitService.PortabilityImportCommitPorts, commitPorts).pipe(
      Context.add(PendingPortabilityCredentialPatches, pendingPatches),
    );
  }),
);

const layerLinkedHostExecutionPorts = Layer.effect(
  LinkedHostExecutionRouter.LinkedHostExecutionPorts,
  Effect.gen(function* () {
    const grantStore = yield* LinkedAccountGrantService.LinkedAccountGrantStorePort;
    const serverEnvironment = yield* ServerEnvironment.ServerEnvironment;
    const localEnvironmentId = yield* serverEnvironment.getEnvironmentId;
    const peerLinks = yield* Effect.serviceOption(PeerLinks.PeerLinks);
    const httpClientOpt = yield* Effect.serviceOption(HttpClient.HttpClient);
    const projectStore = yield* Effect.serviceOption(ProjectStore.ProjectStoreV2);
    const fileSystem = yield* FileSystem.FileSystem;

    const verifyGrant: LinkedHostExecutionRouter.LinkedHostGrantVerifierPort["verifyGrant"] =
      Effect.fn("PortabilityServerPorts.verifyGrant")(function* (input) {
        const hosted = yield* grantStore.getHostedGrant(input.grantId);
        if (Option.isNone(hosted)) {
          return Option.none();
        }
        const grant = hosted.value.grant;
        if (
          grant.consumer.environmentId !== input.consumerEnvironmentId ||
          (input.hostEnvironmentId !== undefined &&
            grant.hostEnvironmentId !== input.hostEnvironmentId)
        ) {
          return Option.none();
        }
        let hostOnline = grant.hostEnvironmentId === localEnvironmentId;
        let peerScopes: ReadonlyArray<AuthEnvironmentScope> | undefined;
        if (!hostOnline && Option.isSome(peerLinks)) {
          const link = yield* peerLinks.value
            .get(grant.hostEnvironmentId)
            .pipe(Effect.orElseSucceed(() => Option.none()));
          if (Option.isSome(link)) {
            hostOnline = link.value.lastError === null;
            peerScopes = mcpClientScopes(link.value.access);
          }
        }
        return Option.some({
          grant,
          hostOnline,
          ...(peerScopes !== undefined ? { peerScopes } : {}),
          localHostAuthSupported: driverSupportsLocalHostAuth(grant.driver),
        });
      });

    return LinkedHostExecutionRouter.LinkedHostExecutionPorts.of({
      grants: { verifyGrant },
      hostProjects: {
        inspectProject: Effect.fn("PortabilityServerPorts.inspectProject")(function* (input) {
          if (input.hostEnvironmentId !== localEnvironmentId || Option.isNone(projectStore)) {
            return { status: "not_found" as const };
          }
          const projects = yield* projectStore.value
            .listShells()
            .pipe(Effect.orElseSucceed(() => []));
          const found = projects.find((project) => project.id === input.projectId);
          if (found === undefined) {
            return { status: "not_found" as const };
          }
          const exists = yield* fileSystem
            .exists(found.workspaceRoot)
            .pipe(Effect.orElseSucceed(() => false));
          const descriptor = {
            projectId: found.id,
            title: found.title,
            workspacePath: found.workspaceRoot,
          };
          return exists
            ? { status: "ready" as const, project: descriptor }
            : { status: "checkout_missing" as const, project: descriptor };
        }),
        listPermittedProjects: (input) =>
          input.hostEnvironmentId !== localEnvironmentId || Option.isNone(projectStore)
            ? Effect.succeed([])
            : projectStore.value.listShells().pipe(
                Effect.map((projects) =>
                  projects.map((project) => ({
                    projectId: project.id,
                    title: project.title,
                    workspacePath: project.workspaceRoot,
                  })),
                ),
                Effect.orElseSucceed(() => []),
              ),
      },
      remoteLaunch: Option.isSome(peerLinks)
        ? PeerTransportAdapters.makePeerRemoteLaunchPort({
            resolver: peerLinks.value,
            ...(Option.isSome(httpClientOpt) ? { httpClient: httpClientOpt.value } : {}),
          })
        : {
            launchHostThread: () =>
              Effect.fail(
                makePortabilityError(
                  "handoff_unavailable",
                  "Remote linked-host thread execution transport is not yet available on this environment.",
                ),
              ),
          },
    });
  }),
);

const layerLocalHostAuthPorts = Layer.effect(
  LocalHostAuthService.LocalHostAuthPorts,
  Effect.gen(function* () {
    const grantStore = yield* LinkedAccountGrantService.LinkedAccountGrantStorePort;
    const serverEnvironment = yield* ServerEnvironment.ServerEnvironment;
    const serverSettings = yield* ServerSettings.ServerSettingsService;
    const localEnvironmentId = yield* serverEnvironment.getEnvironmentId;

    return LocalHostAuthService.LocalHostAuthPorts.of({
      checkGrant: Effect.fn("PortabilityServerPorts.checkGrant")(function* (input) {
        const maybeRecord = yield* grantStore.getHostedGrant(input.grantId);
        if (Option.isNone(maybeRecord)) return null;
        const grant = maybeRecord.value.grant;
        if (grant.consumer.environmentId !== input.consumerEnvironmentId) return null;
        return grant;
      }),
      executeLocalHostAuth: Effect.fn("PortabilityServerPorts.executeLocalHostAuth")(
        function* (input) {
          const driver = BUILT_IN_DRIVER_BY_KIND.get(input.authorization.driver);
          const methods = driver?.portability?.methods ?? [];
          const matchingMethod =
            methods.find(
              (method) =>
                (input.authorization.authMethodId === undefined ||
                  method.methodId === input.authorization.authMethodId) &&
                typeof method.executeLocalHostAuth === "function",
            ) ?? methods.find((method) => typeof method.executeLocalHostAuth === "function");

          if (matchingMethod?.executeLocalHostAuth === undefined) {
            return yield* makePortabilityError(
              "unsupported_mode",
              "Provider driver does not support local execution with host authorization.",
            );
          }

          return yield* matchingMethod.executeLocalHostAuth(input).pipe(
            Effect.mapError((cause) =>
              isPortabilityError(cause)
                ? cause
                : new PortabilityError({
                    reason: "unsupported_mode",
                    message: "Local host-authorized model execution failed.",
                    retryable: false,
                    cause,
                  }),
            ),
          );
        },
      ),
      resolveHostConfig: Effect.fn("PortabilityServerPorts.resolveHostConfig")(function* (input) {
        if (input.hostEnvironmentId !== localEnvironmentId) {
          return yield* makePortabilityError(
            "host_offline",
            "Linked host environment is not local to this server.",
            true,
          );
        }
        const settings = yield* serverSettings.getSettings.pipe(
          Effect.mapError(() =>
            makePortabilityError("storage", "Failed to read host provider configuration."),
          ),
        );
        const entry = deriveProviderInstanceConfigMap(settings)[input.hostInstanceId];
        if (entry === undefined || entry.driver !== input.driver || entry.enabled === false) {
          return yield* makePortabilityError(
            "unauthorized",
            "Host provider instance is unavailable or disabled.",
          );
        }
        return {
          config: entry.config ?? {},
          ...(entry.environment !== undefined ? { environment: entry.environment } : {}),
        };
      }),
    });
  }),
);

const layerPortabilityRpcFacadePorts = Layer.effect(
  PortabilityRpcFacade.PortabilityRpcFacadePorts,
  Effect.gen(function* () {
    const serverEnvironment = yield* ServerEnvironment.ServerEnvironment;
    const serverSettings = yield* ServerSettings.ServerSettingsService;
    const providerRegistry = yield* ProviderRegistry.ProviderRegistry;
    const platform = yield* HostProcess.Platform;
    const grantStore = yield* LinkedAccountGrantService.LinkedAccountGrantStorePort;
    const pendingPatches = yield* PendingPortabilityCredentialPatches;
    const featureFlags = yield* Effect.serviceOption(FeatureFlags.FeatureFlags);
    const warmUpService = yield* Effect.serviceOption(WarmUpService.WarmUpService);
    const peerLinks = yield* Effect.serviceOption(PeerLinks.PeerLinks);
    const httpClientOpt = yield* Effect.serviceOption(HttpClient.HttpClient);

    const localEnvironmentId = yield* serverEnvironment.getEnvironmentId;
    const settingsRevisionRef = yield* Ref.make(1);
    const instanceRevisionsRef = yield* Ref.make(new Map<string, number>());
    const fallbackWarmUpPromptRef = yield* Ref.make(WarmUpPrompt.make("Warm up."));

    const assertLocalEnvironment = (environmentId: EnvironmentId) =>
      environmentId === localEnvironmentId
        ? Effect.void
        : Effect.fail(
            makePortabilityError(
              "unauthorized",
              "Target environment does not match this server environment.",
            ),
          );

    const readSettings = serverSettings.getSettings.pipe(
      Effect.mapError(() =>
        makePortabilityError("storage", "Failed to read server provider settings."),
      ),
    );

    const readDriverCapabilities = Effect.fn("PortabilityServerPorts.readDriverCapabilities")(
      function* () {
        const snapshots = yield* providerRegistry.getProviders;
        return PASSIVE_BUILT_IN_DRIVERS.map((driver) => {
          const matching = snapshots.filter((snapshot) => snapshot.driver === driver.driverKind);
          const builtIn = BUILT_IN_DRIVERS.find(
            (candidate) => candidate.driverKind === driver.driverKind,
          );
          const availableModels = Array.from(
            new Set(matching.flatMap((snapshot) => snapshot.models.map((model) => model.slug))),
          );
          return {
            driver,
            installed: matching.some((snapshot) => snapshot.installed),
            ...(availableModels.length > 0 ? { availableModels } : {}),
            supportsMultipleInstances: builtIn?.metadata.supportsMultipleInstances ?? true,
          };
        });
      },
    );

    const buildRevisionsSnapshot = Effect.fn("PortabilityServerPorts.buildRevisionsSnapshot")(
      function* (instances: Readonly<Record<string, ProviderInstanceConfig>>) {
        const tracked = yield* Ref.get(instanceRevisionsRef);
        const revisions: Record<string, number> = {};
        for (const instanceId of Object.keys(instances)) {
          revisions[instanceId] = tracked.get(instanceId) ?? 1;
        }
        return revisions;
      },
    );

    return PortabilityRpcFacade.PortabilityRpcFacadePorts.of({
      environmentId: localEnvironmentId,
      initialEnabled: Option.exists(featureFlags, (flags) => flags.providerPortability),
      listExportAccounts: Effect.fn("PortabilityServerPorts.listExportAccounts")(
        function* (environmentId) {
          yield* assertLocalEnvironment(environmentId);
          const [settings, snapshots] = yield* Effect.all([
            readSettings,
            providerRegistry.getProviders,
          ]);
          const runnableConfigMap = PortabilityRpcFacade.filterRunnableLocalProviderInstances(
            deriveProviderInstanceConfigMap(settings),
          );
          const snapshotByInstanceId = new Map(
            snapshots.map((snapshot) => [snapshot.instanceId, snapshot] as const),
          );

          return Object.entries(runnableConfigMap).map(([rawId, cfg]) => {
            const instanceId = ProviderInstanceId.make(rawId);
            const snapshot = snapshotByInstanceId.get(instanceId);
            const identityHint = snapshot ? buildSnapshotIdentityHint(snapshot) : undefined;
            return {
              instanceId,
              driver: cfg.driver,
              ...(cfg.displayName !== undefined ? { displayName: cfg.displayName } : {}),
              ...(cfg.accentColor !== undefined ? { accentColor: cfg.accentColor } : {}),
              ...(cfg.enabled !== undefined ? { enabled: cfg.enabled } : {}),
              ...(cfg.usageAccess !== undefined ? { usageAccess: cfg.usageAccess } : {}),
              ...(cfg.environment !== undefined
                ? { environment: normalizeMaterializedEnvironment(cfg.environment) }
                : {}),
              config: normalizeDriverConfig(cfg.driver, cfg.config),
              ...(snapshot?.auth.type !== undefined ? { authMethodId: snapshot.auth.type } : {}),
              ...(snapshot !== undefined ? { installed: snapshot.installed } : {}),
              ...(identityHint !== undefined ? { identityHint } : {}),
              ...(snapshot !== undefined
                ? {
                    snapshot: {
                      installed: snapshot.installed,
                      supportsTextGeneration: snapshot.supportsTextGeneration,
                      auth: {
                        status: snapshot.auth.status,
                        ...(snapshot.auth.type !== undefined ? { type: snapshot.auth.type } : {}),
                        ...(snapshot.auth.email !== undefined
                          ? { email: snapshot.auth.email }
                          : {}),
                        ...(snapshot.auth.profileId !== undefined
                          ? { profileId: snapshot.auth.profileId }
                          : {}),
                        ...(snapshot.auth.workspaceId !== undefined
                          ? { workspaceId: snapshot.auth.workspaceId }
                          : {}),
                      },
                    },
                  }
                : {}),
              supportsWarmUp:
                snapshot !== undefined
                  ? snapshot.driver !== "fx" &&
                    snapshot.driver !== "kiro" &&
                    snapshot.supportsTextGeneration !== false
                  : true,
            } satisfies ExportService.PortabilityAccountInstanceRecord;
          });
        },
      ),
      getDrivers: Effect.fn("PortabilityServerPorts.getDrivers")(() =>
        Effect.succeed(PASSIVE_BUILT_IN_DRIVERS),
      ),
      getWarmUpReader: Effect.fn("PortabilityServerPorts.getWarmUpReader")(() =>
        Effect.succeed(
          Option.isSome(warmUpService) ? () => warmUpService.value.getState() : undefined,
        ),
      ),
      getSourceEnvironmentHint: Effect.fn("PortabilityServerPorts.getSourceEnvironmentHint")(
        function* () {
          const descriptor = yield* serverEnvironment.getDescriptor;
          return {
            environmentId: descriptor.environmentId,
            label: descriptor.label,
            os: descriptor.platform.os,
          } satisfies PortabilityEnvironmentHint;
        },
      ),
      getReviewDestinationSnapshot: Effect.fn(
        "PortabilityServerPorts.getReviewDestinationSnapshot",
      )(function* (environmentId) {
        yield* assertLocalEnvironment(environmentId);
        const [settings, snapshots, drivers, hostedGrants, settingsRevision, warmUpSnapshot] =
          yield* Effect.all([
            readSettings,
            providerRegistry.getProviders,
            readDriverCapabilities(),
            grantStore.listHostedGrants(environmentId),
            Ref.get(settingsRevisionRef),
            Option.isSome(warmUpService)
              ? warmUpService.value.getState().pipe(Effect.orElseSucceed(() => undefined))
              : Effect.undefined,
          ]);

        const runnable = PortabilityRpcFacade.filterRunnableLocalProviderInstances(
          deriveProviderInstanceConfigMap(settings),
        );
        const instanceRevisions = yield* buildRevisionsSnapshot(runnable);
        const snapshotByInstanceId = new Map(
          snapshots.map((snapshot) => [snapshot.instanceId, snapshot] as const),
        );
        const grantInstanceIds = new Set(
          hostedGrants
            .filter((record) => record.grant.status === "active")
            .map((record) => record.grant.hostInstanceId),
        );
        const availableSecretProviders = Object.keys(settings.secretProviders).flatMap((id) => {
          const parsed = decodeSecretProviderId(id);
          return parsed._tag === "Some" ? [parsed.value] : [];
        });

        return {
          destinationEnvironmentId: environmentId,
          destinationOs: platformToEnvironmentOs(platform),
          instanceRevisions,
          destinationSettingsRevision: settingsRevision,
          drivers,
          availableSecretProviders,
          ...(warmUpSnapshot !== undefined
            ? { destinationWarmUpPrompt: warmUpSnapshot.config.prompt }
            : {}),
          instances: Object.entries(runnable).map(([rawId, cfg]) => {
            const instanceId = ProviderInstanceId.make(rawId);
            const snapshot = snapshotByInstanceId.get(instanceId);
            const identityHint = snapshot ? buildSnapshotIdentityHint(snapshot) : undefined;
            const builtIn = BUILT_IN_DRIVERS.find((d) => d.driverKind === cfg.driver);
            return {
              instanceId,
              driver: cfg.driver,
              ...(cfg.displayName !== undefined ? { displayName: cfg.displayName } : {}),
              ...(snapshot?.auth.type !== undefined ? { authMethodId: snapshot.auth.type } : {}),
              ...(identityHint !== undefined ? { identityHint } : {}),
              hasLinkedGrants: grantInstanceIds.has(instanceId),
              supportsMultipleInstances: builtIn?.metadata.supportsMultipleInstances ?? true,
              revision: instanceRevisions[rawId] ?? 1,
            };
          }),
        };
      }),
      getImportDestinationState: Effect.fn("PortabilityServerPorts.getImportDestinationState")(
        function* (environmentId) {
          yield* assertLocalEnvironment(environmentId);
          const [settings, drivers, settingsRevision] = yield* Effect.all([
            readSettings,
            readDriverCapabilities(),
            Ref.get(settingsRevisionRef),
          ]);
          const instances = PortabilityRpcFacade.filterRunnableLocalProviderInstances(
            deriveProviderInstanceConfigMap(settings),
          );
          const instanceRevisions = yield* buildRevisionsSnapshot(instances);
          return {
            freshness: {
              destinationEnvironmentId: environmentId,
              instanceRevisions,
              destinationSettingsRevision: settingsRevision,
            },
            plannerDestination: {
              instances,
              drivers,
            },
          };
        },
      ),
      applyCommittedInstances: Effect.fn("PortabilityServerPorts.applyCommittedInstances")(
        function* (environmentId, _nextInstances, actions, sessionBundlesByLocalId) {
          yield* assertLocalEnvironment(environmentId);
          const touchedIds: Array<ProviderInstanceId> = [];
          const serverConfigOpt = yield* Effect.serviceOption(ServerConfig.ServerConfig);
          const fsOpt = yield* Effect.serviceOption(FileSystem.FileSystem);
          const pathOpt = yield* Effect.serviceOption(Path.Path);

          for (const action of actions) {
            if (action.kind !== "create" && action.kind !== "replace") continue;
            const patch = yield* pendingPatches.consumePatch(action.driver, action.instanceId);
            let mergedInstance = mergeRestoredInstanceConfig(action.mutation.instance, patch);
            const sessionBundle = sessionBundlesByLocalId?.get(action.archiveLocalId);
            if (sessionBundle !== undefined) {
              if (
                Option.isSome(serverConfigOpt) &&
                Option.isSome(fsOpt) &&
                Option.isSome(pathOpt)
              ) {
                const restored = yield* FullSessionPortability.restoreFullSessionBundle({
                  stateDir: serverConfigOpt.value.stateDir,
                  driver: action.driver,
                  instanceId: action.instanceId,
                  bundle: sessionBundle,
                  existingConfig: mergedInstance.config,
                  existingEnvironment: mergedInstance.environment,
                }).pipe(
                  Effect.provideService(FileSystem.FileSystem, fsOpt.value),
                  Effect.provideService(Path.Path, pathOpt.value),
                );
                mergedInstance = {
                  ...mergedInstance,
                  config: {
                    ...(isRecord(mergedInstance.config) ? mergedInstance.config : {}),
                    ...restored.configPatch,
                    ...(!action.disabledConfigOnly ? { enabled: true } : {}),
                  },
                  ...(restored.environment !== undefined
                    ? { environment: restored.environment }
                    : {}),
                };
              } else {
                return yield* makePortabilityError(
                  "storage",
                  "Server storage services are unavailable to restore full-session auth files.",
                );
              }
            }
            const mutation = {
              ...action.mutation,
              instance: mergedInstance,
            };
            yield* serverSettings
              .updateProviderInstance(mutation)
              .pipe(
                Effect.mapError(() =>
                  makePortabilityError("storage", "Failed to persist imported provider settings."),
                ),
              );
            touchedIds.push(action.instanceId);
          }

          if (touchedIds.length > 0) {
            yield* Ref.update(settingsRevisionRef, (revision) => revision + 1);
            yield* Ref.update(instanceRevisionsRef, (current) => {
              const next = new Map(current);
              for (const id of touchedIds) {
                next.set(id, (next.get(id) ?? 1) + 1);
              }
              return next;
            });
          }
        },
      ),
      getWarmUpStore: Effect.fn("PortabilityServerPorts.getWarmUpStore")(function* (environmentId) {
        yield* assertLocalEnvironment(environmentId);
        if (Option.isSome(warmUpService)) {
          return WarmUpMapper.makeWarmUpStoreFromService(warmUpService.value);
        }
        // Conservative no-op store when WarmUpService is absent in minimal test harnesses.
        return {
          entries: () => Effect.succeed([]),
          sharedPrompt: () => Ref.get(fallbackWarmUpPromptRef),
          upsertEntry: () => Effect.void,
          setSharedPrompt: (input) => Ref.set(fallbackWarmUpPromptRef, input.prompt),
        };
      }),
      getHandoffSource: Effect.fn("PortabilityServerPorts.getHandoffSource")(
        function* (sourceEnvironmentId, sourceInstanceId) {
          if (sourceEnvironmentId !== localEnvironmentId) {
            return yield* makePortabilityError(
              "handoff_unavailable",
              "Source environment is not local to this server.",
            );
          }
          const [settings, snapshots] = yield* Effect.all([
            readSettings,
            providerRegistry.getProviders,
          ]);
          const entry = deriveProviderInstanceConfigMap(settings)[sourceInstanceId];
          if (entry === undefined) {
            return yield* makePortabilityError(
              "handoff_unavailable",
              "Source provider instance was not found.",
            );
          }
          const driver = BUILT_IN_DRIVER_BY_KIND.get(entry.driver) ?? {
            driverKind: entry.driver,
            metadata: { displayName: entry.driver },
          };
          const snapshot = snapshots.find((s) => s.instanceId === sourceInstanceId);
          const identityHint = snapshot ? buildSnapshotIdentityHint(snapshot) : undefined;
          const redactValues: Array<string> = [];
          for (const variable of entry.environment ?? []) {
            if (typeof variable.value === "string" && variable.value.trim().length >= 3) {
              redactValues.push(variable.value);
            }
          }
          if (isRecord(entry.config)) {
            for (const value of Object.values(entry.config)) {
              if (typeof value === "string" && value.trim().length >= 3) {
                redactValues.push(value);
              }
            }
          }
          return {
            driver,
            config: normalizeDriverConfig(entry.driver, entry.config),
            ...(identityHint !== undefined ? { identityHint } : {}),
            ...(redactValues.length > 0 ? { redactValues } : {}),
          };
        },
      ),
      executeSingleOwnerTransfer: Option.isSome(peerLinks)
        ? PeerTransportAdapters.makePeerSingleOwnerTransferPort({
            resolver: peerLinks.value,
            ...(Option.isSome(httpClientOpt) ? { httpClient: httpClientOpt.value } : {}),
          })
        : Effect.fn("PortabilityServerPorts.executeSingleOwnerTransfer")(function* () {
            return yield* makePortabilityError(
              "handoff_unavailable",
              "Single-owner transfer transport is not yet available on this environment.",
            );
          }),
      getRequestGrantOptions: Effect.fn("PortabilityServerPorts.getRequestGrantOptions")(
        function* (input) {
          if (input.hostEnvironmentId === localEnvironmentId) {
            const [descriptor, settings, snapshots] = yield* Effect.all([
              serverEnvironment.getDescriptor,
              readSettings,
              providerRegistry.getProviders,
            ]);
            const instances = deriveProviderInstanceConfigMap(settings);
            const snapshotById = new Map(
              snapshots.map((snapshot) => [snapshot.instanceId, snapshot] as const),
            );
            const driverByInstanceId: Record<string, ProviderDriverKind> = {};
            const bindingGenerationByInstanceId: Record<string, typeof PositiveInt.Type> = {};
            const accountHintByInstanceId: Record<string, string> = {};
            for (const instanceId of input.hostInstanceIds) {
              const cfg = instances[instanceId];
              if (cfg !== undefined) {
                driverByInstanceId[instanceId] = cfg.driver;
                bindingGenerationByInstanceId[instanceId] = PositiveInt.make(1);
              }
              const snapshot = snapshotById.get(instanceId);
              const hint = snapshot?.auth.email ?? snapshot?.auth.label ?? cfg?.displayName;
              if (hint !== undefined && hint.trim().length > 0) {
                accountHintByInstanceId[instanceId] = hint.trim();
              }
            }
            return {
              hostLabel: descriptor.label,
              driverByInstanceId,
              bindingGenerationByInstanceId,
              accountHintByInstanceId,
            };
          }
          if (Option.isSome(peerLinks)) {
            const link = yield* peerLinks.value
              .get(input.hostEnvironmentId)
              .pipe(Effect.orElseSucceed(() => Option.none()));
            if (Option.isSome(link)) {
              return { hostLabel: link.value.label };
            }
          }
          return undefined;
        },
      ),
      getHostAccountGrantInfo: Effect.fn("PortabilityServerPorts.getHostAccountGrantInfo")(
        function* (grantId, callerEnvironmentId) {
          const maybeRecord = yield* grantStore.getHostedGrant(grantId);
          if (Option.isNone(maybeRecord)) {
            return yield* makePortabilityError(
              "unauthorized",
              `Linked account grant was not found for ${callerEnvironmentId}.`,
            );
          }
          const grant = maybeRecord.value.grant;
          if (grant.hostEnvironmentId !== localEnvironmentId) {
            return yield* makePortabilityError(
              "unauthorized",
              "Only the hosting environment can approve or verify this linked grant.",
            );
          }
          const [descriptor, settings, snapshots] = yield* Effect.all([
            serverEnvironment.getDescriptor,
            readSettings,
            providerRegistry.getProviders,
          ]);
          const instance = deriveProviderInstanceConfigMap(settings)[grant.hostInstanceId];
          const snapshot = snapshots.find((s) => s.instanceId === grant.hostInstanceId);
          const accountHint = snapshot?.auth.email ?? snapshot?.auth.label ?? instance?.displayName;
          return {
            hostEnvironmentId: localEnvironmentId,
            hostLabel: descriptor.label,
            hostInstanceId: grant.hostInstanceId,
            driver: instance?.driver ?? grant.driver,
            bindingGeneration: grant.bindingGeneration,
            ...(accountHint !== undefined && accountHint.trim().length > 0
              ? { accountHint: accountHint.trim() }
              : {}),
            supportedExecutionModes: driverExecutionModes(instance?.driver ?? grant.driver),
            hostPolicyScopes: AuthAdministrativeClientScopes,
            signedOutOrMissing: instance === undefined || instance.enabled === false,
          };
        },
      ),
      getUnlinkOptions: Effect.fn("PortabilityServerPorts.getUnlinkOptions")(function* (input) {
        if (input.offline) {
          return { hostReachable: false };
        }
        const maybeRef = yield* grantStore.getConsumerReference(input.grantId);
        if (
          Option.isSome(maybeRef) &&
          maybeRef.value.reference.hostEnvironmentId === localEnvironmentId
        ) {
          return { hostReachable: true };
        }
        if (Option.isSome(maybeRef) && Option.isSome(peerLinks)) {
          const revoker = PeerTransportAdapters.makePeerRevocationPort({
            resolver: peerLinks.value,
            ...(Option.isSome(httpClientOpt) ? { httpClient: httpClientOpt.value } : {}),
          });
          const result = yield* revoker
            .revokeGrant({
              grantId: input.grantId,
              hostEnvironmentId: maybeRef.value.reference.hostEnvironmentId,
            })
            .pipe(
              Effect.orElseSucceed(() => ({
                hostReachable: false,
                confirmed: false,
              })),
            );
          return { hostReachable: result.hostReachable && result.confirmed };
        }
        return { hostReachable: false };
      }),
    });
  }),
);

const layerAutomationPortabilityPorts = Layer.effect(
  AutomationPortabilityService.AutomationPortabilityPorts,
  Effect.gen(function* () {
    const facade = yield* PortabilityRpcFacade.PortabilityRpcFacade;
    const grantService = yield* LinkedAccountGrantService.LinkedAccountGrantService;
    const router = yield* LinkedHostExecutionRouter.LinkedHostExecutionRouter;
    const routerPorts = yield* LinkedHostExecutionRouter.LinkedHostExecutionPorts;
    const reviewIntentsRef = yield* Ref.make<
      ReadonlyArray<AutomationPortabilityService.AutomationPrivateReviewIntent>
    >([]);

    const requireEnabled = Effect.gen(function* () {
      if (!(yield* facade.isEnabled)) {
        return yield* makePortabilityError(
          "unsupported_mode",
          "Provider account portability is disabled.",
        );
      }
    });

    return AutomationPortabilityService.AutomationPortabilityPorts.of({
      listEligibility: Effect.fn("PortabilityServerPorts.listEligibility")(function* (input) {
        const result = yield* facade.dispatch({
          method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
          input: { environmentId: input.environmentId },
          caller: input.caller,
          transport: input.transport,
        });
        return yield* decodeEligibilityResult(result).pipe(
          Effect.mapError(
            (cause) =>
              new PortabilityError({
                reason: "storage",
                message: "Unexpected eligibility payload shape.",
                retryable: false,
                cause,
              }),
          ),
        );
      }),
      listLinkedAccounts: Effect.fn("PortabilityServerPorts.listLinkedAccounts")(
        function* (environmentId) {
          yield* requireEnabled;
          return yield* grantService.listAccounts(environmentId);
        },
      ),
      discloseExecutionLocation: Effect.fn("PortabilityServerPorts.discloseExecutionLocation")(
        function* (input) {
          yield* requireEnabled;
          return yield* router.discloseExecutionLocation(input);
        },
      ),
      verifyHostGrant: Effect.fn("PortabilityServerPorts.verifyHostGrant")(function* (input) {
        yield* requireEnabled;
        return yield* routerPorts.grants.verifyGrant(input);
      }),
      verifyGrantForUse: Effect.fn("PortabilityServerPorts.verifyGrantForUse")(function* (params) {
        yield* requireEnabled;
        return yield* grantService.verifyGrantForUse(params);
      }),
      verifyReferenceForUse: Effect.fn("PortabilityServerPorts.verifyReferenceForUse")(
        function* (input) {
          yield* requireEnabled;
          return yield* grantService.verifyReferenceForUse(input);
        },
      ),
      prepareHandoff: Effect.fn("PortabilityServerPorts.prepareHandoff")(function* (input, caller) {
        const result = yield* facade.dispatch({
          method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
          input,
          caller: {
            ...(caller.sessionId !== undefined ? { sessionId: caller.sessionId } : {}),
            subject:
              caller.subject ??
              (caller.callerKind === "mcp_client" ? "mcp-client" : "scheduled-task"),
            callerKind: caller.callerKind,
            isAutomated: true,
            interactiveConfirmed: false,
            environmentId: caller.environmentId,
            scopes: caller.scopes,
            ...(caller.hostPolicyScopes !== undefined
              ? { hostPolicyScopes: caller.hostPolicyScopes }
              : {}),
            ...(caller.peerScopes !== undefined ? { peerScopes: caller.peerScopes } : {}),
            ...(caller.grantScopes !== undefined ? { grantScopes: caller.grantScopes } : {}),
          },
          transport: caller.transport ?? {
            isLoopback: true,
            isTls: false,
            relayVerified: false,
            peerVerified: false,
          },
        });
        return yield* decodeHandoffReview(result).pipe(
          Effect.mapError(
            (cause) =>
              new PortabilityError({
                reason: "handoff_unavailable",
                message: "Unexpected handoff review shape.",
                retryable: false,
                cause,
              }),
          ),
        );
      }),
      recordReviewIntent: Effect.fn("PortabilityServerPorts.recordReviewIntent")(
        function* (intent) {
          yield* Ref.update(reviewIntentsRef, (current) =>
            [...current, intent].slice(-MAX_REVIEW_INTENTS),
          );
        },
      ),
    });
  }),
);

/**
 * Full production portability composition layer providing `PortabilityRpcFacade`,
 * `AutomationPortabilityPorts`, and all underlying portability domain services.
 */
const layerLinkedAccountGrantStore = Layer.unwrap(
  Effect.gen(function* () {
    const sqlOpt = yield* Effect.serviceOption(SqlClient.SqlClient);
    if (
      Option.isSome(sqlOpt) &&
      (yield* hasSqliteTable(sqlOpt.value, "linked_account_hosted_grants"))
    ) {
      return SqliteStores.sqliteLinkedAccountGrantStoreLayer.pipe(
        Layer.provide(Layer.succeed(SqlClient.SqlClient, sqlOpt.value)),
      );
    }
    return LinkedAccountGrantService.inMemoryStoreLayer;
  }),
);

const layerCoreSupport = Layer.mergeAll(
  ArchiveCodec.layer,
  CredentialPortability.layer,
  TransportSecurity.layer,
  ImportPlanner.layer,
  PassiveVerifier.layer,
  WarmUpMapper.layer,
  SingleOwnerTransfer.layer,
  layerLinkedAccountGrantStore,
);

const layerDomainServices = Layer.mergeAll(
  ExportService.layer,
  ReviewService.layer,
  ImportCommitService.layer.pipe(Layer.provideMerge(layerPortabilityImportCommitPorts)),
  LinkedAccountGrantService.layer,
  LinkedHostExecutionRouter.layer.pipe(Layer.provideMerge(layerLinkedHostExecutionPorts)),
  LocalHostAuthService.layer.pipe(Layer.provideMerge(layerLocalHostAuthPorts)),
).pipe(Layer.provideMerge(layerCoreSupport));

export const layer = layerAutomationPortabilityPorts.pipe(
  Layer.provideMerge(
    PortabilityRpcFacade.layer.pipe(
      Layer.provideMerge(layerPortabilityRpcFacadePorts),
      Layer.provideMerge(layerDomainServices),
    ),
  ),
);
