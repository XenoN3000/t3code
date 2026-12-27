import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { IsoDateTime } from "@t3tools/contracts/baseSchemas";
import { AuthProvidersManageScope, AuthAccessWriteScope } from "@t3tools/contracts/auth";
import { clientRpcRequiredScopes } from "@t3tools/contracts/clientRpcPermissions";
import type { ProviderOptionSelection } from "@t3tools/contracts/model";
import type {
  ProviderDriverKind,
  ProviderInstanceEnvironment,
  ProviderInstanceId,
  ProviderUsageAccess,
} from "@t3tools/contracts/providerInstance";
import {
  PORTABILITY_STRICT_PARSE_OPTIONS,
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityArchiveEnvelope,
  PortabilityArchiveLocalId,
  PortabilityArchivePayload,
  PortabilityEligibilityListResult,
  PortabilityEnvironmentHint,
  PortabilityError,
  PortabilityExportRequest,
  PortabilityExportSecretRequest,
  PortabilityExportStatusResult,
  PortabilityIdentityHint,
  PortabilityLinkedAccountHint,
  PortabilityOperationId,
  PortabilitySecretPassword,
  PortabilityWarmUpEntryPreference,
  T3_ACCOUNTS_FORMAT_VERSION,
  T3_ACCOUNTS_MAX_PASSWORD_LENGTH,
  T3_ACCOUNTS_MIN_PASSWORD_LENGTH,
  decodePortabilityPublicStrict,
  type LinkedExecutionMode,
  type PortabilityArchiveEntry,
  type PortabilityCredentialOwner,
  type PortabilityErrorReason,
  type PortabilityExportedEntrySummary,
  type PortabilityReasonDetail,
  type PortabilitySafeSettings,
} from "@t3tools/contracts/providerPortability";
import {
  WARM_UP_MAX_PROMPT_CHARS,
  WarmUpPrompt,
  type WarmUpError,
  type WarmUpSnapshot,
} from "@t3tools/contracts/warmUp";
import { isSecretReference } from "@t3tools/contracts/settingsSecretValue";
import type { AnyProviderDriver } from "@t3tools/provider-core/server/driver";
import {
  buildAccountEligibility,
  projectSafeInstanceSettings,
  resolveDriverPortability,
  resolveMethodPortability,
  type PortabilityDriverDescriptor,
  type PortabilityProjectableInstance,
  type ProviderPortabilityValidationResult,
  type ResolvedProviderPortabilityMethod,
} from "@t3tools/provider-core/server/portability";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Context from "effect/Context";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";

import {
  assertNoSecretsInAutomatedResult,
  authorizePortabilityOperation,
  type PortabilityAuthorizationDecision,
  type PortabilityCallerContext,
  type PortabilityTargetAccountContext,
  type PortabilityTransportContext,
} from "../../auth/PortabilityAuthorization.ts";
import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import { BUILT_IN_DRIVERS, type BuiltInDriversEnv } from "../builtInDrivers.ts";
import { PortabilityArchiveCodec, type PortabilityKdfProfile } from "./archiveCodec.ts";
import {
  CredentialPortability,
  redactPortabilityError,
  sanitizePortabilityErrorMessage,
} from "./credentialPortability.ts";
import {
  captureFullSessionBundle,
  collectInstanceSecretReferences,
  getFullSessionEligibility,
} from "./fullSessionPortability.ts";

const decodeEligibilityListStrict = decodePortabilityPublicStrict(PortabilityEligibilityListResult);
const decodeExportStatusStrict = decodePortabilityPublicStrict(PortabilityExportStatusResult);
const decodeEnvironmentHintStrict = decodePortabilityPublicStrict(PortabilityEnvironmentHint);
const decodeIdentityHintStrict = decodePortabilityPublicStrict(PortabilityIdentityHint);
const decodeLinkedHintStrict = decodePortabilityPublicStrict(PortabilityLinkedAccountHint);
const decodeWarmUpEntryPreference = Schema.decodeUnknownSync(PortabilityWarmUpEntryPreference);
const decodeWarmUpPrompt = Schema.decodeUnknownSync(WarmUpPrompt);
const decodePayloadStrict = Schema.decodeUnknownSync(PortabilityArchivePayload);
const decodeExportBaseRequest = Schema.decodeUnknownSync(PortabilityExportRequest);
const decodeSecretPassword = Schema.decodeUnknownSync(PortabilitySecretPassword);

const MAX_HINT_TEXT_CHARS = 256;
const MAX_HOST_LABEL_CHARS = 128;

export interface PortabilityAccountSnapshotSummary {
  readonly installed?: boolean | undefined;
  readonly supportsTextGeneration?: boolean | undefined;
  readonly auth?:
    | {
        readonly status?: string | undefined;
        readonly type?: string | undefined;
        readonly email?: string | undefined;
        readonly profileId?: string | undefined;
        readonly workspaceId?: string | undefined;
      }
    | undefined;
}

export interface PortabilityAccountInstanceRecord {
  readonly instanceId: ProviderInstanceId;
  readonly driver: ProviderDriverKind;
  readonly displayName?: string | undefined;
  readonly accentColor?: string | undefined;
  readonly enabled?: boolean | undefined;
  readonly usageAccess?: ProviderUsageAccess | undefined;
  readonly environment?: ProviderInstanceEnvironment | undefined;
  readonly config?: unknown;
  readonly authMethodId?: string | undefined;
  readonly knownMethodIds?: ReadonlyArray<string> | undefined;
  readonly defaultModel?: string | undefined;
  readonly modelOptions?: ReadonlyArray<ProviderOptionSelection> | undefined;
  readonly supportsWarmUp?: boolean | undefined;
  readonly installed?: boolean | undefined;
  readonly identityHint?: PortabilityIdentityHint | undefined;
  readonly snapshot?: PortabilityAccountSnapshotSummary | undefined;
  readonly targetAccount?: PortabilityTargetAccountContext | undefined;
}

export type PortabilityDriverCandidate =
  | AnyProviderDriver<BuiltInDriversEnv>
  | PortabilityDriverDescriptor<unknown, never>;

export type PortabilityDriverLookup =
  | ReadonlyArray<PortabilityDriverCandidate>
  | ReadonlyMap<ProviderDriverKind, PortabilityDriverCandidate>
  | ((driver: ProviderDriverKind) => PortabilityDriverCandidate | undefined);

export interface PortabilityWarmUpExportEntry {
  readonly instanceId: ProviderInstanceId;
  readonly model: string;
  readonly selected?: boolean | undefined;
  readonly warmOnStart?: boolean | undefined;
  readonly warmEvery5h?: boolean | undefined;
  readonly sortOrder?: number | undefined;
}

export interface PortabilityWarmUpExportSource {
  readonly sharedPrompt?: string | undefined;
  readonly entries?: ReadonlyArray<PortabilityWarmUpExportEntry> | undefined;
}

export type PortabilityWarmUpReader =
  | WarmUpSnapshot
  | PortabilityWarmUpExportSource
  | (() => Effect.Effect<
      WarmUpSnapshot | PortabilityWarmUpExportSource | undefined,
      PortabilityError | WarmUpError
    >);

export type PortabilityLinkedHintReader = (input: {
  readonly account: PortabilityAccountInstanceRecord;
  readonly authMethodId?: string | undefined;
  readonly identityHint?: PortabilityIdentityHint | undefined;
  readonly suggestedModes: ReadonlyArray<LinkedExecutionMode>;
}) => Effect.Effect<PortabilityLinkedAccountHint | undefined, PortabilityError>;

export interface PortabilityOperationAuthorizationContext {
  readonly caller: PortabilityCallerContext;
  readonly transport: PortabilityTransportContext;
  readonly requireInteractiveUser?: boolean | undefined;
}

export type PortabilityExportAuthorization =
  | PortabilityOperationAuthorizationContext
  | { readonly decision: PortabilityAuthorizationDecision };

export interface ListPortabilityEligibilityInput {
  readonly environmentId: EnvironmentId;
  readonly instances: ReadonlyArray<PortabilityAccountInstanceRecord>;
  readonly drivers?: PortabilityDriverLookup | undefined;
  readonly authorization?: PortabilityOperationAuthorizationContext | undefined;
}

export interface ExportPortabilityArchiveOptions {
  readonly environmentId: EnvironmentId;
  readonly instances: ReadonlyArray<PortabilityAccountInstanceRecord>;
  readonly authorization: PortabilityExportAuthorization;
  readonly drivers?: PortabilityDriverLookup | undefined;
  readonly warmUp?: PortabilityWarmUpReader | undefined;
  readonly linkedHintReader?: PortabilityLinkedHintReader | undefined;
  readonly sourceEnvironmentHint?: PortabilityEnvironmentHint | undefined;
  readonly kdfProfile?: PortabilityKdfProfile | undefined;
}

export interface ExportPortabilityArchiveResult {
  readonly envelope: PortabilityArchiveEnvelope;
  readonly archiveBytes: Uint8Array;
  readonly status: PortabilityExportStatusResult;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function makePortabilityError(
  reason: PortabilityErrorReason,
  message: string,
  retryable = false,
): PortabilityError {
  return new PortabilityError({ reason, message, retryable });
}

// Built-in driver types widen `portability` R to their runtime env, though portability hooks
// remain strictly passive with no runtime dependencies.
function asPassiveDriverDescriptor(
  candidate: PortabilityDriverCandidate,
): PortabilityDriverDescriptor<unknown, never> {
  return candidate as unknown as PortabilityDriverDescriptor<unknown, never>;
}

function buildDriverLookupFn(
  drivers?: PortabilityDriverLookup,
): (driver: ProviderDriverKind) => PortabilityDriverDescriptor<unknown, never> | undefined {
  if (drivers === undefined) {
    const map = new Map<ProviderDriverKind, PortabilityDriverDescriptor<unknown, never>>();
    for (const driver of BUILT_IN_DRIVERS) {
      map.set(driver.driverKind, asPassiveDriverDescriptor(driver));
    }
    return (kind) => map.get(kind);
  }
  if (typeof drivers === "function") {
    return (kind) => {
      const resolved = drivers(kind);
      return resolved !== undefined ? asPassiveDriverDescriptor(resolved) : undefined;
    };
  }
  if ("get" in drivers) {
    return (kind) => {
      const resolved = drivers.get(kind);
      return resolved !== undefined ? asPassiveDriverDescriptor(resolved) : undefined;
    };
  }
  const map = new Map<ProviderDriverKind, PortabilityDriverDescriptor<unknown, never>>();
  for (const driver of drivers) {
    map.set(driver.driverKind, asPassiveDriverDescriptor(driver));
  }
  return (kind) => map.get(kind);
}

function makeUninstalledFallbackDescriptor(
  account: PortabilityAccountInstanceRecord,
): PortabilityDriverDescriptor<unknown, never> {
  return {
    driverKind: account.driver,
    metadata: {
      displayName: account.displayName?.trim() || account.driver,
    },
  };
}

function hasExplicitEnvVar(
  environment: ProviderInstanceEnvironment | undefined,
  envVarName: string,
): boolean {
  return (
    environment?.some((variable) => {
      if (variable.name !== envVarName) return false;
      if (isSecretReference(variable.value)) return true;
      if (variable.valueRedacted === true || typeof variable.value !== "string") return false;
      const trimmed = variable.value.trim();
      return (
        trimmed.length > 0 && trimmed !== SECRET_REDACTED && !trimmed.includes(SECRET_REDACTED)
      );
    }) ?? false
  );
}

function normalizeCodexAuthMethodId(
  rawMethodId: string | undefined,
  config: unknown,
  environment: ProviderInstanceEnvironment | undefined,
): string | undefined {
  const trimmed = rawMethodId?.trim();
  const isManaged = isPlainRecord(config) && config.setupMode === "managed";
  if (trimmed !== undefined && trimmed.length > 0) {
    if (trimmed.startsWith("chatgpt-profile:")) {
      return isManaged ? "chatgpt" : "cli-login";
    }
    if ((trimmed === "chatgpt" || trimmed === "chatgpt-change-account") && !isManaged) {
      return "cli-login";
    }
    return trimmed;
  }
  if (isManaged) {
    return "chatgpt";
  }
  if (hasExplicitEnvVar(environment, "OPENAI_API_KEY")) {
    return "apiKey";
  }
  return undefined;
}

/**
 * Resolves the actual auth method ID for an account without guessing `"api-key"` on
 * browser-authenticated or external-login drivers, and normalizes Codex dynamic profile IDs.
 */
function resolveInstanceAuthMethodId(
  account: PortabilityAccountInstanceRecord,
): string | undefined {
  const explicitRaw = account.authMethodId?.trim() || account.snapshot?.auth?.type?.trim();
  if (account.driver === "codex") {
    return normalizeCodexAuthMethodId(explicitRaw, account.config, account.environment);
  }
  if (explicitRaw !== undefined && explicitRaw.length > 0) {
    return explicitRaw;
  }
  if (account.driver === "antigravity" && isPlainRecord(account.config)) {
    const configMethod = account.config.authMethod;
    if (typeof configMethod === "string" && configMethod.trim().length > 0) {
      return configMethod.trim();
    }
  }
  if (account.driver === "acpRegistry" && isPlainRecord(account.config)) {
    const configMethod = account.config.authMethodId;
    if (typeof configMethod === "string" && configMethod.trim().length > 0) {
      return configMethod.trim();
    }
  }
  return undefined;
}

function toProjectableInstance(
  account: PortabilityAccountInstanceRecord,
): PortabilityProjectableInstance {
  return {
    ...(account.displayName !== undefined ? { displayName: account.displayName } : {}),
    ...(account.accentColor !== undefined ? { accentColor: account.accentColor } : {}),
    ...(account.environment !== undefined ? { environment: account.environment } : {}),
    ...(account.enabled !== undefined ? { enabled: account.enabled } : {}),
    ...(account.usageAccess !== undefined ? { usageAccess: account.usageAccess } : {}),
    ...(account.config !== undefined ? { config: account.config } : {}),
  };
}

function collectAccountRedactValues(
  account: PortabilityAccountInstanceRecord,
  extra: ReadonlyArray<string> = [],
): Array<string> {
  const values: Array<string> = [];
  for (const item of extra) {
    if (item.trim().length >= 3) values.push(item);
  }
  for (const variable of account.environment ?? []) {
    if (
      typeof variable.value === "string" &&
      variable.value !== SECRET_REDACTED &&
      variable.value.trim().length >= 3
    ) {
      values.push(variable.value);
    }
  }
  if (isPlainRecord(account.config)) {
    for (const value of Object.values(account.config)) {
      if (typeof value === "string" && value !== SECRET_REDACTED && value.trim().length >= 3) {
        values.push(value);
      }
    }
  }
  return values;
}

function buildSafeIdentityHint(
  account: PortabilityAccountInstanceRecord,
  validationHint?: PortabilityIdentityHint,
): PortabilityIdentityHint | undefined {
  const trimClipped = (value: string | undefined): string | undefined => {
    const trimmed = value?.trim();
    return trimmed && trimmed.length > 0 ? trimmed.slice(0, MAX_HINT_TEXT_CHARS) : undefined;
  };
  const accountEmail = trimClipped(
    validationHint?.accountEmail ??
      account.identityHint?.accountEmail ??
      account.snapshot?.auth?.email,
  );
  const subject = trimClipped(validationHint?.subject ?? account.identityHint?.subject);
  const workspaceId = trimClipped(
    validationHint?.workspaceId ??
      account.identityHint?.workspaceId ??
      account.snapshot?.auth?.workspaceId,
  );
  const profileId = trimClipped(
    validationHint?.profileId ??
      account.identityHint?.profileId ??
      account.snapshot?.auth?.profileId,
  );
  const candidate = {
    ...(accountEmail !== undefined ? { accountEmail } : {}),
    ...(subject !== undefined ? { subject } : {}),
    ...(workspaceId !== undefined ? { workspaceId } : {}),
    ...(profileId !== undefined ? { profileId } : {}),
  };
  if (Object.keys(candidate).length === 0) return undefined;
  try {
    return decodeIdentityHintStrict(candidate);
  } catch {
    return undefined;
  }
}

const runPassiveValidation = Effect.fn("ProviderPortabilityExportService.runPassiveValidation")(
  function* (
    driver: PortabilityDriverDescriptor<unknown, never>,
    account: PortabilityAccountInstanceRecord,
    authMethodId: string | undefined,
    redactValues: ReadonlyArray<string>,
  ) {
    const resolvedDriver = resolveDriverPortability(driver);
    const resolvedMethod =
      authMethodId !== undefined ? resolveMethodPortability(driver, authMethodId) : undefined;
    const validatePassive = resolvedMethod?.hooks.validatePassive ?? resolvedDriver.validatePassive;
    if (!validatePassive) {
      return undefined;
    }
    return yield* validatePassive({
      instanceId: account.instanceId,
      driverKind: driver.driverKind,
      methodId: resolvedMethod?.methodId ?? authMethodId ?? "",
      config: account.config,
      ...(account.environment !== undefined ? { environment: account.environment } : {}),
    }).pipe(
      Effect.mapError((err) => redactPortabilityError(err, { redactValues })),
      Effect.catch((err) =>
        Effect.succeed<ProviderPortabilityValidationResult>({
          status: "unverified",
          reasons: [
            {
              code: "credential_unverified",
              message: err.message,
              severity: "warning",
            },
          ],
        }),
      ),
    );
  },
);

function validationAllowsCredentialExport(
  validation: ProviderPortabilityValidationResult | undefined,
): boolean {
  if (validation === undefined) return true;
  if (validation.status !== "valid") return false;
  return !(validation.reasons ?? []).some((reason) => reason.severity === "blocking");
}

function validateAndNormalizeSecretRequest(
  rawRequest: PortabilityExportSecretRequest,
): Effect.Effect<PortabilityExportSecretRequest, PortabilityError> {
  if (!isPlainRecord(rawRequest)) {
    return Effect.fail(makePortabilityError("invalid_archive", "Export request is malformed."));
  }
  const { password: rawPasswordInput, ...baseFields } = rawRequest;

  return Effect.try({
    try: () => {
      const base = decodeExportBaseRequest(baseFields, PORTABILITY_STRICT_PARSE_OPTIONS);
      const password = Redacted.isRedacted(rawPasswordInput)
        ? rawPasswordInput
        : decodeSecretPassword(rawPasswordInput);
      const rawPassword = Redacted.value(password);
      if (
        typeof rawPassword !== "string" ||
        rawPassword.length > T3_ACCOUNTS_MAX_PASSWORD_LENGTH ||
        rawPassword.trim().length < T3_ACCOUNTS_MIN_PASSWORD_LENGTH
      ) {
        throw new Error("invalid password bounds");
      }
      return {
        ...base,
        password,
      } satisfies PortabilityExportSecretRequest;
    },
    catch: () => makePortabilityError("invalid_archive", "Export request failed validation."),
  }).pipe(
    Effect.flatMap((request) => {
      const seen = new Set<ProviderInstanceId>();
      for (const selection of request.selections) {
        if (seen.has(selection.instanceId)) {
          return Effect.fail(
            makePortabilityError(
              "invalid_archive",
              "Export request contains duplicate provider instance selections.",
            ),
          );
        }
        seen.add(selection.instanceId);
      }
      return Effect.succeed(request);
    }),
  );
}

function verifyExportAuthorization(
  request: PortabilityExportSecretRequest,
  authorization: PortabilityExportAuthorization,
): Effect.Effect<PortabilityAuthorizationDecision, PortabilityError> {
  if ("caller" in authorization) {
    return authorizePortabilityOperation({
      method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
      input: request,
      caller: authorization.caller,
      transport: authorization.transport,
      ...(authorization.requireInteractiveUser !== undefined
        ? { requireInteractiveUser: authorization.requireInteractiveUser }
        : {}),
    });
  }
  const { decision } = authorization;
  if (
    decision.method !== PROVIDER_PORTABILITY_WS_METHODS.exportArchive ||
    decision.isAutomatedCaller ||
    !decision.isSecretBearing
  ) {
    return Effect.fail(makePortabilityError("unauthorized", "Export operation is not authorized."));
  }
  const requiredScopes = clientRpcRequiredScopes(
    PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
    request,
  );
  const effectiveSet = new Set(decision.effectiveScopes);
  const hasAllRequired =
    effectiveSet.has(AuthProvidersManageScope) &&
    requiredScopes.every((scope) => effectiveSet.has(scope)) &&
    (!request.selections.some((s) => s.includeCredential || s.includeSecretReferences) ||
      effectiveSet.has(AuthAccessWriteScope));
  if (!hasAllRequired) {
    return Effect.fail(
      makePortabilityError("unauthorized", "Session is missing required export scopes."),
    );
  }
  return Effect.succeed(decision);
}

interface NormalizedWarmUpPreferences {
  readonly sharedPrompt?: WarmUpPrompt | undefined;
  readonly entriesByInstanceId: ReadonlyMap<ProviderInstanceId, PortabilityWarmUpEntryPreference>;
}

const readSafeWarmUpPreferences = Effect.fn(
  "ProviderPortabilityExportService.readSafeWarmUpPreferences",
)(function* (warmUp: PortabilityWarmUpReader | undefined, redactValues: ReadonlyArray<string>) {
  if (warmUp === undefined) {
    return { entriesByInstanceId: new Map() } satisfies NormalizedWarmUpPreferences;
  }

  const rawSource =
    typeof warmUp === "function"
      ? yield* warmUp().pipe(
          Effect.mapError((err) =>
            redactPortabilityError(err, {
              fallbackReason: "storage",
              fallbackMessage: "Failed to read warm-up preferences for export.",
              redactValues,
            }),
          ),
        )
      : warmUp;

  if (rawSource === undefined) {
    return { entriesByInstanceId: new Map() } satisfies NormalizedWarmUpPreferences;
  }

  const rawPrompt =
    "config" in rawSource && isPlainRecord(rawSource.config)
      ? rawSource.config.prompt
      : "sharedPrompt" in rawSource
        ? rawSource.sharedPrompt
        : undefined;

  let sharedPrompt: WarmUpPrompt | undefined;
  if (typeof rawPrompt === "string") {
    const trimmedPrompt = rawPrompt.trim();
    if (trimmedPrompt.length > 0 && trimmedPrompt.length <= WARM_UP_MAX_PROMPT_CHARS) {
      sharedPrompt = yield* Effect.try({
        try: () => decodeWarmUpPrompt(trimmedPrompt),
        catch: () =>
          makePortabilityError("invalid_archive", "Warm-up shared prompt failed validation."),
      });
    }
  }

  const entriesByInstanceId = new Map<ProviderInstanceId, PortabilityWarmUpEntryPreference>();
  for (const rawEntry of rawSource.entries ?? []) {
    if (entriesByInstanceId.has(rawEntry.instanceId)) continue;
    const model = rawEntry.model.trim();
    if (model.length === 0) continue;
    // Project strictly safe preference fields; drop run history, lastError, timers, and counters.
    const candidate: Record<string, unknown> = {
      model: model.slice(0, 256),
      selected: rawEntry.selected === true,
      warmOnStart: rawEntry.warmOnStart === true,
      warmEvery5h: rawEntry.warmEvery5h === true,
      ...(typeof rawEntry.sortOrder === "number" &&
      Number.isInteger(rawEntry.sortOrder) &&
      rawEntry.sortOrder >= 0
        ? { sortOrder: rawEntry.sortOrder }
        : {}),
    };
    const safePref = yield* Effect.try({
      try: () => decodeWarmUpEntryPreference(candidate, PORTABILITY_STRICT_PARSE_OPTIONS),
      catch: () =>
        makePortabilityError("invalid_archive", "Warm-up entry preference failed validation."),
    });
    entriesByInstanceId.set(rawEntry.instanceId, safePref);
  }

  return {
    ...(sharedPrompt !== undefined ? { sharedPrompt } : {}),
    entriesByInstanceId,
  } satisfies NormalizedWarmUpPreferences;
});

function buildCredentialExcludedReasons(
  resolvedMethod: ResolvedProviderPortabilityMethod<unknown, never> | undefined,
  validation: ProviderPortabilityValidationResult | undefined,
): Array<PortabilityReasonDetail> {
  if (validation && !validationAllowsCredentialExport(validation)) {
    const reasons = [...(validation.reasons ?? [])];
    if (reasons.length > 0) return reasons;
  }
  if (resolvedMethod && resolvedMethod.reasons.length > 0) {
    return [...resolvedMethod.reasons];
  }
  return [
    {
      code: "provider_external_login",
      message:
        "Credentials for this authentication method cannot be exported into a reusable archive.",
      severity: "info",
    },
  ];
}

function resolveCredentialOwnerForArchive(input: {
  readonly hasReusableCredential: boolean;
  readonly hasSecretReferences: boolean;
  readonly resolvedMethod: ResolvedProviderPortabilityMethod<unknown, never> | undefined;
}): PortabilityCredentialOwner {
  if (input.hasReusableCredential) {
    return input.resolvedMethod?.contractCredentialOwner ?? "t3";
  }
  if (input.hasSecretReferences) {
    return "vault";
  }
  return "none";
}

export class ProviderPortabilityExportService extends Context.Service<
  ProviderPortabilityExportService,
  {
    readonly listEligibility: (
      input: ListPortabilityEligibilityInput,
    ) => Effect.Effect<PortabilityEligibilityListResult, PortabilityError>;
    readonly exportArchive: (
      request: PortabilityExportSecretRequest,
      options: ExportPortabilityArchiveOptions,
    ) => Effect.Effect<ExportPortabilityArchiveResult, PortabilityError>;
  }
>()("t3/provider/portability/exportService/ProviderPortabilityExportService") {}

const make = Effect.gen(function* () {
  const credentialPortability = yield* CredentialPortability;
  const archiveCodec = yield* PortabilityArchiveCodec;
  const random = yield* SecureRandom.SecureRandom;

  const listEligibility: ProviderPortabilityExportService["Service"]["listEligibility"] = Effect.fn(
    "ProviderPortabilityExportService.listEligibility",
  )(function* (input) {
    yield* Effect.annotateCurrentSpan({
      environmentId: input.environmentId,
      instanceCount: input.instances.length,
    });

    let isAutomatedCaller = false;
    if (input.authorization !== undefined) {
      const decision = yield* authorizePortabilityOperation({
        method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
        input: {},
        caller: input.authorization.caller,
        transport: input.authorization.transport,
        ...(input.authorization.requireInteractiveUser !== undefined
          ? { requireInteractiveUser: input.authorization.requireInteractiveUser }
          : {}),
      });
      isAutomatedCaller = decision.isAutomatedCaller;
    }

    const lookupDriver = buildDriverLookupFn(input.drivers);

    const accounts = yield* Effect.forEach(input.instances, (account) =>
      Effect.gen(function* () {
        const foundDriver = lookupDriver(account.driver);
        const driver = foundDriver ?? makeUninstalledFallbackDescriptor(account);
        const authMethodId = resolveInstanceAuthMethodId(account);
        const redactValues = collectAccountRedactValues(account);

        const validation = yield* runPassiveValidation(driver, account, authMethodId, redactValues);
        const identityHint = buildSafeIdentityHint(account, validation?.identityHint);
        const effectiveValidation =
          validation !== undefined
            ? {
                ...validation,
                ...(identityHint !== undefined ? { identityHint } : {}),
              }
            : undefined;

        const installed =
          account.installed ?? account.snapshot?.installed ?? foundDriver !== undefined;
        const built = buildAccountEligibility(driver, {
          instanceId: account.instanceId,
          instance: toProjectableInstance(account),
          ...(authMethodId !== undefined ? { authMethodId } : {}),
          ...(account.knownMethodIds !== undefined
            ? { knownMethodIds: account.knownMethodIds }
            : {}),
          ...(effectiveValidation !== undefined ? { validation: effectiveValidation } : {}),
          ...(account.defaultModel !== undefined ? { defaultModel: account.defaultModel } : {}),
          ...(account.modelOptions !== undefined ? { modelOptions: account.modelOptions } : {}),
          supportsWarmUp:
            account.supportsWarmUp ?? account.snapshot?.supportsTextGeneration ?? false,
          installed,
        });

        const fullSessionInfo = getFullSessionEligibility(account.driver);
        const secretRefs = collectInstanceSecretReferences({
          config: account.config,
          environment: account.environment,
        });
        const enriched = {
          ...built,
          ...(built.identityHint === undefined && identityHint !== undefined
            ? { identityHint }
            : {}),
          canExportFullSession: fullSessionInfo.canExportFullSession,
          canResolveVaultSecrets: built.hasVaultReference || secretRefs.length > 0,
          fullSessionRequiresRotatingWarning: fullSessionInfo.fullSessionRequiresRotatingWarning,
          ...(fullSessionInfo.fullSessionNote !== undefined
            ? { fullSessionNote: fullSessionInfo.fullSessionNote }
            : {}),
        };
        return enriched;
      }),
    );

    const decoded = yield* Effect.try({
      try: () =>
        decodeEligibilityListStrict({
          environmentId: input.environmentId,
          accounts,
        }),
      catch: () =>
        makePortabilityError(
          "invalid_archive",
          "Eligibility response failed strict public validation.",
        ),
    });

    if (isAutomatedCaller) {
      return yield* assertNoSecretsInAutomatedResult(decoded);
    }
    return decoded;
  });

  const exportArchive: ProviderPortabilityExportService["Service"]["exportArchive"] = Effect.fn(
    "ProviderPortabilityExportService.exportArchive",
  )(function* (rawRequest, options) {
    const request = yield* validateAndNormalizeSecretRequest(rawRequest);
    const rawPassword = Redacted.value(request.password);

    const wantsFullSession = request.selections.some((selection) => selection.includeFullSession);
    const wantsResolvedVault = request.selections.some(
      (selection) => selection.includeResolvedVaultSecrets,
    );

    if (
      request.selections.some(
        (selection) =>
          selection.includeCredential ||
          selection.includeFullSession ||
          selection.includeResolvedVaultSecrets,
      ) &&
      request.acknowledgePasswordLossWarning !== true
    ) {
      return yield* makePortabilityError(
        "unauthorized",
        "Exporting credentials requires acknowledging that lost passwords cannot recover the archive.",
      );
    }

    if (
      (wantsFullSession || wantsResolvedVault) &&
      request.acknowledgeRotatingSessionWarning !== true
    ) {
      return yield* makePortabilityError(
        "unauthorized",
        "Exporting local login sessions or resolved vault secrets requires acknowledging the rotating-session warning.",
      );
    }

    const authDecision = yield* verifyExportAuthorization(request, options.authorization);
    if (authDecision.isAutomatedCaller && (wantsFullSession || wantsResolvedVault)) {
      return yield* makePortabilityError(
        "unauthorized",
        "Automated callers cannot export local login sessions or resolved vault secret values.",
      );
    }

    const instancesById = new Map<ProviderInstanceId, PortabilityAccountInstanceRecord>();
    for (const instance of options.instances) {
      instancesById.set(instance.instanceId, instance);
    }

    for (const selection of request.selections) {
      const account = instancesById.get(selection.instanceId);
      if (account === undefined) {
        return yield* makePortabilityError(
          "storage",
          `Selected provider account ${selection.instanceId} was not found.`,
        );
      }
      if (account.targetAccount !== undefined) {
        if (
          account.targetAccount.isLinkedAccount === true ||
          account.targetAccount.allowOnwardDelegation === true
        ) {
          return yield* makePortabilityError(
            "unauthorized",
            "Onward delegation or export of linked provider accounts is not permitted.",
          );
        }
        if (
          account.targetAccount.hostEnvironmentId !== undefined &&
          account.targetAccount.hostEnvironmentId !== options.environmentId
        ) {
          return yield* makePortabilityError(
            "unauthorized",
            "Only the hosting environment may export this provider account.",
          );
        }
      }
    }

    const needsWarmUp =
      request.includeWarmUpPrompt ||
      request.selections.some((selection) => selection.includeWarmUpPreference);
    const emptyWarmUp: NormalizedWarmUpPreferences = { entriesByInstanceId: new Map() };
    const warmUpPreferences: NormalizedWarmUpPreferences = needsWarmUp
      ? yield* readSafeWarmUpPreferences(options.warmUp, [rawPassword])
      : emptyWarmUp;

    const lookupDriver = buildDriverLookupFn(options.drivers);
    const entries: Array<PortabilityArchiveEntry> = [];
    const entrySummaries: Array<PortabilityExportedEntrySummary> = [];
    const topLevelWarnings: Array<PortabilityReasonDetail> = [];
    const seenTopWarningKeys = new Set<string>();

    const appendTopWarning = (warning: PortabilityReasonDetail) => {
      const key = `${warning.code}:${warning.message}`;
      if (seenTopWarningKeys.has(key)) return;
      seenTopWarningKeys.add(key);
      topLevelWarnings.push(warning);
    };

    for (let index = 0; index < request.selections.length; index += 1) {
      const selection = request.selections[index]!;
      const account = instancesById.get(selection.instanceId)!;
      const foundDriver = lookupDriver(account.driver);
      const driver = foundDriver ?? makeUninstalledFallbackDescriptor(account);
      const resolvedDriver = resolveDriverPortability(driver);
      const authMethodId = resolveInstanceAuthMethodId(account);
      const resolvedMethod =
        authMethodId !== undefined ? resolveMethodPortability(driver, authMethodId) : undefined;
      const redactValues = collectAccountRedactValues(account, [rawPassword]);
      const projectableInstance = toProjectableInstance(account);

      const validation = yield* runPassiveValidation(driver, account, authMethodId, redactValues);
      const identityHint = buildSafeIdentityHint(account, validation?.identityHint);

      const installed =
        account.installed ?? account.snapshot?.installed ?? foundDriver !== undefined;
      const eligibility = buildAccountEligibility(driver, {
        instanceId: account.instanceId,
        instance: projectableInstance,
        ...(authMethodId !== undefined ? { authMethodId } : {}),
        ...(account.knownMethodIds !== undefined ? { knownMethodIds: account.knownMethodIds } : {}),
        ...(validation !== undefined
          ? {
              validation: {
                ...validation,
                ...(identityHint !== undefined ? { identityHint } : {}),
              },
            }
          : {}),
        ...(account.defaultModel !== undefined ? { defaultModel: account.defaultModel } : {}),
        ...(account.modelOptions !== undefined ? { modelOptions: account.modelOptions } : {}),
        supportsWarmUp: account.supportsWarmUp ?? account.snapshot?.supportsTextGeneration ?? false,
        installed,
      });

      const settings: PortabilitySafeSettings = selection.includeSettings
        ? projectSafeInstanceSettings(driver, projectableInstance, {
            ...(authMethodId !== undefined ? { methodId: authMethodId } : {}),
            ...(account.defaultModel !== undefined ? { defaultModel: account.defaultModel } : {}),
            ...(account.modelOptions !== undefined ? { modelOptions: account.modelOptions } : {}),
          }).settings
        : { enabled: account.enabled ?? true };

      const entryWarnings: Array<PortabilityReasonDetail> = [];
      const canExtractCredential =
        selection.includeCredential &&
        installed !== false &&
        resolvedMethod !== undefined &&
        resolvedMethod.declared &&
        resolvedMethod.credentialExportable &&
        validationAllowsCredentialExport(validation);

      if (selection.includeCredential && !canExtractCredential && !selection.includeFullSession) {
        const excludedReasons = buildCredentialExcludedReasons(resolvedMethod, validation);
        for (const reason of excludedReasons) {
          entryWarnings.push(reason);
          appendTopWarning(reason);
        }
      }

      const extracted =
        canExtractCredential ||
        selection.includeSecretReferences ||
        selection.includeResolvedVaultSecrets
          ? yield* credentialPortability
              .extractInstanceCredentials({
                driver,
                instanceId: account.instanceId,
                instance: projectableInstance,
                methodId: resolvedMethod?.methodId ?? authMethodId ?? "",
                includeCredential: canExtractCredential,
                includeSecretReferences:
                  selection.includeSecretReferences || selection.includeResolvedVaultSecrets,
              })
              .pipe(
                Effect.mapError((err) =>
                  redactPortabilityError(err, {
                    redactValues,
                  }),
                ),
              )
          : { secretReferences: [] };

      const reusableCredential =
        canExtractCredential && extracted.credential?.kind === "reusable_secret"
          ? extracted.credential
          : undefined;

      let sessionBundle: PortabilityArchiveEntry["sessionBundle"];
      if (selection.includeFullSession || selection.includeResolvedVaultSecrets) {
        const fsOpt = yield* Effect.serviceOption(FileSystem.FileSystem);
        const pathOpt = yield* Effect.serviceOption(Path.Path);
        const hostEnvOpt = yield* Effect.serviceOption(HostProcess.Environment);
        const homeDirOpt = yield* Effect.serviceOption(HostProcess.HomeDirectory);
        if (Option.isSome(fsOpt) && Option.isSome(pathOpt)) {
          const captured = yield* captureFullSessionBundle({
            driver: account.driver,
            instanceId: account.instanceId,
            config: account.config,
            environment: account.environment,
            includeFullSession: selection.includeFullSession,
            includeResolvedVaultSecrets: selection.includeResolvedVaultSecrets,
            secretReferences: extracted.secretReferences,
            hostEnv: Option.getOrElse(hostEnvOpt, () => ({})),
            homeDir: Option.getOrElse(homeDirOpt, () => ""),
          }).pipe(
            Effect.provideService(FileSystem.FileSystem, fsOpt.value),
            Effect.provideService(Path.Path, pathOpt.value),
          );
          sessionBundle = captured.bundle;
          for (const warningText of captured.warnings) {
            const detail: PortabilityReasonDetail = {
              code:
                captured.bundle?.rotatingSession === true
                  ? "full_session_rotating_warning"
                  : "full_session_files_included",
              message: warningText.slice(0, 512),
              severity: captured.bundle?.rotatingSession === true ? "warning" : "info",
            };
            entryWarnings.push(detail);
            appendTopWarning(detail);
          }
        } else {
          const missingFsWarning: PortabilityReasonDetail = {
            code: "os_keychain_not_portable",
            message: "Local auth file capture is unavailable in this runtime.",
            severity: "warning",
          };
          entryWarnings.push(missingFsWarning);
          appendTopWarning(missingFsWarning);
        }
      }

      if (
        selection.includeCredential &&
        canExtractCredential &&
        reusableCredential === undefined &&
        sessionBundle === undefined
      ) {
        const missingWarning: PortabilityReasonDetail = {
          code: "ambient_credential_excluded",
          message:
            "No explicit instance-scoped credential was stored for this account; only safe configuration was exported.",
          severity: "warning",
        };
        entryWarnings.push(missingWarning);
        appendTopWarning(missingWarning);
      }

      const secretReferences =
        selection.includeSecretReferences && extracted.secretReferences.length > 0
          ? [...extracted.secretReferences]
          : undefined;

      const warmUpPreference = selection.includeWarmUpPreference
        ? warmUpPreferences.entriesByInstanceId.get(account.instanceId)
        : undefined;

      let linkedAccountHint: PortabilityLinkedAccountHint | undefined;
      if (selection.includeLinkedHint) {
        const allowedModes: ReadonlyArray<LinkedExecutionMode> =
          resolvedMethod?.executionModes ?? resolvedDriver.executionModes;
        const customHint = options.linkedHintReader
          ? yield* options
              .linkedHintReader({
                account,
                ...(authMethodId !== undefined ? { authMethodId } : {}),
                ...(identityHint !== undefined ? { identityHint } : {}),
                suggestedModes: allowedModes,
              })
              .pipe(
                Effect.mapError((err) =>
                  redactPortabilityError(err, {
                    fallbackReason: "storage",
                    fallbackMessage: "Failed to build linked account hint.",
                    redactValues,
                  }),
                ),
              )
          : undefined;

        const rawAccountHint =
          customHint?.accountHint ??
          identityHint?.accountEmail ??
          identityHint?.profileId ??
          identityHint?.subject ??
          account.displayName?.trim() ??
          account.instanceId;
        const rawHostLabel = customHint?.hostLabel ?? options.sourceEnvironmentHint?.label?.trim();
        const allowedModeSet = new Set(allowedModes);
        const filteredModes = (customHint?.suggestedModes ?? allowedModes).filter((mode) =>
          allowedModeSet.has(mode),
        );
        const candidateHint = {
          hostEnvironmentId: customHint?.hostEnvironmentId ?? options.environmentId,
          ...(rawHostLabel && rawHostLabel.length > 0
            ? { hostLabel: rawHostLabel.slice(0, MAX_HOST_LABEL_CHARS) }
            : {}),
          accountHint: rawAccountHint.slice(0, MAX_HINT_TEXT_CHARS),
          sourceInstanceId: customHint?.sourceInstanceId ?? account.instanceId,
          suggestedModes: filteredModes.length > 0 ? filteredModes : ["host" as const],
        };
        linkedAccountHint = yield* Effect.try({
          try: () => decodeLinkedHintStrict(candidateHint),
          catch: () =>
            makePortabilityError(
              "invalid_archive",
              "Linked account hint failed strict validation.",
            ),
        });
      }

      const archiveLocalId = PortabilityArchiveLocalId.make(
        `acct-${index + 1}-${(yield* random.uuidV4()).slice(0, 8)}`,
      );
      const includeIdentity =
        identityHint !== undefined &&
        (selection.includeSettings ||
          reusableCredential !== undefined ||
          sessionBundle !== undefined ||
          selection.includeLinkedHint);

      const entry: PortabilityArchiveEntry = {
        archiveLocalId,
        driver: account.driver,
        sourceInstanceIdHint: account.instanceId,
        ...(authMethodId !== undefined ? { authMethodId } : {}),
        credentialOwner: resolveCredentialOwnerForArchive({
          hasReusableCredential: reusableCredential !== undefined || sessionBundle !== undefined,
          hasSecretReferences: secretReferences !== undefined,
          resolvedMethod,
        }),
        settings,
        ...(includeIdentity ? { identityHint } : {}),
        ...(reusableCredential !== undefined ? { credential: reusableCredential } : {}),
        ...(secretReferences !== undefined ? { secretReferences } : {}),
        ...(sessionBundle !== undefined ? { sessionBundle } : {}),
        ...(linkedAccountHint !== undefined ? { linkedAccountHint } : {}),
        ...(warmUpPreference !== undefined ? { warmUpPreference } : {}),
      };
      entries.push(entry);

      entrySummaries.push({
        archiveLocalId,
        sourceInstanceId: account.instanceId,
        driver: account.driver,
        displayName: eligibility.displayName,
        includedSettings: selection.includeSettings,
        includedCredential: reusableCredential !== undefined || sessionBundle !== undefined,
        includedSecretReferencesCount: secretReferences?.length ?? 0,
        includedFullSessionFilesCount: sessionBundle?.authFiles?.length ?? 0,
        includedAmbientEnvCount:
          Object.keys(sessionBundle?.envVars ?? {}).length +
          Object.keys(sessionBundle?.configFields ?? {}).length,
        includedResolvedSecretsCount: sessionBundle?.resolvedSecrets?.length ?? 0,
        includedWarmUpPreference: warmUpPreference !== undefined,
        includedLinkedHint: linkedAccountHint !== undefined,
        disposition: eligibility.disposition,
        warnings: entryWarnings,
      });
    }

    const sourceEnvironmentHint =
      options.sourceEnvironmentHint !== undefined
        ? yield* Effect.try({
            try: () =>
              decodeEnvironmentHintStrict({
                environmentId:
                  options.sourceEnvironmentHint!.environmentId ?? options.environmentId,
                ...(options.sourceEnvironmentHint!.label !== undefined
                  ? { label: options.sourceEnvironmentHint!.label }
                  : {}),
                ...(options.sourceEnvironmentHint!.os !== undefined
                  ? { os: options.sourceEnvironmentHint!.os }
                  : {}),
              }),
            catch: () =>
              makePortabilityError(
                "invalid_archive",
                "Source environment hint failed strict validation.",
              ),
          })
        : undefined;

    const exportedAt = IsoDateTime.make(DateTime.formatIso(yield* DateTime.now));
    const includeWarmUpBundle =
      request.includeWarmUpPrompt && warmUpPreferences.sharedPrompt !== undefined;

    const payload = yield* Effect.try({
      try: () =>
        decodePayloadStrict(
          {
            version: T3_ACCOUNTS_FORMAT_VERSION,
            exportedAt,
            ...(sourceEnvironmentHint !== undefined ? { sourceEnvironmentHint } : {}),
            entries,
            ...(includeWarmUpBundle
              ? { warmUp: { sharedPrompt: warmUpPreferences.sharedPrompt } }
              : {}),
          },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      catch: () =>
        makePortabilityError("invalid_archive", "Constructed archive payload failed validation."),
    });

    const operationId =
      request.operationId ?? PortabilityOperationId.make(`export-${yield* random.uuidV4()}`);

    yield* Effect.annotateCurrentSpan({
      environmentId: options.environmentId,
      entryCount: entries.length,
      containsCredentials: entrySummaries.some((entry) => entry.includedCredential),
    });

    const encrypted = yield* archiveCodec
      .encrypt({
        payload,
        password: request.password,
        ...(options.kdfProfile !== undefined
          ? { options: { kdfProfile: options.kdfProfile } }
          : {}),
      })
      .pipe(
        Effect.mapError((err) =>
          redactPortabilityError(err, {
            redactValues: [rawPassword],
          }),
        ),
      );

    const status = yield* Effect.try({
      try: () =>
        decodeExportStatusStrict({
          operationId,
          environmentId: options.environmentId,
          formatVersion: T3_ACCOUNTS_FORMAT_VERSION,
          archiveDigest: encrypted.digest,
          exportedAt,
          byteLength: encrypted.archiveBytes.byteLength,
          entryCount: entries.length,
          entries: entrySummaries,
          containsCredentials: entrySummaries.some((entry) => entry.includedCredential),
          warnings: topLevelWarnings,
        }),
      catch: (err) =>
        new PortabilityError({
          reason: "invalid_archive",
          message: sanitizePortabilityErrorMessage(
            err instanceof Error ? err.message : "Export status failed strict validation.",
            [rawPassword],
            "Export status failed strict validation.",
          ),
          retryable: false,
        }),
    });

    return {
      envelope: encrypted.envelope,
      archiveBytes: encrypted.archiveBytes,
      status,
    } satisfies ExportPortabilityArchiveResult;
  });

  return ProviderPortabilityExportService.of({
    listEligibility,
    exportArchive,
  });
});

export const layer = Layer.effect(ProviderPortabilityExportService, make);
