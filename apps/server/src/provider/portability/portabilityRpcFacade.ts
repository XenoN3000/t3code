import { type AuthEnvironmentScope } from "@t3tools/contracts/auth";
import {
  EnvironmentId,
  PositiveInt,
  ProjectId,
  RunId,
  ThreadId,
  TurnId,
  type AuthSessionId,
} from "@t3tools/contracts/baseSchemas";
import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
  type ProviderInstanceConfig,
  type ProviderInstanceConfigMap,
  type ProviderInstanceEnvironment,
} from "@t3tools/contracts/providerInstance";
import {
  LinkedAccountGrantDecisionInput,
  LinkedAccountGrantId,
  LinkedAccountGrantRequestInput,
  LinkedAccountRevokeInput,
  LinkedAccountUnlinkInput,
  LinkedAccountUnlinkResult,
  LinkedAccountsListResult,
  LinkedExecutionLocationDisclosure,
  LinkedExecutionMode,
  LinkedLocalModelRunAuthorization,
  LinkedProviderAccountGrant,
  PORTABILITY_STRICT_PARSE_OPTIONS,
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityArchivePayload,
  PortabilityCancelReviewInput,
  PortabilityCommitInput,
  PortabilityCommitResult,
  PortabilityEligibilityListResult,
  PortabilityEntryOutcome,
  PortabilityEnvironmentHint,
  PortabilityError,
  PortabilityExportRequest,
  PortabilityExportSecretRequest,
  PortabilityExportStatusResult,
  PortabilityHandoffConfirmInput,
  PortabilityHandoffOutcome,
  PortabilityHandoffPrepareInput,
  PortabilityHandoffReview,
  PortabilityIdentityHint,
  PortabilityInspectSecretInput,
  PortabilityInspectionReview,
  PortabilityOperationId,
  PortabilityReviewId,
  PortabilitySecretPassword,
  PortabilityTransferId,
  decodePortabilityPublicStrict,
  type PortabilityArchiveEntry,
  type PortabilityErrorReason,
  type PortabilityRedactedError,
} from "@t3tools/contracts/providerPortability";
import {
  resolveDriverPortability,
  resolveMethodPortability,
  type PortabilityDriverDescriptor,
  type ProviderPortabilityValidationResult,
} from "@t3tools/provider-core/server/portability";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";

import {
  assertNoSecretsInAutomatedResult,
  authorizePortabilityOperation,
  type PortabilityCallerContext,
  type PortabilityRpcMethod,
  type PortabilityTargetAccountContext,
  type PortabilityTransportContext,
} from "../../auth/PortabilityAuthorization.ts";
import { type PortabilityKdfProfile } from "./archiveCodec.ts";
import { redactPortabilityError } from "./credentialPortability.ts";
import {
  ProviderPortabilityExportService,
  type PortabilityAccountInstanceRecord,
  type PortabilityDriverLookup,
  type PortabilityWarmUpReader,
} from "./exportService.ts";
import {
  PortabilityImportCommitService,
  type PortabilityImportCommitEntryInput,
} from "./importCommitService.ts";
import {
  PortabilityImportPlanner,
  type PlannedImportAction,
  type PortabilityImportDestinationState,
} from "./importPlanner.ts";
import {
  LinkedAccountGrantService,
  type HostAccountGrantInfo,
  type RequestGrantOptions,
  type UnlinkAccountOptions,
} from "./linkedAccountGrantService.ts";
import { LinkedHostExecutionRouter } from "./linkedHostExecutionRouter.ts";
import { LocalHostAuthService, type AuthorizeLocalHostRunInput } from "./localHostAuthService.ts";
import { PortabilityPassiveVerifier } from "./passiveVerifier.ts";
import {
  PortabilityReviewService,
  type PortabilityDestinationFreshnessSnapshot,
  type PortabilityReviewDestinationSnapshot,
} from "./reviewService.ts";
import { SingleOwnerTransfer, type ExecuteSingleOwnerTransferFn } from "./singleOwnerTransfer.ts";
import {
  PortabilityTransportGuard,
  type ConfidentialRouteTransport,
  type PortabilityRouteOperation,
  type StagedEncryptedArchiveResult,
} from "./transportSecurity.ts";
import { PortabilityWarmUpMapper, type PortabilityWarmUpStore } from "./warmUpMapper.ts";

const PORTABILITY_PROTOCOL_VERSION = 1 as const;

const PORTABILITY_METHOD_SET = new Set<string>(Object.values(PROVIDER_PORTABILITY_WS_METHODS));

const decodeEligibilityStrict = decodePortabilityPublicStrict(PortabilityEligibilityListResult);
const decodeExportStatusStrict = decodePortabilityPublicStrict(PortabilityExportStatusResult);
const decodeReviewStrict = decodePortabilityPublicStrict(PortabilityInspectionReview);
const decodeCommitResultStrict = decodePortabilityPublicStrict(PortabilityCommitResult);
const decodeHandoffReviewStrict = decodePortabilityPublicStrict(PortabilityHandoffReview);
const decodeHandoffOutcomeStrict = decodePortabilityPublicStrict(PortabilityHandoffOutcome);
const decodeLinkedAccountsListStrict = decodePortabilityPublicStrict(LinkedAccountsListResult);
const decodeLinkedGrantStrict = decodePortabilityPublicStrict(LinkedProviderAccountGrant);
const decodeLinkedGrantListStrict = decodePortabilityPublicStrict(
  Schema.Array(LinkedProviderAccountGrant),
);
const decodeUnlinkResultStrict = decodePortabilityPublicStrict(LinkedAccountUnlinkResult);
const decodeDisclosureStrict = decodePortabilityPublicStrict(LinkedExecutionLocationDisclosure);
const decodeRunAuthorizationStrict = decodePortabilityPublicStrict(
  LinkedLocalModelRunAuthorization,
);

const decodeEnvironmentId = Schema.decodeEffect(EnvironmentId);
const decodeExportBaseRequest = Schema.decodeUnknownEffect(PortabilityExportRequest);
const decodeSecretPassword = Schema.decodeUnknownEffect(PortabilitySecretPassword);
const decodeInspectInputDecoded = Schema.decodeUnknownEffect(
  Schema.toType(PortabilityInspectSecretInput),
);
const decodeCancelReviewInput = Schema.decodeUnknownEffect(PortabilityCancelReviewInput);
const decodeCommitInput = Schema.decodeUnknownEffect(PortabilityCommitInput);
const decodeHandoffPrepareInput = Schema.decodeUnknownEffect(PortabilityHandoffPrepareInput);
const decodeHandoffConfirmInput = Schema.decodeUnknownEffect(PortabilityHandoffConfirmInput);
const decodeGrantRequestInput = Schema.decodeUnknownEffect(LinkedAccountGrantRequestInput);
const decodeGrantDecisionInput = Schema.decodeUnknownEffect(LinkedAccountGrantDecisionInput);
const decodeRevokeGrantInput = Schema.decodeUnknownEffect(LinkedAccountRevokeInput);
const decodeUnlinkInput = Schema.decodeUnknownEffect(LinkedAccountUnlinkInput);

const DiscloseInputSchema = Schema.Struct({
  grantId: LinkedAccountGrantId,
  consumerEnvironmentId: Schema.optionalKey(EnvironmentId),
  selectedMode: LinkedExecutionMode,
  consumerLabel: Schema.optionalKey(Schema.String),
  projectId: Schema.optionalKey(ProjectId),
  workspacePath: Schema.optionalKey(Schema.String),
});
const decodeDiscloseInput = Schema.decodeUnknownEffect(DiscloseInputSchema);

const AuthorizeLocalRunInputSchema = Schema.Struct({
  grantId: LinkedAccountGrantId,
  consumerEnvironmentId: Schema.optionalKey(EnvironmentId),
  hostEnvironmentId: Schema.optionalKey(EnvironmentId),
  hostInstanceId: ProviderInstanceId,
  bindingGeneration: PositiveInt,
  runId: Schema.optionalKey(RunId),
  threadId: ThreadId,
  turnId: Schema.optionalKey(TurnId),
  driver: ProviderDriverKind,
  authMethodId: Schema.optionalKey(Schema.String),
  approvedModel: Schema.String,
  allowedModels: Schema.optionalKey(Schema.Array(Schema.String)),
  hostConfiguredEndpointOrigin: Schema.optionalKey(Schema.String),
  maxStreamingBytes: Schema.optionalKey(PositiveInt),
  allowArbitraryUrls: Schema.optionalKey(Schema.Boolean),
  allowHeaderForwarding: Schema.optionalKey(Schema.Boolean),
  allowOnwardDelegation: Schema.optionalKey(Schema.Boolean),
});
const decodeAuthorizeLocalRunInput = Schema.decodeUnknownEffect(AuthorizeLocalRunInputSchema);

export type PortabilityPeerProtocolVersion =
  | number
  | string
  | {
      readonly portabilityProtocolVersion?: number | undefined;
      readonly orchestrationProtocolVersion?: number | undefined;
      readonly capabilities?: ReadonlyArray<string> | undefined;
    }
  | null
  | undefined;

export type PortabilityRpcTransportContext = PortabilityTransportContext &
  ConfidentialRouteTransport;

export interface PortabilityRpcDispatchInput {
  readonly method: string;
  readonly input?: unknown;
  readonly caller: PortabilityCallerContext;
  readonly transport: PortabilityRpcTransportContext;
  readonly requireInteractiveUser?: boolean | undefined;
  readonly targetAccount?: PortabilityTargetAccountContext | undefined;
  readonly peerProtocolVersion?: PortabilityPeerProtocolVersion;
}

export interface PortabilityDisableRollbackResult {
  readonly enabled: false;
  readonly invalidatedReviewIds: ReadonlyArray<PortabilityReviewId>;
  readonly invalidatedTransferIds: ReadonlyArray<PortabilityTransferId>;
  readonly revokedGrantIds: ReadonlyArray<LinkedAccountGrantId>;
}

export interface ConsumeExportDownloadInput {
  readonly operationId: PortabilityOperationId;
  readonly sessionId: AuthSessionId;
  readonly environmentId?: EnvironmentId | undefined;
  readonly transport: PortabilityRpcTransportContext;
}

export interface PortabilityHandoffSourceContext<Config = unknown> {
  readonly driver: PortabilityDriverDescriptor<Config, never>;
  readonly config: Config;
  readonly identityHint?: PortabilityIdentityHint | undefined;
  readonly redactValues?: ReadonlyArray<string> | undefined;
}

export interface PortabilityImportDestinationBundle {
  readonly freshness: PortabilityDestinationFreshnessSnapshot;
  readonly plannerDestination: PortabilityImportDestinationState;
}

export class PortabilityRpcFacadePorts extends Context.Service<
  PortabilityRpcFacadePorts,
  {
    readonly environmentId: EnvironmentId;
    readonly initialEnabled?: boolean | undefined;
    readonly listExportAccounts: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<ReadonlyArray<PortabilityAccountInstanceRecord>, PortabilityError>;
    readonly getDrivers?: () => Effect.Effect<
      PortabilityDriverLookup | undefined,
      PortabilityError
    >;
    readonly getWarmUpReader?: () => Effect.Effect<
      PortabilityWarmUpReader | undefined,
      PortabilityError
    >;
    readonly getSourceEnvironmentHint?: () => Effect.Effect<
      PortabilityEnvironmentHint | undefined,
      PortabilityError
    >;
    readonly getKdfProfile?: () => PortabilityKdfProfile | undefined;
    readonly getReviewDestinationSnapshot: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<PortabilityReviewDestinationSnapshot, PortabilityError>;
    readonly getImportDestinationState: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<PortabilityImportDestinationBundle, PortabilityError>;
    readonly applyCommittedInstances: (
      environmentId: EnvironmentId,
      nextInstances: ProviderInstanceConfigMap,
      actions: ReadonlyArray<PlannedImportAction>,
      sessionBundlesByLocalId?: ReadonlyMap<
        string,
        NonNullable<PortabilityArchivePayload["entries"][number]["sessionBundle"]>
      >,
    ) => Effect.Effect<void, PortabilityError>;
    readonly getWarmUpStore: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<PortabilityWarmUpStore, PortabilityError>;
    readonly getHandoffSource: (
      sourceEnvironmentId: EnvironmentId,
      sourceInstanceId: ProviderInstanceId,
    ) => Effect.Effect<PortabilityHandoffSourceContext, PortabilityError>;
    readonly executeSingleOwnerTransfer: ExecuteSingleOwnerTransferFn<PortabilityError, never>;
    readonly getRequestGrantOptions?: (
      input: LinkedAccountGrantRequestInput,
    ) => Effect.Effect<RequestGrantOptions | undefined, PortabilityError>;
    readonly getHostAccountGrantInfo: (
      grantId: LinkedAccountGrantId,
      callerEnvironmentId: EnvironmentId,
    ) => Effect.Effect<HostAccountGrantInfo, PortabilityError>;
    readonly getUnlinkOptions?: (
      input: LinkedAccountUnlinkInput,
    ) => Effect.Effect<UnlinkAccountOptions | undefined, PortabilityError>;
    readonly onDisableRollback?: (reason: string) => Effect.Effect<void, PortabilityError>;
  }
>()("t3/provider/portability/portabilityRpcFacade/PortabilityRpcFacadePorts") {}

export class PortabilityRpcFacade extends Context.Service<
  PortabilityRpcFacade,
  {
    readonly dispatch: (
      request: PortabilityRpcDispatchInput,
    ) => Effect.Effect<unknown, PortabilityError>;
    readonly isEnabled: Effect.Effect<boolean>;
    readonly setEnabled: (enabled: boolean) => Effect.Effect<void>;
    readonly disableAndInvalidate: (
      reason?: string,
    ) => Effect.Effect<PortabilityDisableRollbackResult, PortabilityError>;
    readonly consumeExportDownload: (
      input: ConsumeExportDownloadInput,
    ) => Effect.Effect<StagedEncryptedArchiveResult, PortabilityError>;
    readonly supportsPortabilityProtocol: (
      peerProtocolVersion: PortabilityPeerProtocolVersion,
    ) => boolean;
  }
>()("t3/provider/portability/portabilityRpcFacade") {}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function makeError(
  reason: PortabilityErrorReason,
  message: string,
  retryable = false,
): PortabilityError {
  return new PortabilityError({ reason, message: message.slice(0, 512), retryable });
}

function isPortabilityMethod(method: string): method is PortabilityRpcMethod {
  return PORTABILITY_METHOD_SET.has(method);
}

/**
 * Checks whether a peer advertises support for the provider account portability protocol.
 * Older peers without the portability capability or protocol version are rejected cleanly.
 */
export function supportsPortabilityProtocol(
  peerProtocolVersion: PortabilityPeerProtocolVersion,
): boolean {
  if (peerProtocolVersion === undefined || peerProtocolVersion === null) {
    return false;
  }
  if (typeof peerProtocolVersion === "number") {
    return (
      Number.isInteger(peerProtocolVersion) && peerProtocolVersion >= PORTABILITY_PROTOCOL_VERSION
    );
  }
  if (typeof peerProtocolVersion === "string") {
    const trimmed = peerProtocolVersion.trim().toLowerCase();
    if (trimmed.length === 0) return false;
    const normalized = trimmed.startsWith("v") ? trimmed.slice(1) : trimmed;
    const majorMatch = /^(\d+)(?:\.\d+(?:\.\d+)?)?$/.exec(normalized);
    if (!majorMatch?.[1]) return false;
    const major = Number.parseInt(majorMatch[1], 10);
    return Number.isInteger(major) && major >= PORTABILITY_PROTOCOL_VERSION;
  }
  if (typeof peerProtocolVersion === "object") {
    if (peerProtocolVersion.portabilityProtocolVersion !== undefined) {
      return (
        Number.isInteger(peerProtocolVersion.portabilityProtocolVersion) &&
        peerProtocolVersion.portabilityProtocolVersion >= PORTABILITY_PROTOCOL_VERSION
      );
    }
    if (Array.isArray(peerProtocolVersion.capabilities)) {
      return (
        peerProtocolVersion.capabilities.includes("providerPortability") ||
        peerProtocolVersion.capabilities.includes("provider-account-portability")
      );
    }
    return false;
  }
  return false;
}

/**
 * Identifies inert linked account references or backup hints so older peers and local
 * credential runners can never mistake them for runnable local provider identities.
 */
export function isInertLinkedReferenceRecord(record: unknown): boolean {
  if (!isPlainRecord(record)) {
    return false;
  }
  if (
    record.isInertBackupReference === true ||
    record.linkedHintOnly === true ||
    record.isInertLinkedReference === true ||
    record.kind === "inert_linked_reference" ||
    record.recordType === "linked_reference"
  ) {
    return true;
  }
  if (
    typeof record.grantId === "string" &&
    typeof record.hostEnvironmentId === "string" &&
    typeof record.hostInstanceId === "string" &&
    typeof record.consumerInstanceId === "string"
  ) {
    return true;
  }
  if (
    typeof record.hostEnvironmentId === "string" &&
    typeof record.accountHint === "string" &&
    !("driver" in record && typeof record.driver === "string" && "enabled" in record)
  ) {
    return true;
  }
  if (isPlainRecord(record.reference) && isInertLinkedReferenceRecord(record.reference)) {
    return true;
  }
  if (isPlainRecord(record.config) && isInertLinkedReferenceRecord(record.config)) {
    return true;
  }
  return false;
}

/** Filters out any inert linked references from a local `ProviderInstanceConfigMap`. */
export function filterRunnableLocalProviderInstances(
  instances: ProviderInstanceConfigMap,
): ProviderInstanceConfigMap {
  const filtered: Record<string, ProviderInstanceConfig> = {};
  for (const [instanceId, config] of Object.entries(instances)) {
    if (!isInertLinkedReferenceRecord(config)) {
      filtered[instanceId] = config;
    }
  }
  return filtered as ProviderInstanceConfigMap;
}

function routeOperationForMethod(
  method: PortabilityRpcMethod,
  isSecretBearing: boolean,
): PortabilityRouteOperation {
  if (!isSecretBearing) {
    return "configuration_inspection";
  }
  switch (method) {
    case PROVIDER_PORTABILITY_WS_METHODS.exportArchive:
      return "credential_export";
    case PROVIDER_PORTABILITY_WS_METHODS.inspectArchive:
      return "encrypted_upload";
    default:
      return "password_entry";
  }
}

function extractRawPasswordRedactValues(input: unknown): Array<string> {
  if (!isPlainRecord(input) || input.password === undefined) {
    return [];
  }
  const raw = Redacted.isRedacted(input.password) ? Redacted.value(input.password) : input.password;
  return typeof raw === "string" && raw.trim().length >= 3 ? [raw] : [];
}

function collectPayloadRedactValues(payload: PortabilityArchivePayload): Array<string> {
  const values: Array<string> = [];
  for (const entry of payload.entries) {
    if (entry.credential?.kind === "reusable_secret") {
      for (const fieldValue of Object.values(entry.credential.fields)) {
        if (fieldValue.trim().length >= 3) {
          values.push(fieldValue);
        }
      }
    }
    if (entry.sessionBundle !== undefined) {
      for (const fieldValue of Object.values(entry.sessionBundle.envVars ?? {})) {
        if (fieldValue.trim().length >= 3) values.push(fieldValue);
      }
      for (const fieldValue of Object.values(entry.sessionBundle.configFields ?? {})) {
        if (fieldValue.trim().length >= 3) values.push(fieldValue);
      }
      for (const secret of entry.sessionBundle.resolvedSecrets ?? []) {
        if (secret.value.trim().length >= 3) values.push(secret.value);
      }
    }
  }
  return values;
}

function decodeSecretRequestInput(
  rawInput: unknown,
  redactValues: ReadonlyArray<string>,
): Effect.Effect<PortabilityExportSecretRequest, PortabilityError> {
  if (!isPlainRecord(rawInput)) {
    return Effect.fail(makeError("invalid_archive", "Export request is malformed."));
  }
  const { password: rawPasswordInput, ...baseFields } = rawInput;
  const passwordCandidate = Redacted.isRedacted(rawPasswordInput)
    ? Redacted.value(rawPasswordInput)
    : rawPasswordInput;
  return Effect.gen(function* () {
    const base = yield* decodeExportBaseRequest(baseFields, PORTABILITY_STRICT_PARSE_OPTIONS);
    const password = yield* decodeSecretPassword(passwordCandidate);
    return {
      ...base,
      password,
    } satisfies PortabilityExportSecretRequest;
  }).pipe(
    Effect.mapError((cause) =>
      redactPortabilityError(cause, {
        fallbackReason: "invalid_archive",
        fallbackMessage: "Export request failed validation.",
        redactValues,
      }),
    ),
  );
}

function decodeInspectInput(
  rawInput: unknown,
  redactValues: ReadonlyArray<string>,
): Effect.Effect<PortabilityInspectSecretInput, PortabilityError> {
  if (!isPlainRecord(rawInput) || typeof rawInput.archiveBytesBase64 !== "string") {
    return Effect.fail(makeError("invalid_archive", "Archive inspection input is invalid."));
  }
  const passwordCandidate = Redacted.isRedacted(rawInput.password)
    ? Redacted.value(rawInput.password)
    : rawInput.password;
  const archiveBytesBase64 = rawInput.archiveBytesBase64;
  return Effect.gen(function* () {
    const password = yield* decodeSecretPassword(passwordCandidate);
    return yield* decodeInspectInputDecoded(
      {
        archiveBytesBase64,
        password,
      },
      PORTABILITY_STRICT_PARSE_OPTIONS,
    );
  }).pipe(
    Effect.mapError((cause) =>
      redactPortabilityError(cause, {
        fallbackReason: "invalid_archive",
        fallbackMessage: "Archive inspection input is invalid.",
        redactValues,
      }),
    ),
  );
}

function resolveCommitDriver(
  destination: PortabilityImportDestinationState,
  driverKind: ProviderDriverKind,
): {
  readonly driver: PortabilityDriverDescriptor<unknown, never>;
  readonly installed: boolean;
} {
  const drivers = destination.drivers;
  const found = Array.isArray(drivers)
    ? drivers.find((entry) => entry.driver.driverKind === driverKind)
    : (
        drivers as ReadonlyMap<
          ProviderDriverKind,
          { readonly driver: unknown; readonly installed: boolean }
        >
      ).get(driverKind);
  if (found !== undefined) {
    return {
      driver: found.driver as PortabilityDriverDescriptor<unknown, never>,
      installed: found.installed,
    };
  }
  return {
    driver: {
      driverKind,
      metadata: { displayName: driverKind },
    },
    installed: false,
  };
}

function driverHasPassiveValidator(
  driver: PortabilityDriverDescriptor<unknown, never>,
  methodId: string | undefined,
): boolean {
  const resolvedDriver = resolveDriverPortability(driver);
  const trimmedMethodId = methodId?.trim();
  if (trimmedMethodId) {
    let resolvedMethod = resolveMethodPortability(driver, trimmedMethodId);
    if (
      !resolvedMethod.declared &&
      driver.driverKind === "codex" &&
      trimmedMethodId.startsWith("chatgpt-profile:")
    ) {
      const normalized = resolveMethodPortability(driver, "chatgpt");
      if (normalized.declared) {
        resolvedMethod = normalized;
      }
    }
    if (resolvedMethod.hooks.validatePassive !== undefined) {
      return true;
    }
  }
  return resolvedDriver.validatePassive !== undefined;
}

function buildTransientValidationConfig(
  baseConfig: unknown,
  archiveEntry: PortabilityArchiveEntry | undefined,
): Record<string, unknown> {
  const normalized = isPlainRecord(baseConfig) ? { ...baseConfig } : {};
  if (archiveEntry?.credential?.kind === "reusable_secret") {
    const apiKey = archiveEntry.credential.fields.apiKey;
    if (typeof apiKey === "string" && apiKey.trim().length > 0 && normalized.apiKey === undefined) {
      normalized.apiKey = apiKey;
    }
  }
  return normalized;
}

function buildTransientValidationEnvironment(
  baseEnvironment: ProviderInstanceEnvironment | undefined,
  archiveEntry: PortabilityArchiveEntry | undefined,
): ProviderInstanceEnvironment | undefined {
  if (archiveEntry?.credential?.kind !== "reusable_secret") {
    return baseEnvironment;
  }
  const merged = [...(baseEnvironment ?? [])];
  const existingNames = new Set<string>(merged.map((variable) => variable.name));
  const decodeEnvName = Schema.decodeUnknownOption(ProviderInstanceEnvironmentVariableName);
  for (const [key, value] of Object.entries(archiveEntry.credential.fields)) {
    const parsedName = decodeEnvName(key);
    if (parsedName._tag === "Some" && !existingNames.has(parsedName.value)) {
      merged.push({
        name: parsedName.value,
        value,
        sensitive: true,
      });
      existingNames.add(parsedName.value);
    }
  }
  return merged.length > 0 ? merged : undefined;
}

function outcomeToValidationResult(
  outcome: PortabilityEntryOutcome,
): ProviderPortabilityValidationResult {
  if (outcome.verificationStatus === "verified") {
    return {
      status: "valid",
      ...(outcome.reasons.length > 0 ? { reasons: [...outcome.reasons] } : {}),
    };
  }
  if (outcome.verificationStatus === "expired" || outcome.status === "expired") {
    return {
      status: "expired",
      ...(outcome.reasons.length > 0 ? { reasons: [...outcome.reasons] } : {}),
    };
  }
  return {
    status: "invalid",
    ...(outcome.reasons.length > 0 ? { reasons: [...outcome.reasons] } : {}),
  };
}

const make = Effect.gen(function* () {
  const ports = yield* PortabilityRpcFacadePorts;
  const transportGuard = yield* PortabilityTransportGuard;
  const exportService = yield* ProviderPortabilityExportService;
  const reviewService = yield* PortabilityReviewService;
  const importPlanner = yield* PortabilityImportPlanner;
  const importCommitService = yield* PortabilityImportCommitService;
  const passiveVerifier = yield* PortabilityPassiveVerifier;
  const warmUpMapper = yield* PortabilityWarmUpMapper;
  const singleOwnerTransfer = yield* SingleOwnerTransfer;
  const linkedAccountGrantService = yield* LinkedAccountGrantService;
  const linkedHostExecutionRouter = yield* LinkedHostExecutionRouter;
  const localHostAuthService = yield* LocalHostAuthService;

  const enabledRef = yield* Ref.make(ports.initialEnabled ?? true);
  const activeReviewsRef = yield* Ref.make(new Map<PortabilityReviewId, AuthSessionId>());
  const activeTransfersRef = yield* Ref.make(new Map<PortabilityTransferId, string>());
  const trackedGrantsRef = yield* Ref.make(new Set<LinkedAccountGrantId>());
  const exportDownloadsRef = yield* Ref.make(
    new Map<
      PortabilityOperationId,
      { readonly transferId: PortabilityTransferId; readonly sessionId: AuthSessionId }
    >(),
  );
  const completedCommitsRef = yield* Ref.make(
    new Map<
      PortabilityOperationId,
      {
        readonly reviewId: PortabilityReviewId;
        readonly environmentId: EnvironmentId;
        readonly result: PortabilityCommitResult;
      }
    >(),
  );

  const requireSessionId = (
    caller: PortabilityCallerContext,
  ): Effect.Effect<AuthSessionId, PortabilityError> =>
    caller.sessionId !== undefined && caller.sessionId.trim().length > 0
      ? Effect.succeed(caller.sessionId)
      : Effect.fail(
          makeError(
            "unauthorized",
            "Authenticated session identity is required for this operation.",
          ),
        );

  const requireOwnerKey = (
    caller: PortabilityCallerContext,
  ): Effect.Effect<string, PortabilityError> => {
    const candidate = caller.sessionId?.trim() || caller.subject?.trim();
    return candidate && candidate.length > 0
      ? Effect.succeed(candidate)
      : Effect.fail(
          makeError("unauthorized", "Authenticated caller binding is required for this operation."),
        );
  };

  const handleListEligibility = Effect.fnUntraced(function* (request: PortabilityRpcDispatchInput) {
    const raw = isPlainRecord(request.input) ? request.input : {};
    const environmentId =
      typeof raw.environmentId === "string"
        ? yield* decodeEnvironmentId(raw.environmentId).pipe(
            Effect.mapError(() => makeError("unauthorized", "Invalid environment identifier.")),
          )
        : (request.caller.environmentId ?? ports.environmentId);

    const rawAccounts = Array.isArray(raw.instances)
      ? (raw.instances as ReadonlyArray<PortabilityAccountInstanceRecord>)
      : yield* ports.listExportAccounts(environmentId);
    const runnableAccounts = rawAccounts.filter(
      (account) => !isInertLinkedReferenceRecord(account),
    );
    const drivers = ports.getDrivers ? yield* ports.getDrivers() : undefined;

    const eligibility = yield* exportService.listEligibility({
      environmentId,
      instances: runnableAccounts,
      ...(drivers !== undefined ? { drivers } : {}),
    });

    return decodeEligibilityStrict(eligibility);
  });

  const handleExportArchive = Effect.fnUntraced(function* (
    request: PortabilityRpcDispatchInput,
    effectiveScopes: ReadonlyArray<AuthEnvironmentScope>,
    redactValues: ReadonlyArray<string>,
  ) {
    const secretRequest = yield* decodeSecretRequestInput(request.input, redactValues);
    const environmentId = request.caller.environmentId ?? ports.environmentId;
    const rawAccounts = yield* ports.listExportAccounts(environmentId);
    const instances = rawAccounts.filter((account) => !isInertLinkedReferenceRecord(account));
    const drivers = ports.getDrivers ? yield* ports.getDrivers() : undefined;
    const warmUp = ports.getWarmUpReader ? yield* ports.getWarmUpReader() : undefined;
    const sourceEnvironmentHint = ports.getSourceEnvironmentHint
      ? yield* ports.getSourceEnvironmentHint()
      : undefined;
    const kdfProfile = ports.getKdfProfile?.();

    const exported = yield* exportService.exportArchive(secretRequest, {
      environmentId,
      instances,
      authorization: {
        decision: {
          method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
          effectiveScopes,
          requiredScopes: effectiveScopes,
          isAutomatedCaller: false,
          isSecretBearing: true,
        },
      },
      ...(drivers !== undefined ? { drivers } : {}),
      ...(warmUp !== undefined ? { warmUp } : {}),
      ...(sourceEnvironmentHint !== undefined ? { sourceEnvironmentHint } : {}),
      ...(kdfProfile !== undefined ? { kdfProfile } : {}),
    });

    if (request.caller.sessionId !== undefined && request.caller.sessionId.trim().length > 0) {
      const sessionId = request.caller.sessionId;
      const staged = yield* transportGuard.prepareEncryptedDownload({
        sessionId,
        environmentId,
        archiveBytes: exported.archiveBytes,
        transport: request.transport,
      });
      yield* Ref.update(exportDownloadsRef, (current) => {
        const next = new Map(current);
        next.set(exported.status.operationId, {
          transferId: staged.transferId,
          sessionId,
        });
        return next;
      });
    }

    return decodeExportStatusStrict(exported.status);
  });

  const handleInspectArchive = Effect.fnUntraced(function* (
    request: PortabilityRpcDispatchInput,
    redactValues: ReadonlyArray<string>,
  ) {
    const sessionId = yield* requireSessionId(request.caller);
    const secretInput = yield* decodeInspectInput(request.input, redactValues);
    const environmentId = request.caller.environmentId ?? ports.environmentId;
    const destination = yield* ports.getReviewDestinationSnapshot(environmentId);

    const review = yield* reviewService.inspectArchive({
      sessionId,
      secretInput,
      destination,
    });

    yield* Ref.update(activeReviewsRef, (current) => {
      const next = new Map(current);
      next.set(review.reviewId, sessionId);
      return next;
    });

    return decodeReviewStrict(review);
  });

  const handleCancelReview = Effect.fnUntraced(function* (request: PortabilityRpcDispatchInput) {
    const sessionId = yield* requireSessionId(request.caller);
    const input = yield* decodeCancelReviewInput(
      request.input,
      PORTABILITY_STRICT_PARSE_OPTIONS,
    ).pipe(
      Effect.mapError((cause) =>
        redactPortabilityError(cause, {
          fallbackReason: "stale_review",
          fallbackMessage: "Invalid review cancellation request.",
        }),
      ),
    );

    const cancelled = yield* reviewService.cancelReview(input.reviewId, sessionId);
    yield* Ref.update(activeReviewsRef, (current) => {
      const next = new Map(current);
      next.delete(input.reviewId);
      return next;
    });

    return decodeReviewStrict(cancelled);
  });

  const handleCommitImport = Effect.fnUntraced(function* (request: PortabilityRpcDispatchInput) {
    const sessionId = yield* requireSessionId(request.caller);
    const input = yield* decodeCommitInput(request.input, PORTABILITY_STRICT_PARSE_OPTIONS).pipe(
      Effect.mapError((cause) =>
        redactPortabilityError(cause, {
          fallbackReason: "stale_review",
          fallbackMessage: "Import commit input failed validation.",
        }),
      ),
    );

    const existingCompleted = (yield* Ref.get(completedCommitsRef)).get(input.operationId);
    if (existingCompleted !== undefined) {
      if (
        existingCompleted.reviewId !== input.reviewId ||
        existingCompleted.environmentId !== input.expectedBinding.destinationEnvironmentId
      ) {
        return yield* makeError(
          "stale_review",
          "Operation ID is already bound to a different review or environment.",
        );
      }
      return decodeCommitResultStrict({
        ...existingCompleted.result,
        replayedFromIdempotency: true,
      });
    }

    const environmentId = input.expectedBinding.destinationEnvironmentId;
    const { freshness, plannerDestination } = yield* ports.getImportDestinationState(environmentId);

    const payload = yield* reviewService.consumeReviewPayload(
      input.reviewId,
      sessionId,
      input.expectedBinding,
      freshness,
    );
    yield* Ref.update(activeReviewsRef, (current) => {
      const next = new Map(current);
      next.delete(input.reviewId);
      return next;
    });

    const payloadRedactValues = collectPayloadRedactValues(payload);
    const entriesByLocalId = new Map<string, PortabilityArchiveEntry>();
    for (const entry of payload.entries) {
      entriesByLocalId.set(entry.archiveLocalId, entry);
    }

    const planned = yield* importPlanner.planBatch({
      entries: payload.entries,
      decisions: input.decisions,
      destination: plannerDestination,
    });

    const actionsByLocalId = new Map<string, PlannedImportAction>();
    for (const action of planned.actions) {
      actionsByLocalId.set(action.archiveLocalId, action);
    }

    const inertOutcomesByLocalId = new Map<string, PortabilityEntryOutcome>();
    const commitEntries: Array<PortabilityImportCommitEntryInput> = [];

    for (const action of planned.actions) {
      const archiveEntry = entriesByLocalId.get(action.archiveLocalId);

      if (action.kind === "skip") {
        commitEntries.push({
          archiveLocalId: action.archiveLocalId,
          driver: action.driver,
          resolution: "skip",
          ...(action.targetInstanceId !== undefined
            ? { targetInstanceId: action.targetInstanceId }
            : {}),
          settings: archiveEntry?.settings ?? { enabled: true },
        });
        continue;
      }

      if (action.kind === "rejected") {
        commitEntries.push({
          archiveLocalId: action.archiveLocalId,
          driver: action.driver,
          resolution: action.resolution,
          ...(action.targetInstanceId !== undefined
            ? { targetInstanceId: action.targetInstanceId }
            : {}),
          settings: archiveEntry?.settings ?? { enabled: true },
          preRejected: {
            status: "failed",
            verificationStatus: "unverified",
            error: action.error,
            reasons: action.reasons,
            fallbackAlternatives: action.fallbackAlternatives,
          },
        });
        continue;
      }

      if (action.linkedHintOnly && archiveEntry?.linkedAccountHint !== undefined) {
        // Store inert linked references strictly outside runnable local ProviderInstanceConfigMap.
        const inertRef = yield* linkedAccountGrantService.importInertReference(
          archiveEntry.linkedAccountHint,
          action.instanceId,
          action.displayName,
          {
            consumerEnvironmentId: environmentId,
            driver: action.driver,
          },
        );
        yield* Ref.update(trackedGrantsRef, (current) => {
          const next = new Set(current);
          next.add(inertRef.grantId);
          return next;
        });

        const resolved = resolveCommitDriver(plannerDestination, action.driver);
        const passiveOutcome = yield* passiveVerifier.verifyRestoredAccount({
          archiveLocalId: action.archiveLocalId,
          driver: resolved.driver,
          instanceId: action.instanceId,
          resolution: action.resolution,
          ...(archiveEntry.authMethodId !== undefined
            ? { methodId: archiveEntry.authMethodId }
            : {}),
          displayName: action.displayName,
          config: {},
          driverInstalled: resolved.installed,
          allowDisabledConfigOnly: action.disabledConfigOnly,
          isLinkedHintOnly: true,
          redactValues: payloadRedactValues,
        });
        inertOutcomesByLocalId.set(action.archiveLocalId, passiveOutcome);
        continue;
      }

      commitEntries.push({
        archiveLocalId: action.archiveLocalId,
        driver: action.driver,
        resolution: action.resolution,
        targetInstanceId: action.instanceId,
        displayName: action.displayName,
        ...(archiveEntry?.authMethodId !== undefined
          ? { authMethodId: archiveEntry.authMethodId }
          : {}),
        settings: archiveEntry?.settings ?? { enabled: !action.disabledConfigOnly },
        ...(action.requiresCredentialApply && archiveEntry?.credential !== undefined
          ? { credential: archiveEntry.credential }
          : {}),
        allowDisabledConfigOnly: action.disabledConfigOnly,
        approvedEndpointOrigins: action.approvedEndpointOrigins,
        approvedVaultReferences: action.approvedVaultReferences,
        redactValues: payloadRedactValues,
      });
    }

    const committedBatch =
      commitEntries.length > 0
        ? yield* importCommitService.commitBatch({
            operationId: input.operationId,
            reviewId: input.reviewId,
            environmentId,
            entries: commitEntries,
            redactValues: payloadRedactValues,
            validate: Effect.fn("PortabilityRpcFacade.validatePostStage")(function* (postStage) {
              const resolved = resolveCommitDriver(plannerDestination, postStage.driver);
              if (!driverHasPassiveValidator(resolved.driver, postStage.authMethodId)) {
                return {
                  status: "valid",
                } satisfies ProviderPortabilityValidationResult;
              }
              const plannedAction = actionsByLocalId.get(postStage.archiveLocalId);
              const archiveEntry = entriesByLocalId.get(postStage.archiveLocalId);
              const hasExternalRef =
                plannedAction !== undefined &&
                (plannedAction.kind === "create" || plannedAction.kind === "replace") &&
                plannedAction.approvedVaultReferences.length > 0;
              return yield* passiveVerifier
                .verifyRestoredAccount({
                  archiveLocalId: postStage.archiveLocalId,
                  driver: resolved.driver,
                  instanceId: postStage.targetInstanceId,
                  resolution: postStage.resolution,
                  ...(postStage.authMethodId !== undefined
                    ? { methodId: postStage.authMethodId }
                    : {}),
                  ...(plannedAction !== undefined &&
                  (plannedAction.kind === "create" || plannedAction.kind === "replace")
                    ? {
                        displayName: plannedAction.displayName,
                        config: buildTransientValidationConfig(
                          plannedAction.instance.config,
                          archiveEntry,
                        ),
                        environment: buildTransientValidationEnvironment(
                          plannedAction.instance.environment,
                          archiveEntry,
                        ),
                        allowDisabledConfigOnly: plannedAction.disabledConfigOnly,
                      }
                    : { config: {} }),
                  driverInstalled: resolved.installed,
                  hasExternalSecretReference: hasExternalRef,
                  priorCredentialPreserved: postStage.resolution === "replace",
                  isExternalAccount: archiveEntry?.credentialOwner === "provider",
                  redactValues: payloadRedactValues,
                })
                .pipe(Effect.map(outcomeToValidationResult));
            }),
          })
        : {
            operationId: input.operationId,
            reviewId: input.reviewId,
            environmentId,
            replayedFromIdempotency: false,
            committedAt: DateTime.formatIso(
              DateTime.makeUnsafe(yield* Clock.currentTimeMillis),
            ) as PortabilityCommitResult["committedAt"],
            outcomes: [] as Array<PortabilityEntryOutcome>,
            errors: [] as Array<PortabilityRedactedError>,
          };

    if (committedBatch.replayedFromIdempotency) {
      const replayedStrict = decodeCommitResultStrict({
        ...committedBatch,
        replayedFromIdempotency: true,
      });
      yield* Ref.update(completedCommitsRef, (current) => {
        const next = new Map(current);
        next.set(input.operationId, {
          reviewId: input.reviewId,
          environmentId,
          result: replayedStrict,
        });
        return next;
      });
      return replayedStrict;
    }

    const committedOutcomeByLocalId = new Map<string, PortabilityEntryOutcome>();
    for (const outcome of committedBatch.outcomes) {
      committedOutcomeByLocalId.set(outcome.archiveLocalId, outcome);
    }

    const finalOutcomes: Array<PortabilityEntryOutcome> = [];
    const committedActionsToApply: Array<PlannedImportAction> = [];

    for (const action of planned.actions) {
      const inertOutcome = inertOutcomesByLocalId.get(action.archiveLocalId);
      if (inertOutcome !== undefined) {
        finalOutcomes.push(inertOutcome);
        continue;
      }

      const rawOutcome = committedOutcomeByLocalId.get(action.archiveLocalId);
      if (rawOutcome === undefined) continue;

      if (
        (action.kind === "create" || action.kind === "replace") &&
        (rawOutcome.status === "imported" ||
          rawOutcome.status === "replaced" ||
          rawOutcome.status === "disabled_config_only")
      ) {
        committedActionsToApply.push(action);

        if (!action.requiresCredentialApply && !action.disabledConfigOnly) {
          const resolved = resolveCommitDriver(plannerDestination, action.driver);
          const archiveEntry = entriesByLocalId.get(action.archiveLocalId);
          const verifiedOutcome = yield* passiveVerifier.verifyRestoredAccount({
            archiveLocalId: action.archiveLocalId,
            driver: resolved.driver,
            instanceId: action.instanceId,
            resolution: action.resolution,
            ...(archiveEntry?.authMethodId !== undefined
              ? { methodId: archiveEntry.authMethodId }
              : {}),
            displayName: action.displayName,
            config: action.instance.config ?? {},
            environment: action.instance.environment,
            driverInstalled: resolved.installed,
            allowDisabledConfigOnly: action.disabledConfigOnly,
            hasExternalSecretReference: action.approvedVaultReferences.length > 0,
            isExternalAccount: archiveEntry?.credentialOwner === "provider",
            redactValues: payloadRedactValues,
          });
          finalOutcomes.push(verifiedOutcome);
          continue;
        }

        if (action.requiresCredentialApply && !action.disabledConfigOnly) {
          const resolved = resolveCommitDriver(plannerDestination, action.driver);
          const archiveEntry = entriesByLocalId.get(action.archiveLocalId);
          if (!driverHasPassiveValidator(resolved.driver, archiveEntry?.authMethodId)) {
            finalOutcomes.push({
              ...rawOutcome,
              verificationStatus: "unverified",
            });
            continue;
          }
        }
      }

      finalOutcomes.push(rawOutcome);
    }

    if (committedActionsToApply.length > 0) {
      const nextInstances = yield* importPlanner.applyMutations(
        plannerDestination.instances,
        committedActionsToApply,
      );
      const sessionBundlesByLocalId = new Map<
        string,
        NonNullable<PortabilityArchivePayload["entries"][number]["sessionBundle"]>
      >();
      for (const entry of payload.entries) {
        if (entry.sessionBundle !== undefined) {
          sessionBundlesByLocalId.set(entry.archiveLocalId, entry.sessionBundle);
        }
      }
      yield* ports.applyCommittedInstances(
        environmentId,
        nextInstances,
        committedActionsToApply,
        sessionBundlesByLocalId.size > 0 ? sessionBundlesByLocalId : undefined,
      );
    }

    const warmUpStore = yield* ports.getWarmUpStore(environmentId);
    const warmUpSummary = yield* warmUpMapper.mapWarmUpPreferences({
      store: warmUpStore,
      archive: payload,
      decisions: input.decisions,
      outcomes: finalOutcomes,
      ...(input.warmUp !== undefined ? { options: input.warmUp } : {}),
    });

    const errors: Array<PortabilityRedactedError> = [];
    for (const outcome of finalOutcomes) {
      if (outcome.error !== undefined) {
        errors.push(outcome.error);
      }
    }

    const strictResult = decodeCommitResultStrict({
      operationId: committedBatch.operationId,
      reviewId: committedBatch.reviewId,
      environmentId: committedBatch.environmentId,
      replayedFromIdempotency: committedBatch.replayedFromIdempotency,
      committedAt: committedBatch.committedAt,
      outcomes: finalOutcomes,
      warmUpSummary,
      errors,
    });

    yield* Ref.update(completedCommitsRef, (current) => {
      const next = new Map(current);
      next.set(input.operationId, {
        reviewId: input.reviewId,
        environmentId,
        result: strictResult,
      });
      return next;
    });

    return strictResult;
  });

  const handlePrepareHandoff = Effect.fnUntraced(function* (request: PortabilityRpcDispatchInput) {
    const ownerKey = yield* requireOwnerKey(request.caller);
    const input = yield* decodeHandoffPrepareInput(
      request.input,
      PORTABILITY_STRICT_PARSE_OPTIONS,
    ).pipe(
      Effect.mapError((cause) =>
        redactPortabilityError(cause, {
          fallbackReason: "handoff_unavailable",
          fallbackMessage: "Single-owner transfer prepare input is invalid.",
        }),
      ),
    );

    const source = yield* ports.getHandoffSource(input.sourceEnvironmentId, input.sourceInstanceId);
    const review = yield* singleOwnerTransfer.prepare({
      handoff: input,
      driver: source.driver,
      config: source.config,
      ownerKey,
      ...(source.identityHint !== undefined ? { identityHint: source.identityHint } : {}),
      ...(source.redactValues !== undefined ? { redactValues: source.redactValues } : {}),
    });

    yield* Ref.update(activeTransfersRef, (current) => {
      const next = new Map(current);
      next.set(review.transferId, ownerKey);
      return next;
    });

    return decodeHandoffReviewStrict(review);
  });

  const handleConfirmHandoff = Effect.fnUntraced(function* (request: PortabilityRpcDispatchInput) {
    const ownerKey = yield* requireOwnerKey(request.caller);
    const input = yield* decodeHandoffConfirmInput(
      request.input,
      PORTABILITY_STRICT_PARSE_OPTIONS,
    ).pipe(
      Effect.mapError((cause) =>
        redactPortabilityError(cause, {
          fallbackReason: "stale_review",
          fallbackMessage: "Single-owner transfer confirmation input is invalid.",
        }),
      ),
    );

    const outcome = yield* singleOwnerTransfer.confirm(
      input,
      ownerKey,
      ports.executeSingleOwnerTransfer,
    );

    yield* Ref.update(activeTransfersRef, (current) => {
      const next = new Map(current);
      next.delete(input.transferId);
      return next;
    });

    return decodeHandoffOutcomeStrict(outcome);
  });

  const handleListLinkedAccounts = Effect.fnUntraced(function* (
    request: PortabilityRpcDispatchInput,
  ) {
    const raw = isPlainRecord(request.input) ? request.input : {};
    const environmentId =
      typeof raw.environmentId === "string"
        ? yield* decodeEnvironmentId(raw.environmentId).pipe(
            Effect.mapError(() => makeError("unauthorized", "Invalid environment identifier.")),
          )
        : (request.caller.environmentId ?? ports.environmentId);

    const listed = yield* linkedAccountGrantService.listAccounts(environmentId);
    return decodeLinkedAccountsListStrict(listed);
  });

  const handleRequestLinkedGrant = Effect.fnUntraced(function* (
    request: PortabilityRpcDispatchInput,
    effectiveScopes: ReadonlyArray<AuthEnvironmentScope>,
  ) {
    const input = yield* decodeGrantRequestInput(
      request.input,
      PORTABILITY_STRICT_PARSE_OPTIONS,
    ).pipe(
      Effect.mapError((cause) =>
        redactPortabilityError(cause, {
          fallbackReason: "unauthorized",
          fallbackMessage: "Invalid linked account grant request.",
        }),
      ),
    );

    const consumerEnvironmentId = request.caller.environmentId ?? ports.environmentId;
    const grantOptions = ports.getRequestGrantOptions
      ? yield* ports.getRequestGrantOptions(input)
      : undefined;

    const grants = yield* linkedAccountGrantService.requestGrant(
      input,
      {
        environmentId: consumerEnvironmentId,
        ...(request.caller.subject !== undefined
          ? { peerLinkSubject: request.caller.subject }
          : {}),
        ...(request.targetAccount?.isLinkedAccount === true ? { isLinkedAccount: true } : {}),
      },
      effectiveScopes,
      grantOptions,
    );

    yield* Ref.update(trackedGrantsRef, (current) => {
      const next = new Set(current);
      for (const grant of grants) {
        next.add(grant.grantId);
      }
      return next;
    });

    return decodeLinkedGrantListStrict(grants);
  });

  const handleDecideLinkedGrant = Effect.fnUntraced(function* (
    request: PortabilityRpcDispatchInput,
  ) {
    const input = yield* decodeGrantDecisionInput(
      request.input,
      PORTABILITY_STRICT_PARSE_OPTIONS,
    ).pipe(
      Effect.mapError((cause) =>
        redactPortabilityError(cause, {
          fallbackReason: "unauthorized",
          fallbackMessage: "Invalid linked account grant decision.",
        }),
      ),
    );

    const callerEnvironmentId = request.caller.environmentId ?? ports.environmentId;
    const hostInfo = yield* ports.getHostAccountGrantInfo(input.grantId, callerEnvironmentId);
    const decided = yield* linkedAccountGrantService.decideGrant(input, hostInfo);

    yield* Ref.update(trackedGrantsRef, (current) => {
      const next = new Set(current);
      next.add(decided.grantId);
      return next;
    });

    return decodeLinkedGrantStrict(decided);
  });

  const handleRevokeLinkedGrant = Effect.fnUntraced(function* (
    request: PortabilityRpcDispatchInput,
  ) {
    const input = yield* decodeRevokeGrantInput(
      request.input,
      PORTABILITY_STRICT_PARSE_OPTIONS,
    ).pipe(
      Effect.mapError((cause) =>
        redactPortabilityError(cause, {
          fallbackReason: "unauthorized",
          fallbackMessage: "Invalid grant revocation input.",
        }),
      ),
    );

    const revoked = yield* linkedAccountGrantService.revokeGrant(input);
    yield* localHostAuthService.revokeGrant(input.grantId, input.reason);
    return decodeLinkedGrantStrict(revoked);
  });

  const handleUnlinkLinkedAccount = Effect.fnUntraced(function* (
    request: PortabilityRpcDispatchInput,
  ) {
    const input = yield* decodeUnlinkInput(request.input, PORTABILITY_STRICT_PARSE_OPTIONS).pipe(
      Effect.mapError((cause) =>
        redactPortabilityError(cause, {
          fallbackReason: "unauthorized",
          fallbackMessage: "Invalid unlink input.",
        }),
      ),
    );

    const consumerEnvironmentId = request.caller.environmentId ?? ports.environmentId;
    const extraOptions = ports.getUnlinkOptions ? yield* ports.getUnlinkOptions(input) : undefined;
    const unlinked = yield* linkedAccountGrantService.unlinkAccount(input, {
      consumerEnvironmentId,
      ...extraOptions,
    });
    yield* localHostAuthService.revokeConsumer(input.grantId);
    return decodeUnlinkResultStrict(unlinked);
  });

  const handleDiscloseExecutionLocation = Effect.fnUntraced(function* (
    request: PortabilityRpcDispatchInput,
    effectiveScopes: ReadonlyArray<AuthEnvironmentScope>,
  ) {
    const input = yield* decodeDiscloseInput(request.input).pipe(
      Effect.mapError((cause) =>
        redactPortabilityError(cause, {
          fallbackReason: "unauthorized",
          fallbackMessage: "Invalid execution location disclosure input.",
        }),
      ),
    );

    const consumerEnvironmentId =
      input.consumerEnvironmentId ?? request.caller.environmentId ?? ports.environmentId;
    if (
      request.caller.environmentId !== undefined &&
      input.consumerEnvironmentId !== undefined &&
      input.consumerEnvironmentId !== request.caller.environmentId
    ) {
      return yield* makeError(
        "unauthorized",
        "Caller environment does not match the requested consumer environment.",
      );
    }

    const disclosure = yield* linkedHostExecutionRouter.discloseExecutionLocation({
      grantId: input.grantId,
      consumerEnvironmentId,
      selectedMode: input.selectedMode,
      ...(input.consumerLabel !== undefined ? { consumerLabel: input.consumerLabel } : {}),
      ...(input.projectId !== undefined ? { projectId: input.projectId } : {}),
      ...(input.workspacePath !== undefined ? { workspacePath: input.workspacePath } : {}),
      callerScopes: effectiveScopes,
    });

    return decodeDisclosureStrict(disclosure);
  });

  const handleAuthorizeLocalModelRun = Effect.fnUntraced(function* (
    request: PortabilityRpcDispatchInput,
  ) {
    const input = yield* decodeAuthorizeLocalRunInput(request.input).pipe(
      Effect.mapError((cause) =>
        redactPortabilityError(cause, {
          fallbackReason: "unauthorized",
          fallbackMessage: "Invalid local model run authorization input.",
        }),
      ),
    );

    const consumerEnvironmentId =
      input.consumerEnvironmentId ?? request.caller.environmentId ?? ports.environmentId;
    if (
      request.caller.environmentId !== undefined &&
      input.consumerEnvironmentId !== undefined &&
      input.consumerEnvironmentId !== request.caller.environmentId
    ) {
      return yield* makeError(
        "unauthorized",
        "Caller environment does not match the requested consumer environment.",
      );
    }

    const runInput: AuthorizeLocalHostRunInput = {
      grantId: input.grantId,
      consumerEnvironmentId,
      ...(input.hostEnvironmentId !== undefined
        ? { hostEnvironmentId: input.hostEnvironmentId }
        : {}),
      hostInstanceId: input.hostInstanceId,
      bindingGeneration: input.bindingGeneration,
      ...(input.runId !== undefined ? { runId: input.runId } : {}),
      threadId: input.threadId,
      ...(input.turnId !== undefined ? { turnId: input.turnId } : {}),
      driver: input.driver,
      ...(input.authMethodId !== undefined ? { authMethodId: input.authMethodId } : {}),
      approvedModel: input.approvedModel,
      ...(input.allowedModels !== undefined ? { allowedModels: input.allowedModels } : {}),
      ...(input.hostConfiguredEndpointOrigin !== undefined
        ? { hostConfiguredEndpointOrigin: input.hostConfiguredEndpointOrigin }
        : {}),
      ...(input.maxStreamingBytes !== undefined
        ? { maxStreamingBytes: input.maxStreamingBytes }
        : {}),
      ...(input.allowArbitraryUrls !== undefined
        ? { allowArbitraryUrls: input.allowArbitraryUrls }
        : {}),
      ...(input.allowHeaderForwarding !== undefined
        ? { allowHeaderForwarding: input.allowHeaderForwarding }
        : {}),
      ...(input.allowOnwardDelegation !== undefined
        ? { allowOnwardDelegation: input.allowOnwardDelegation }
        : {}),
    };

    const authorized = yield* localHostAuthService.authorizeRun(runInput);
    return decodeRunAuthorizationStrict(authorized);
  });

  const dispatch: PortabilityRpcFacade["Service"]["dispatch"] = Effect.fn(
    "PortabilityRpcFacade.dispatch",
  )(function* (request) {
    const redactValues = extractRawPasswordRedactValues(request.input);

    if (!isPortabilityMethod(request.method)) {
      return yield* makeError("unauthorized", "Unknown portability operation.");
    }

    if (
      request.peerProtocolVersion !== undefined &&
      !supportsPortabilityProtocol(request.peerProtocolVersion)
    ) {
      return yield* makeError(
        "unsupported_version",
        "Peer protocol version does not support provider account portability.",
      );
    }

    const enabled = yield* Ref.get(enabledRef);
    if (!enabled) {
      return yield* makeError("unsupported_mode", "Provider account portability is disabled.");
    }

    const decision = yield* authorizePortabilityOperation({
      method: request.method,
      input: request.input,
      caller: request.caller,
      transport: request.transport,
      ...(request.requireInteractiveUser !== undefined
        ? { requireInteractiveUser: request.requireInteractiveUser }
        : {}),
      ...(request.targetAccount !== undefined ? { targetAccount: request.targetAccount } : {}),
    }).pipe(
      Effect.mapError((err) =>
        redactPortabilityError(err, {
          fallbackReason: "unauthorized",
          fallbackMessage: "Portability operation is not authorized.",
          redactValues,
        }),
      ),
    );

    yield* transportGuard
      .assertConfidentialRoute({
        transport: request.transport,
        operation: routeOperationForMethod(decision.method, decision.isSecretBearing),
        sensitivity: decision.isSecretBearing ? "secret_bearing" : "configuration_only",
      })
      .pipe(
        Effect.mapError((err) =>
          redactPortabilityError(err, {
            fallbackReason: "insecure_transport",
            fallbackMessage: "Portability route failed confidential transport validation.",
            redactValues,
          }),
        ),
      );

    yield* Effect.annotateCurrentSpan({
      method: decision.method,
      isAutomatedCaller: decision.isAutomatedCaller,
      isSecretBearing: decision.isSecretBearing,
    });

    const runMethod = (method: PortabilityRpcMethod): Effect.Effect<unknown, PortabilityError> => {
      switch (method) {
        case PROVIDER_PORTABILITY_WS_METHODS.listEligibility:
          return handleListEligibility(request);
        case PROVIDER_PORTABILITY_WS_METHODS.exportArchive:
          return handleExportArchive(request, decision.effectiveScopes, redactValues);
        case PROVIDER_PORTABILITY_WS_METHODS.inspectArchive:
          return handleInspectArchive(request, redactValues);
        case PROVIDER_PORTABILITY_WS_METHODS.cancelReview:
          return handleCancelReview(request);
        case PROVIDER_PORTABILITY_WS_METHODS.commitImport:
          return handleCommitImport(request);
        case PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff:
          return handlePrepareHandoff(request);
        case PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff:
          return handleConfirmHandoff(request);
        case PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts:
          return handleListLinkedAccounts(request);
        case PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant:
          return handleRequestLinkedGrant(request, decision.effectiveScopes);
        case PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant:
          return handleDecideLinkedGrant(request);
        case PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant:
          return handleRevokeLinkedGrant(request);
        case PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount:
          return handleUnlinkLinkedAccount(request);
        case PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation:
          return handleDiscloseExecutionLocation(request, decision.effectiveScopes);
        case PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun:
          return handleAuthorizeLocalModelRun(request);
      }
    };

    const result = yield* runMethod(decision.method).pipe(
      Effect.mapError((err) =>
        redactPortabilityError(err, {
          fallbackReason: "storage",
          fallbackMessage: "Portability operation failed.",
          redactValues,
        }),
      ),
    );

    if (decision.isAutomatedCaller) {
      yield* assertNoSecretsInAutomatedResult(result);
    }
    return result;
  });

  const disableAndInvalidate: PortabilityRpcFacade["Service"]["disableAndInvalidate"] = Effect.fn(
    "PortabilityRpcFacade.disableAndInvalidate",
  )(function* (reason = "Provider account portability disabled by rollback.") {
    yield* Ref.set(enabledRef, false);

    const activeReviews = yield* Ref.getAndSet(activeReviewsRef, new Map());
    const invalidatedReviewIds: Array<PortabilityReviewId> = [];
    for (const [reviewId, sessionId] of activeReviews.entries()) {
      const exit = yield* Effect.exit(reviewService.cancelReview(reviewId, sessionId));
      if (exit._tag === "Success") {
        invalidatedReviewIds.push(reviewId);
      }
    }

    const activeTransfers = yield* Ref.getAndSet(activeTransfersRef, new Map());
    const invalidatedTransferIds: Array<PortabilityTransferId> = [];
    for (const [transferId, ownerKey] of activeTransfers.entries()) {
      const exit = yield* Effect.exit(singleOwnerTransfer.cancel(transferId, ownerKey));
      if (exit._tag === "Success") {
        invalidatedTransferIds.push(transferId);
      }
    }

    const hostedGrants = yield* linkedAccountGrantService
      .listHostedGrants(ports.environmentId)
      .pipe(Effect.orElseSucceed(() => []));
    const trackedGrantIds = yield* Ref.get(trackedGrantsRef);
    const candidateGrantIds = new Set<LinkedAccountGrantId>(trackedGrantIds);
    for (const grant of hostedGrants) {
      candidateGrantIds.add(grant.grantId);
    }

    const revokedGrantIds: Array<LinkedAccountGrantId> = [];
    for (const grantId of candidateGrantIds) {
      const revokeExit = yield* Effect.exit(
        linkedAccountGrantService.revokeGrant({ grantId, reason }),
      );
      yield* Effect.exit(localHostAuthService.revokeGrant(grantId, reason));
      if (revokeExit._tag === "Success") {
        revokedGrantIds.push(grantId);
      }
    }

    const listedAccounts = yield* linkedAccountGrantService
      .listAccounts(ports.environmentId)
      .pipe(Effect.orElseSucceed(() => undefined));
    for (const ref of listedAccounts?.linkedReferences ?? []) {
      yield* Effect.exit(localHostAuthService.revokeConsumer(ref.grantId));
    }

    const pendingDownloads = yield* Ref.getAndSet(exportDownloadsRef, new Map());
    for (const staged of pendingDownloads.values()) {
      yield* Effect.exit(
        transportGuard.cancelEncryptedTransfer({
          transferId: staged.transferId,
          sessionId: staged.sessionId,
          environmentId: ports.environmentId,
        }),
      );
    }

    if (ports.onDisableRollback !== undefined) {
      yield* ports.onDisableRollback(reason);
    }

    return {
      enabled: false as const,
      invalidatedReviewIds,
      invalidatedTransferIds,
      revokedGrantIds,
    };
  });

  const consumeExportDownload: PortabilityRpcFacade["Service"]["consumeExportDownload"] = Effect.fn(
    "PortabilityRpcFacade.consumeExportDownload",
  )(function* (input) {
    if (!(yield* Ref.get(enabledRef))) {
      return yield* makeError("unsupported_mode", "Provider account portability is disabled.");
    }

    const staged = (yield* Ref.get(exportDownloadsRef)).get(input.operationId);
    if (staged === undefined) {
      return yield* makeError(
        "stale_review",
        "Encrypted export download token was not found or has already been consumed.",
      );
    }

    const result = yield* transportGuard.consumeEncryptedDownload({
      transferId: staged.transferId,
      sessionId: input.sessionId,
      environmentId: input.environmentId ?? ports.environmentId,
      transport: input.transport,
    });

    yield* Ref.update(exportDownloadsRef, (current) => {
      const next = new Map(current);
      next.delete(input.operationId);
      return next;
    });

    return result;
  });

  return PortabilityRpcFacade.of({
    dispatch,
    isEnabled: Ref.get(enabledRef),
    setEnabled: Effect.fn("PortabilityRpcFacade.setEnabled")((enabled: boolean) =>
      Ref.set(enabledRef, enabled),
    ),
    disableAndInvalidate,
    consumeExportDownload,
    supportsPortabilityProtocol,
  });
});

export const layer = Layer.effect(PortabilityRpcFacade, make);
