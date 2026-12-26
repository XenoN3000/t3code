import { AuthGrantScope, type AuthEnvironmentScope } from "@t3tools/contracts/auth";
import {
  EnvironmentId,
  IsoDateTime,
  PositiveInt,
  TrimmedNonEmptyString,
} from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import { isRuntimeModeAbove, type RuntimeMode } from "@t3tools/contracts/providerPolicy";
import {
  LinkedAccountConsumerIdentity,
  LinkedAccountGrantDecisionInput,
  LinkedAccountGrantId,
  LinkedAccountGrantRequestInput,
  LinkedAccountGrantStatus,
  LinkedAccountRevokeInput,
  LinkedAccountUnlinkInput,
  LinkedAccountUnlinkResult,
  LinkedAccountsListResult,
  LinkedExecutionMode,
  LinkedProviderAccountGrant,
  LinkedProviderAccountReference,
  PortabilityError,
  PortabilityLinkedAccountHint,
  PortabilityRedactedError,
  decodePortabilityPublicStrict,
  type PortabilityErrorReason,
} from "@t3tools/contracts/providerPortability";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as SecureRandom from "effect/crypto/SecureRandom";

import {
  intersectPortabilityScopes,
  isConfidentialVerifiedTransport,
  type PortabilityTransportContext,
} from "../../auth/PortabilityAuthorization.ts";
import {
  redactPortabilityError,
  sanitizePortabilityErrorMessage,
} from "./credentialPortability.ts";

const MAX_HINT_LENGTH = 256;
const MAX_DISPLAY_NAME_LENGTH = 128;
const MAX_REASON_LENGTH = 512;
const REDACTED_PATH_MARKER = "[REDACTED_PATH]";
const UNIX_HOME_OR_SYSTEM_PATH_PATTERN =
  /(?:^|(?<=[\s"'(=]))(?:~\/|\/(?:Users|home|var|tmp|etc|opt|private|root)\/)[^\s"'),;]+/g;
const WINDOWS_PATH_PATTERN = /(?:^|(?<=[\s"'(=]))[A-Za-z]:\\[^\s"'),;]+/g;

const DEFAULT_DRIVER_KIND = ProviderDriverKind.make("unknown");
const UNLINKED_HOST_INSTANCE_ID = ProviderInstanceId.make("pending-host-instance");

const decodeGrantRequestInput = Schema.decodeUnknownEffect(LinkedAccountGrantRequestInput);
const decodeGrantDecisionInput = Schema.decodeUnknownEffect(LinkedAccountGrantDecisionInput);
const decodeRevokeInput = Schema.decodeUnknownEffect(LinkedAccountRevokeInput);
const decodeUnlinkInput = Schema.decodeUnknownEffect(LinkedAccountUnlinkInput);
const decodeLinkedHint = Schema.decodeUnknownEffect(PortabilityLinkedAccountHint);
const decodeConsumerIdentity = Schema.decodeUnknownSync(LinkedAccountConsumerIdentity);
const decodePositiveInt = Schema.decodeUnknownEffect(PositiveInt);
const decodeAuthGrantScope = Schema.decodeUnknownOption(AuthGrantScope);

const decodeGrantStrict = decodePortabilityPublicStrict(LinkedProviderAccountGrant);
const decodeReferenceStrict = decodePortabilityPublicStrict(LinkedProviderAccountReference);
const decodeUnlinkResultStrict = decodePortabilityPublicStrict(LinkedAccountUnlinkResult);
const decodeAccountsListStrict = decodePortabilityPublicStrict(LinkedAccountsListResult);
const decodeRedactedErrorStrict = decodePortabilityPublicStrict(PortabilityRedactedError);

type PositiveIntValue = typeof PositiveInt.Type;

export interface HostedGrantRecord {
  readonly grant: LinkedProviderAccountGrant;
  readonly requestedExecutionModes: ReadonlyArray<LinkedExecutionMode>;
  readonly requestedScopes: ReadonlyArray<AuthGrantScope>;
  readonly callerScopes: ReadonlyArray<AuthGrantScope>;
  readonly identityFingerprint?: string | undefined;
  readonly expiresAtMs: number | null;
}

export interface ConsumerReferenceRecord {
  readonly consumerEnvironmentId?: EnvironmentId | undefined;
  readonly reference: LinkedProviderAccountReference;
  readonly isInertBackupReference: boolean;
  readonly pendingHostRevocation: boolean;
  readonly pendingHostRevocationReason?: string | undefined;
  readonly locallyUnlinked: boolean;
  readonly identityFingerprint?: string | undefined;
}

export interface LinkedAccountGrantStore {
  readonly getHostedGrant: (
    grantId: LinkedAccountGrantId,
  ) => Effect.Effect<Option.Option<HostedGrantRecord>, PortabilityError>;
  readonly saveHostedGrant: (record: HostedGrantRecord) => Effect.Effect<void, PortabilityError>;
  readonly listHostedGrants: (
    hostEnvironmentId: EnvironmentId,
  ) => Effect.Effect<ReadonlyArray<HostedGrantRecord>, PortabilityError>;
  readonly listHostedGrantsByInstance: (
    hostInstanceId: ProviderInstanceId,
    hostEnvironmentId?: EnvironmentId | undefined,
  ) => Effect.Effect<ReadonlyArray<HostedGrantRecord>, PortabilityError>;
  readonly getHostInstanceGeneration: (
    hostInstanceId: ProviderInstanceId,
    hostEnvironmentId?: EnvironmentId | undefined,
  ) => Effect.Effect<Option.Option<PositiveIntValue>, PortabilityError>;
  readonly setHostInstanceGeneration: (
    hostInstanceId: ProviderInstanceId,
    generation: PositiveIntValue,
    hostEnvironmentId?: EnvironmentId | undefined,
  ) => Effect.Effect<void, PortabilityError>;
  readonly getConsumerReference: (
    grantId: LinkedAccountGrantId,
  ) => Effect.Effect<Option.Option<ConsumerReferenceRecord>, PortabilityError>;
  readonly saveConsumerReference: (
    record: ConsumerReferenceRecord,
  ) => Effect.Effect<void, PortabilityError>;
  readonly removeConsumerReference: (
    grantId: LinkedAccountGrantId,
  ) => Effect.Effect<void, PortabilityError>;
  readonly listConsumerReferences: (
    environmentId?: EnvironmentId | undefined,
  ) => Effect.Effect<ReadonlyArray<ConsumerReferenceRecord>, PortabilityError>;
  readonly isRevokedTombstone: (
    grantId: LinkedAccountGrantId,
  ) => Effect.Effect<boolean, PortabilityError>;
  readonly markRevokedTombstone: (
    grantId: LinkedAccountGrantId,
  ) => Effect.Effect<void, PortabilityError>;
}

export class LinkedAccountGrantStorePort extends Context.Service<
  LinkedAccountGrantStorePort,
  LinkedAccountGrantStore
>()("t3/provider/portability/linkedAccountGrantService/LinkedAccountGrantStorePort") {}

export interface InMemoryLinkedAccountGrantStoreState {
  readonly hostedGrants: Map<string, HostedGrantRecord>;
  readonly hostInstanceGenerations: Map<string, PositiveIntValue>;
  readonly consumerReferences: Map<string, ConsumerReferenceRecord>;
  readonly revokedTombstones: Set<string>;
}

export function createInMemoryLinkedAccountGrantStoreState(): InMemoryLinkedAccountGrantStoreState {
  return {
    hostedGrants: new Map(),
    hostInstanceGenerations: new Map(),
    consumerReferences: new Map(),
    revokedTombstones: new Set(),
  };
}

function generationKey(
  hostInstanceId: ProviderInstanceId,
  hostEnvironmentId?: EnvironmentId | undefined,
): string {
  return hostEnvironmentId === undefined
    ? `*:${hostInstanceId}`
    : `${hostEnvironmentId}:${hostInstanceId}`;
}

function cloneHostedRecord(record: HostedGrantRecord): HostedGrantRecord {
  return {
    ...record,
    grant: {
      ...record.grant,
      consumer: { ...record.grant.consumer },
      allowedExecutionModes: [...record.grant.allowedExecutionModes] as [
        LinkedExecutionMode,
        ...LinkedExecutionMode[],
      ],
      scopes: [...record.grant.scopes],
    },
    requestedExecutionModes: [...record.requestedExecutionModes],
    requestedScopes: [...record.requestedScopes],
    callerScopes: [...record.callerScopes],
  };
}

function cloneConsumerRecord(record: ConsumerReferenceRecord): ConsumerReferenceRecord {
  return {
    ...record,
    reference: {
      ...record.reference,
      allowedExecutionModes: [...record.reference.allowedExecutionModes],
      ...(record.reference.lastError !== undefined
        ? { lastError: { ...record.reference.lastError } }
        : {}),
    },
  };
}

export function makeInMemoryLinkedAccountGrantStore(
  state: InMemoryLinkedAccountGrantStoreState = createInMemoryLinkedAccountGrantStoreState(),
): LinkedAccountGrantStore {
  return {
    getHostedGrant: (grantId) =>
      Effect.sync(() => {
        const found = state.hostedGrants.get(grantId);
        return found === undefined ? Option.none() : Option.some(cloneHostedRecord(found));
      }),
    saveHostedGrant: (record) =>
      Effect.sync(() => {
        state.hostedGrants.set(record.grant.grantId, cloneHostedRecord(record));
      }),
    listHostedGrants: (hostEnvironmentId) =>
      Effect.sync(() => {
        const results: Array<HostedGrantRecord> = [];
        for (const record of state.hostedGrants.values()) {
          if (record.grant.hostEnvironmentId === hostEnvironmentId) {
            results.push(cloneHostedRecord(record));
          }
        }
        return results;
      }),
    listHostedGrantsByInstance: (hostInstanceId, hostEnvironmentId) =>
      Effect.sync(() => {
        const results: Array<HostedGrantRecord> = [];
        for (const record of state.hostedGrants.values()) {
          if (
            record.grant.hostInstanceId === hostInstanceId &&
            (hostEnvironmentId === undefined ||
              record.grant.hostEnvironmentId === hostEnvironmentId)
          ) {
            results.push(cloneHostedRecord(record));
          }
        }
        return results;
      }),
    getHostInstanceGeneration: (hostInstanceId, hostEnvironmentId) =>
      Effect.sync(() => {
        const scoped =
          hostEnvironmentId !== undefined
            ? state.hostInstanceGenerations.get(generationKey(hostInstanceId, hostEnvironmentId))
            : undefined;
        const wildcard = state.hostInstanceGenerations.get(generationKey(hostInstanceId));
        const resolved = scoped ?? wildcard;
        return resolved === undefined ? Option.none() : Option.some(resolved);
      }),
    setHostInstanceGeneration: (hostInstanceId, generation, hostEnvironmentId) =>
      Effect.sync(() => {
        if (hostEnvironmentId !== undefined) {
          state.hostInstanceGenerations.set(
            generationKey(hostInstanceId, hostEnvironmentId),
            generation,
          );
        }
        state.hostInstanceGenerations.set(generationKey(hostInstanceId), generation);
      }),
    getConsumerReference: (grantId) =>
      Effect.sync(() => {
        const found = state.consumerReferences.get(grantId);
        return found === undefined ? Option.none() : Option.some(cloneConsumerRecord(found));
      }),
    saveConsumerReference: (record) =>
      Effect.sync(() => {
        state.consumerReferences.set(record.reference.grantId, cloneConsumerRecord(record));
      }),
    removeConsumerReference: (grantId) =>
      Effect.sync(() => {
        state.consumerReferences.delete(grantId);
      }),
    listConsumerReferences: (environmentId) =>
      Effect.sync(() => {
        const results: Array<ConsumerReferenceRecord> = [];
        for (const record of state.consumerReferences.values()) {
          if (
            environmentId === undefined ||
            record.consumerEnvironmentId === environmentId ||
            (record.consumerEnvironmentId === undefined &&
              record.reference.hostEnvironmentId !== environmentId)
          ) {
            results.push(cloneConsumerRecord(record));
          }
        }
        return results;
      }),
    isRevokedTombstone: (grantId) => Effect.sync(() => state.revokedTombstones.has(grantId)),
    markRevokedTombstone: (grantId) =>
      Effect.sync(() => {
        state.revokedTombstones.add(grantId);
      }),
  };
}

export const inMemoryStoreLayer = Layer.sync(LinkedAccountGrantStorePort, () =>
  makeInMemoryLinkedAccountGrantStore(),
);

export interface RequestGrantConsumerInput extends LinkedAccountConsumerIdentity {
  readonly isLinkedAccount?: boolean | undefined;
}

export interface RequestGrantOptions {
  readonly hostLabel?: string | undefined;
  readonly driver?: ProviderDriverKind | undefined;
  readonly driverByInstanceId?: Readonly<Record<string, ProviderDriverKind>> | undefined;
  readonly bindingGenerationByInstanceId?: Readonly<Record<string, PositiveIntValue>> | undefined;
  readonly accountHintByInstanceId?: Readonly<Record<string, string>> | undefined;
  readonly allowOnwardDelegation?: boolean | undefined;
  readonly targetAccount?: { readonly isLinkedAccount?: boolean | undefined } | undefined;
  readonly linkedInstanceIds?:
    | ReadonlyArray<ProviderInstanceId>
    | ReadonlySet<ProviderInstanceId>
    | undefined;
}

export interface HostAccountGrantInfo {
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostLabel?: string | undefined;
  readonly hostInstanceId: ProviderInstanceId;
  readonly driver: ProviderDriverKind;
  readonly bindingGeneration: PositiveIntValue;
  readonly accountHint?: string | undefined;
  readonly identityFingerprint?: string | undefined;
  readonly supportedExecutionModes?: ReadonlyArray<LinkedExecutionMode> | undefined;
  readonly hostPolicyScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly peerScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly maxRuntimeModeCeiling?: RuntimeMode | undefined;
  readonly expectedPeerLinkSubject?: string | undefined;
  readonly isLinkedAccount?: boolean | undefined;
  readonly signedOutOrMissing?: boolean | undefined;
}

export interface VerifyGrantForUseInput {
  readonly grantId: LinkedAccountGrantId;
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostInstanceId: ProviderInstanceId;
  readonly consumer: LinkedAccountConsumerIdentity;
  readonly executionMode: LinkedExecutionMode;
  readonly requiredScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly requestedRuntimeMode?: RuntimeMode | undefined;
  readonly callerScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly hostPolicyScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly peerScopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly currentHostBindingGeneration?: PositiveIntValue | undefined;
  readonly currentHostIdentityFingerprint?: string | undefined;
  readonly hostOnline?: boolean | undefined;
  readonly allowOnwardDelegation?: boolean | undefined;
}

export interface VerifiedGrantResult {
  readonly grant: LinkedProviderAccountGrant;
  readonly effectiveScopes: ReadonlyArray<AuthGrantScope>;
  readonly maxRuntimeMode?: RuntimeMode | undefined;
}

export interface NotifyHostIdentityChangedOptions {
  readonly hostEnvironmentId?: EnvironmentId | undefined;
  readonly reason?: string | undefined;
}

export interface NotifyHostIdentityChangedResult {
  readonly updatedCount: number;
  readonly updatedGrantIds: ReadonlyArray<LinkedAccountGrantId>;
  readonly grants: ReadonlyArray<LinkedProviderAccountGrant>;
}

export interface ImportInertReferenceOptions {
  readonly consumerEnvironmentId?: EnvironmentId | undefined;
  readonly driver?: ProviderDriverKind | undefined;
  readonly grantId?: LinkedAccountGrantId | undefined;
}

export interface AdoptGrantReferenceInput {
  readonly grant: LinkedProviderAccountGrant;
  readonly consumerEnvironmentId: EnvironmentId;
  readonly consumerInstanceId: ProviderInstanceId;
  readonly displayName: string;
  readonly preferredExecutionMode?: LinkedExecutionMode | undefined;
  readonly identityFingerprint?: string | undefined;
}

export interface VerifyReferenceForUseInput {
  readonly grantId: LinkedAccountGrantId;
  readonly executionMode: LinkedExecutionMode;
  readonly consumerEnvironmentId?: EnvironmentId | undefined;
  readonly currentHostBindingGeneration?: PositiveIntValue | undefined;
}

export interface UnlinkAccountOptions {
  readonly consumerEnvironmentId?: EnvironmentId | undefined;
  readonly reason?: string | undefined;
  readonly hostReachable?: boolean | undefined;
  readonly revokeOnHost?: (grantId: LinkedAccountGrantId) => Effect.Effect<void, PortabilityError>;
}

export interface HostInstanceReconciliationState {
  readonly hostInstanceId: ProviderInstanceId;
  readonly bindingGeneration: PositiveIntValue;
  readonly identityFingerprint?: string | undefined;
  readonly signedOutOrMissing?: boolean | undefined;
  readonly accountHint?: string | undefined;
}

export interface HostReconciliationSnapshot {
  readonly hostEnvironmentId: EnvironmentId;
  readonly hostLabel?: string | undefined;
  readonly online: boolean;
  readonly routeVerified?: boolean | undefined;
  readonly hostInstances?: ReadonlyArray<HostInstanceReconciliationState> | undefined;
  readonly grants: ReadonlyArray<LinkedProviderAccountGrant>;
}

export interface ReconcileWithHostOptions {
  readonly consumerEnvironmentId?: EnvironmentId | undefined;
  readonly transport?: PortabilityTransportContext | undefined;
  readonly flushHostRevocation?: (
    grantId: LinkedAccountGrantId,
  ) => Effect.Effect<void, PortabilityError>;
}

export interface ReconcileWithHostResult {
  readonly hostEnvironmentId: EnvironmentId;
  readonly online: boolean;
  readonly references: ReadonlyArray<LinkedProviderAccountReference>;
  readonly flushedUnlinkGrantIds: ReadonlyArray<LinkedAccountGrantId>;
  readonly blockedGrantIds: ReadonlyArray<LinkedAccountGrantId>;
}

function makeError(
  reason: PortabilityErrorReason,
  message: string,
  retryable = false,
): PortabilityError {
  return new PortabilityError({
    reason,
    message: message.slice(0, MAX_REASON_LENGTH),
    retryable,
  });
}

function sanitizeText(
  raw: string | undefined,
  fallback: string,
  maxLength = MAX_REASON_LENGTH,
): string | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (trimmed.length === 0) return undefined;
  const withoutPaths = trimmed
    .replace(UNIX_HOME_OR_SYSTEM_PATH_PATTERN, REDACTED_PATH_MARKER)
    .replace(WINDOWS_PATH_PATTERN, REDACTED_PATH_MARKER);
  return sanitizePortabilityErrorMessage(withoutPaths, [], fallback).slice(0, maxLength);
}

function formatIsoFromMs(ms: number): IsoDateTime {
  return IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(ms)));
}

function parseIsoMs(iso: string): number | undefined {
  const parsed = DateTime.make(iso);
  return Option.isSome(parsed) ? DateTime.toEpochMillis(parsed.value) : undefined;
}

function filterToGrantScopes(scopes: ReadonlyArray<AuthEnvironmentScope>): Array<AuthGrantScope> {
  const seen = new Set<AuthGrantScope>();
  const valid: Array<AuthGrantScope> = [];
  for (const scope of scopes) {
    const decoded = decodeAuthGrantScope(scope);
    if (Option.isSome(decoded) && !seen.has(decoded.value)) {
      seen.add(decoded.value);
      valid.push(decoded.value);
    }
  }
  return valid;
}

function intersectGrantScopes(
  primary: ReadonlyArray<AuthEnvironmentScope>,
  second: ReadonlyArray<AuthEnvironmentScope>,
  third: ReadonlyArray<AuthEnvironmentScope>,
  fourth?: ReadonlyArray<AuthEnvironmentScope> | undefined,
): Array<AuthGrantScope> {
  return filterToGrantScopes(intersectPortabilityScopes(primary, second, third, fourth));
}

function intersectExecutionModes(
  left: ReadonlyArray<LinkedExecutionMode>,
  right: ReadonlyArray<LinkedExecutionMode>,
  ceiling?: ReadonlyArray<LinkedExecutionMode> | undefined,
): Array<LinkedExecutionMode> {
  const rightSet = new Set(right);
  const ceilingSet = ceiling === undefined ? undefined : new Set(ceiling);
  const seen = new Set<LinkedExecutionMode>();
  const modes: Array<LinkedExecutionMode> = [];
  for (const mode of left) {
    if (
      !seen.has(mode) &&
      rightSet.has(mode) &&
      (ceilingSet === undefined || ceilingSet.has(mode))
    ) {
      seen.add(mode);
      modes.push(mode);
    }
  }
  return modes;
}

function pickRestrictiveRuntimeMode(
  candidates: ReadonlyArray<RuntimeMode | undefined>,
): RuntimeMode | undefined {
  let effective: RuntimeMode | undefined;
  for (const candidate of candidates) {
    if (candidate === undefined) continue;
    if (effective === undefined || isRuntimeModeAbove(effective, candidate)) {
      effective = candidate;
    }
  }
  return effective;
}

function buildSafeRedactedError(
  code: string,
  message: string,
  retryable = false,
): Effect.Effect<PortabilityRedactedError, PortabilityError> {
  return Effect.try({
    try: () =>
      decodeRedactedErrorStrict({
        code,
        message:
          sanitizeText(message, "Linked account operation failed.") ??
          "Linked account operation failed.",
        retryable,
      }),
    catch: (cause) =>
      redactPortabilityError(cause, {
        fallbackReason: "storage",
        fallbackMessage: "Failed to build redacted linked account error.",
      }),
  });
}

function strictDecodeGrant(
  grant: LinkedProviderAccountGrant,
): Effect.Effect<LinkedProviderAccountGrant, PortabilityError> {
  return Effect.try({
    try: () => decodeGrantStrict(grant),
    catch: (cause) =>
      redactPortabilityError(cause, {
        fallbackReason: "storage",
        fallbackMessage: "Linked account grant failed strict public validation.",
      }),
  });
}

function strictDecodeReference(
  reference: LinkedProviderAccountReference,
): Effect.Effect<LinkedProviderAccountReference, PortabilityError> {
  return Effect.try({
    try: () => decodeReferenceStrict(reference),
    catch: (cause) =>
      redactPortabilityError(cause, {
        fallbackReason: "storage",
        fallbackMessage: "Linked account reference failed strict public validation.",
      }),
  });
}

function buildCleanConsumerIdentity(
  consumer: LinkedAccountConsumerIdentity,
): Effect.Effect<LinkedAccountConsumerIdentity, PortabilityError> {
  const safeLabel = sanitizeText(consumer.label, "Consumer", MAX_DISPLAY_NAME_LENGTH);
  const safeSubject = sanitizeText(consumer.peerLinkSubject, "peer-link", MAX_HINT_LENGTH);
  return Effect.try({
    try: () =>
      decodeConsumerIdentity({
        environmentId: consumer.environmentId,
        ...(safeLabel !== undefined ? { label: safeLabel } : {}),
        ...(safeSubject !== undefined ? { peerLinkSubject: safeSubject } : {}),
      }),
    catch: (cause) =>
      redactPortabilityError(cause, {
        fallbackReason: "unauthorized",
        fallbackMessage: "Invalid consumer identity.",
      }),
  });
}

function buildUpdatedReference(
  current: LinkedProviderAccountReference,
  patch: {
    readonly status: LinkedAccountGrantStatus;
    readonly allowedExecutionModes: ReadonlyArray<LinkedExecutionMode>;
    readonly hostLabel?: string | undefined;
    readonly driver?: ProviderDriverKind | undefined;
    readonly accountHint?: string | undefined;
    readonly bindingGeneration?: PositiveIntValue | undefined;
    readonly preferredExecutionMode?: LinkedExecutionMode | undefined;
    readonly lastVerifiedAt?: IsoDateTime | null | undefined;
    readonly lastError?: PortabilityRedactedError | undefined;
  },
): Effect.Effect<LinkedProviderAccountReference, PortabilityError> {
  const hostLabel = patch.hostLabel ?? current.hostLabel;
  const accountHint = patch.accountHint ?? current.accountHint;
  const lastVerifiedAt =
    patch.lastVerifiedAt !== undefined ? patch.lastVerifiedAt : current.lastVerifiedAt;
  return strictDecodeReference({
    grantId: current.grantId,
    hostEnvironmentId: current.hostEnvironmentId,
    ...(hostLabel !== undefined ? { hostLabel } : {}),
    hostInstanceId: current.hostInstanceId,
    consumerInstanceId: current.consumerInstanceId,
    driver: patch.driver ?? current.driver,
    displayName: current.displayName,
    ...(accountHint !== undefined ? { accountHint } : {}),
    bindingGeneration: patch.bindingGeneration ?? current.bindingGeneration,
    allowedExecutionModes: [...patch.allowedExecutionModes],
    ...(patch.preferredExecutionMode !== undefined
      ? { preferredExecutionMode: patch.preferredExecutionMode }
      : {}),
    status: patch.status,
    ...(lastVerifiedAt !== undefined ? { lastVerifiedAt } : {}),
    ...(patch.lastError !== undefined ? { lastError: patch.lastError } : {}),
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export class LinkedAccountGrantService extends Context.Service<
  LinkedAccountGrantService,
  {
    readonly requestGrant: (
      input: LinkedAccountGrantRequestInput,
      consumer: RequestGrantConsumerInput,
      callerScopes: ReadonlyArray<AuthEnvironmentScope>,
      options?: RequestGrantOptions | undefined,
    ) => Effect.Effect<ReadonlyArray<LinkedProviderAccountGrant>, PortabilityError>;
    readonly decideGrant: (
      decision: LinkedAccountGrantDecisionInput,
      hostAccountInfo: HostAccountGrantInfo,
    ) => Effect.Effect<LinkedProviderAccountGrant, PortabilityError>;
    readonly verifyGrantForUse: (
      params: VerifyGrantForUseInput,
    ) => Effect.Effect<VerifiedGrantResult, PortabilityError>;
    readonly notifyHostIdentityChanged: (
      hostInstanceId: ProviderInstanceId,
      newBindingGeneration: PositiveIntValue,
      options?: NotifyHostIdentityChangedOptions | undefined,
    ) => Effect.Effect<NotifyHostIdentityChangedResult, PortabilityError>;
    readonly revokeGrant: (
      input: LinkedAccountRevokeInput,
    ) => Effect.Effect<LinkedProviderAccountGrant, PortabilityError>;
    readonly listHostedGrants: (
      hostEnvironmentId: EnvironmentId,
    ) => Effect.Effect<ReadonlyArray<LinkedProviderAccountGrant>, PortabilityError>;
    readonly importInertReference: (
      hint: PortabilityLinkedAccountHint,
      consumerInstanceId: ProviderInstanceId,
      displayName: string,
      options?: ImportInertReferenceOptions | undefined,
    ) => Effect.Effect<LinkedProviderAccountReference, PortabilityError>;
    readonly adoptGrantReference: (
      input: AdoptGrantReferenceInput,
    ) => Effect.Effect<LinkedProviderAccountReference, PortabilityError>;
    readonly verifyReferenceForUse: (
      input: VerifyReferenceForUseInput,
    ) => Effect.Effect<LinkedProviderAccountReference, PortabilityError>;
    readonly unlinkAccount: (
      input: LinkedAccountUnlinkInput,
      options?: UnlinkAccountOptions | undefined,
    ) => Effect.Effect<LinkedAccountUnlinkResult, PortabilityError>;
    readonly reconcileWithHost: (
      hostEnvironmentId: EnvironmentId,
      hostSnapshot: HostReconciliationSnapshot,
      options?: ReconcileWithHostOptions | undefined,
    ) => Effect.Effect<ReconcileWithHostResult, PortabilityError>;
    readonly listAccounts: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<LinkedAccountsListResult, PortabilityError>;
  }
>()("t3/provider/portability/linkedAccountGrantService") {}

export const makeLinkedAccountGrantService = Effect.fn("LinkedAccountGrantService.make")(
  function* () {
    const store = yield* LinkedAccountGrantStorePort;
    const random = yield* SecureRandom.SecureRandom;
    const operationRef = yield* Ref.make(0);

    const expireHostedGrantIfNeeded = Effect.fnUntraced(function* (
      record: HostedGrantRecord,
      nowMs: number,
    ) {
      if (
        record.grant.status !== "active" ||
        record.expiresAtMs === null ||
        nowMs < record.expiresAtMs
      ) {
        return record;
      }
      const expiredGrant: LinkedProviderAccountGrant = {
        ...record.grant,
        status: "expired",
        scopes: [],
        statusReason: "Linked account grant expired.",
      };
      const updatedRecord: HostedGrantRecord = {
        ...record,
        grant: expiredGrant,
      };
      yield* store.saveHostedGrant(updatedRecord);
      return updatedRecord;
    });

    const requestGrant: LinkedAccountGrantService["Service"]["requestGrant"] = Effect.fn(
      "LinkedAccountGrantService.requestGrant",
    )(function* (input, consumer, callerScopes, options) {
      const rawInput: unknown = input;
      if (
        (isRecord(rawInput) && rawInput.allowOnwardDelegation === true) ||
        options?.allowOnwardDelegation === true ||
        consumer.isLinkedAccount === true ||
        options?.targetAccount?.isLinkedAccount === true
      ) {
        return yield* makeError(
          "unauthorized",
          "Onward delegation of linked accounts is not permitted.",
        );
      }

      const decodedInput = yield* decodeGrantRequestInput(input).pipe(
        Effect.mapError((cause) =>
          redactPortabilityError(cause, {
            fallbackReason: "unauthorized",
            fallbackMessage: "Invalid linked account grant request.",
          }),
        ),
      );
      const cleanConsumer = yield* buildCleanConsumerIdentity(consumer);

      const linkedSet = new Set<string>(options?.linkedInstanceIds ?? []);
      const existingRefsAtTargetHost = yield* store.listConsumerReferences(
        decodedInput.hostEnvironmentId,
      );
      for (const ref of existingRefsAtTargetHost) {
        linkedSet.add(ref.reference.consumerInstanceId);
      }

      const uniqueHostInstanceIds: Array<ProviderInstanceId> = [];
      const seenInstanceIds = new Set<ProviderInstanceId>();
      for (const instanceId of decodedInput.hostInstanceIds) {
        if (linkedSet.has(instanceId)) {
          return yield* makeError(
            "unauthorized",
            "Onward delegation of linked accounts is not permitted.",
          );
        }
        if (!seenInstanceIds.has(instanceId)) {
          seenInstanceIds.add(instanceId);
          uniqueHostInstanceIds.push(instanceId);
        }
      }

      const validCallerScopes = filterToGrantScopes(callerScopes);
      const validRequestedScopes = filterToGrantScopes(decodedInput.requestedScopes);
      const pendingScopes = intersectGrantScopes(
        validRequestedScopes,
        validCallerScopes,
        validCallerScopes,
      );
      const requestedModes = [...decodedInput.requestedExecutionModes] as [
        LinkedExecutionMode,
        ...LinkedExecutionMode[],
      ];

      const nowMs = yield* Clock.currentTimeMillis;
      const nowIso = formatIsoFromMs(nowMs);
      const safeHostLabel = sanitizeText(options?.hostLabel, "Host", MAX_DISPLAY_NAME_LENGTH);
      const createdGrants: Array<LinkedProviderAccountGrant> = [];

      for (const hostInstanceId of uniqueHostInstanceIds) {
        const sequence = yield* Ref.updateAndGet(operationRef, (n) => n + 1);
        const uuid = yield* random.uuidV4();
        const grantId = LinkedAccountGrantId.make(`grant-${sequence}-${uuid}`);

        const driver =
          options?.driverByInstanceId?.[hostInstanceId] ?? options?.driver ?? DEFAULT_DRIVER_KIND;
        const knownGen = yield* store.getHostInstanceGeneration(
          hostInstanceId,
          decodedInput.hostEnvironmentId,
        );
        const bindingGeneration =
          options?.bindingGenerationByInstanceId?.[hostInstanceId] ??
          (Option.isSome(knownGen) ? knownGen.value : PositiveInt.make(1));
        const safeHint = sanitizeText(
          options?.accountHintByInstanceId?.[hostInstanceId],
          "account",
          MAX_HINT_LENGTH,
        );

        const grant = yield* strictDecodeGrant({
          grantId,
          hostEnvironmentId: decodedInput.hostEnvironmentId,
          ...(safeHostLabel !== undefined ? { hostLabel: safeHostLabel } : {}),
          hostInstanceId,
          driver,
          ...(safeHint !== undefined ? { accountHint: safeHint } : {}),
          consumer: cleanConsumer,
          bindingGeneration,
          allowedExecutionModes: requestedModes,
          scopes: pendingScopes,
          ...(decodedInput.maxRuntimeMode !== undefined
            ? { maxRuntimeMode: decodedInput.maxRuntimeMode }
            : {}),
          status: "pending",
          allowOnwardDelegation: false,
          grantedAt: nowIso,
          expiresAt: null,
        });

        yield* store.saveHostedGrant({
          grant,
          requestedExecutionModes: requestedModes,
          requestedScopes: validRequestedScopes,
          callerScopes: validCallerScopes,
          expiresAtMs: null,
        });
        createdGrants.push(grant);
      }

      return createdGrants;
    });

    const decideGrant: LinkedAccountGrantService["Service"]["decideGrant"] = Effect.fn(
      "LinkedAccountGrantService.decideGrant",
    )(function* (decision, hostAccountInfo) {
      if (hostAccountInfo.isLinkedAccount === true) {
        return yield* makeError(
          "unauthorized",
          "Onward delegation of linked accounts is not permitted.",
        );
      }

      const decodedDecision = yield* decodeGrantDecisionInput(decision).pipe(
        Effect.mapError((cause) =>
          redactPortabilityError(cause, {
            fallbackReason: "unauthorized",
            fallbackMessage: "Invalid linked account grant decision.",
          }),
        ),
      );

      const existingOption = yield* store.getHostedGrant(decodedDecision.grantId);
      if (Option.isNone(existingOption)) {
        return yield* makeError("unauthorized", "Linked account grant was not found.");
      }
      const existing = existingOption.value;

      if (existing.grant.status === "revoked") {
        return yield* makeError("grant_revoked", "Linked account grant has already been revoked.");
      }
      if (existing.grant.status === "identity_changed") {
        return yield* makeError(
          "identity_changed",
          "Host account identity changed; request a new grant.",
        );
      }
      if (existing.grant.status !== "pending") {
        return yield* makeError("unauthorized", "Linked account grant has already been decided.");
      }

      if (
        existing.grant.hostEnvironmentId !== hostAccountInfo.hostEnvironmentId ||
        existing.grant.hostInstanceId !== hostAccountInfo.hostInstanceId
      ) {
        return yield* makeError(
          "unauthorized",
          "Grant decision does not match the target host environment or provider instance.",
        );
      }

      if (
        hostAccountInfo.expectedPeerLinkSubject !== undefined &&
        existing.grant.consumer.peerLinkSubject !== hostAccountInfo.expectedPeerLinkSubject
      ) {
        return yield* makeError(
          "unauthorized",
          "Grant consumer peer link subject does not match host verification.",
        );
      }

      const validatedGeneration = yield* decodePositiveInt(hostAccountInfo.bindingGeneration).pipe(
        Effect.mapError(() =>
          makeError("identity_changed", "Invalid host account binding generation."),
        ),
      );
      const knownGeneration = yield* store.getHostInstanceGeneration(
        hostAccountInfo.hostInstanceId,
        hostAccountInfo.hostEnvironmentId,
      );
      if (Option.isSome(knownGeneration) && validatedGeneration < knownGeneration.value) {
        return yield* makeError("identity_changed", "Host account binding generation is stale.");
      }

      const nowMs = yield* Clock.currentTimeMillis;
      const nowIso = formatIsoFromMs(nowMs);
      const safeHostLabel =
        sanitizeText(hostAccountInfo.hostLabel, "Host", MAX_DISPLAY_NAME_LENGTH) ??
        existing.grant.hostLabel;
      const safeHint =
        sanitizeText(hostAccountInfo.accountHint, "account", MAX_HINT_LENGTH) ??
        existing.grant.accountHint;
      const safeReason = sanitizeText(decodedDecision.reason, "Host decision recorded.");

      if (!decodedDecision.approved) {
        const rejectedGrant = yield* strictDecodeGrant({
          ...existing.grant,
          ...(safeHostLabel !== undefined ? { hostLabel: safeHostLabel } : {}),
          driver: hostAccountInfo.driver,
          ...(safeHint !== undefined ? { accountHint: safeHint } : {}),
          bindingGeneration: validatedGeneration,
          scopes: [],
          status: "revoked",
          allowOnwardDelegation: false,
          revokedAt: nowIso,
          statusReason: safeReason ?? "Rejected by host.",
        });

        yield* store.saveHostedGrant({
          ...existing,
          grant: rejectedGrant,
          identityFingerprint: hostAccountInfo.identityFingerprint,
        });
        yield* store.markRevokedTombstone(rejectedGrant.grantId);
        return rejectedGrant;
      }

      if (hostAccountInfo.signedOutOrMissing === true) {
        return yield* makeError("identity_changed", "Host account is signed out or unavailable.");
      }

      const intersectedModes = intersectExecutionModes(
        decodedDecision.approvedExecutionModes,
        existing.requestedExecutionModes,
        hostAccountInfo.supportedExecutionModes,
      );
      if (intersectedModes.length === 0) {
        return yield* makeError(
          "unsupported_mode",
          "At least one mutually permitted execution mode is required to approve a grant.",
        );
      }

      const hostPolicyScopes = filterToGrantScopes(
        hostAccountInfo.hostPolicyScopes ?? decodedDecision.approvedScopes,
      );
      const peerScopes = filterToGrantScopes(
        hostAccountInfo.peerScopes ?? decodedDecision.approvedScopes,
      );
      const approvedScopes = filterToGrantScopes(decodedDecision.approvedScopes);
      const callerAndRequested =
        existing.requestedScopes.length > 0
          ? intersectGrantScopes(
              existing.callerScopes,
              existing.requestedScopes,
              existing.requestedScopes,
            )
          : existing.callerScopes;
      const effectiveScopes = intersectGrantScopes(
        approvedScopes,
        hostPolicyScopes,
        peerScopes,
        callerAndRequested,
      );

      const effectiveMaxRuntimeMode = pickRestrictiveRuntimeMode([
        existing.grant.maxRuntimeMode,
        decodedDecision.maxRuntimeMode,
        hostAccountInfo.maxRuntimeModeCeiling,
      ]);

      let expiresAt: IsoDateTime | null = null;
      let expiresAtMs: number | null = null;
      if (decodedDecision.expiresAt !== undefined && decodedDecision.expiresAt !== null) {
        const parsedMs = parseIsoMs(decodedDecision.expiresAt);
        if (parsedMs === undefined) {
          return yield* makeError("unauthorized", "Invalid grant expiration timestamp.");
        }
        expiresAt = decodedDecision.expiresAt;
        expiresAtMs = parsedMs;
        if (nowMs >= parsedMs) {
          const expiredGrant = yield* strictDecodeGrant({
            ...existing.grant,
            ...(safeHostLabel !== undefined ? { hostLabel: safeHostLabel } : {}),
            driver: hostAccountInfo.driver,
            ...(safeHint !== undefined ? { accountHint: safeHint } : {}),
            bindingGeneration: validatedGeneration,
            allowedExecutionModes: intersectedModes as [
              LinkedExecutionMode,
              ...LinkedExecutionMode[],
            ],
            scopes: [],
            ...(effectiveMaxRuntimeMode !== undefined
              ? { maxRuntimeMode: effectiveMaxRuntimeMode }
              : {}),
            status: "expired",
            allowOnwardDelegation: false,
            grantedAt: nowIso,
            expiresAt,
            statusReason: "Grant expiration timestamp is already in the past.",
          });
          yield* store.saveHostedGrant({
            ...existing,
            grant: expiredGrant,
            identityFingerprint: hostAccountInfo.identityFingerprint,
            expiresAtMs,
          });
          return yield* makeError("grant_expired", "Linked account grant has expired.");
        }
      }

      const activeGrant = yield* strictDecodeGrant({
        grantId: existing.grant.grantId,
        hostEnvironmentId: existing.grant.hostEnvironmentId,
        ...(safeHostLabel !== undefined ? { hostLabel: safeHostLabel } : {}),
        hostInstanceId: existing.grant.hostInstanceId,
        driver: hostAccountInfo.driver,
        ...(safeHint !== undefined ? { accountHint: safeHint } : {}),
        consumer: existing.grant.consumer,
        bindingGeneration: validatedGeneration,
        allowedExecutionModes: intersectedModes as [LinkedExecutionMode, ...LinkedExecutionMode[]],
        scopes: effectiveScopes,
        ...(effectiveMaxRuntimeMode !== undefined
          ? { maxRuntimeMode: effectiveMaxRuntimeMode }
          : {}),
        status: "active",
        allowOnwardDelegation: false,
        grantedAt: nowIso,
        expiresAt,
        ...(safeReason !== undefined ? { statusReason: safeReason } : {}),
      });

      yield* store.setHostInstanceGeneration(
        hostAccountInfo.hostInstanceId,
        validatedGeneration,
        hostAccountInfo.hostEnvironmentId,
      );
      yield* store.saveHostedGrant({
        ...existing,
        grant: activeGrant,
        identityFingerprint: hostAccountInfo.identityFingerprint,
        expiresAtMs,
      });

      return activeGrant;
    });

    const verifyGrantForUse: LinkedAccountGrantService["Service"]["verifyGrantForUse"] = Effect.fn(
      "LinkedAccountGrantService.verifyGrantForUse",
    )(function* (params) {
      if (params.allowOnwardDelegation === true) {
        return yield* makeError(
          "unauthorized",
          "Onward delegation of linked accounts is not permitted.",
        );
      }

      const recordOption = yield* store.getHostedGrant(params.grantId);
      if (Option.isNone(recordOption)) {
        return yield* makeError("unauthorized", "Linked account grant was not found.");
      }
      const record = recordOption.value;
      const grant = record.grant;

      if (
        grant.hostEnvironmentId !== params.hostEnvironmentId ||
        grant.hostInstanceId !== params.hostInstanceId ||
        grant.consumer.environmentId !== params.consumer.environmentId
      ) {
        return yield* makeError(
          "unauthorized",
          "Consumer or host binding does not match linked account grant.",
        );
      }

      if (
        grant.consumer.peerLinkSubject !== undefined &&
        grant.consumer.peerLinkSubject !== params.consumer.peerLinkSubject
      ) {
        return yield* makeError(
          "unauthorized",
          "Consumer peer link subject does not match linked account grant.",
        );
      }

      if (grant.allowOnwardDelegation !== false) {
        return yield* makeError(
          "unauthorized",
          "Onward delegation of linked accounts is not permitted.",
        );
      }

      if (grant.status === "revoked" || grant.status === "pending_host_revocation") {
        return yield* makeError("grant_revoked", "Linked account grant has been revoked.");
      }
      if (grant.status === "identity_changed") {
        return yield* makeError(
          "identity_changed",
          "Host account identity changed; fresh host approval is required.",
        );
      }
      if (grant.status === "expired") {
        return yield* makeError("grant_expired", "Linked account grant has expired.");
      }
      if (grant.status === "host_offline") {
        return yield* makeError("host_offline", "Host environment is currently offline.", true);
      }
      if (grant.status !== "active") {
        return yield* makeError(
          "unauthorized",
          "Linked account grant has not been approved by the host.",
        );
      }

      if (params.hostOnline === false) {
        return yield* makeError("host_offline", "Host environment is currently offline.", true);
      }

      const knownGeneration = yield* store.getHostInstanceGeneration(
        grant.hostInstanceId,
        grant.hostEnvironmentId,
      );
      const generationMismatch =
        (Option.isSome(knownGeneration) && knownGeneration.value !== grant.bindingGeneration) ||
        (params.currentHostBindingGeneration !== undefined &&
          params.currentHostBindingGeneration !== grant.bindingGeneration);
      const fingerprintMismatch =
        params.currentHostIdentityFingerprint !== undefined &&
        record.identityFingerprint !== undefined &&
        params.currentHostIdentityFingerprint !== record.identityFingerprint;

      if (generationMismatch || fingerprintMismatch) {
        const invalidatedGrant = yield* strictDecodeGrant({
          ...grant,
          status: "identity_changed",
          scopes: [],
          statusReason: "Host account identity or binding generation changed.",
        });
        yield* store.saveHostedGrant({
          ...record,
          grant: invalidatedGrant,
        });
        return yield* makeError(
          "identity_changed",
          "Host account identity changed; fresh host approval is required.",
        );
      }

      const nowMs = yield* Clock.currentTimeMillis;
      const expiredRecord = yield* expireHostedGrantIfNeeded(record, nowMs);
      if (expiredRecord.grant.status === "expired") {
        return yield* makeError("grant_expired", "Linked account grant has expired.");
      }

      if (!expiredRecord.grant.allowedExecutionModes.includes(params.executionMode)) {
        return yield* makeError(
          "unsupported_mode",
          `Execution mode '${params.executionMode}' is not permitted by this grant.`,
        );
      }

      const effectiveScopes = intersectGrantScopes(
        expiredRecord.grant.scopes,
        params.hostPolicyScopes ?? expiredRecord.grant.scopes,
        params.peerScopes ?? expiredRecord.grant.scopes,
        params.callerScopes,
      );

      const effectiveScopeSet = new Set<AuthEnvironmentScope>(effectiveScopes);
      for (const required of params.requiredScopes ?? []) {
        if (!effectiveScopeSet.has(required)) {
          return yield* makeError(
            "unauthorized",
            `Grant does not authorize required scope '${required}'.`,
          );
        }
      }

      if (
        params.requestedRuntimeMode !== undefined &&
        isRuntimeModeAbove(params.requestedRuntimeMode, expiredRecord.grant.maxRuntimeMode)
      ) {
        return yield* makeError("unauthorized", "Requested runtime mode exceeds grant ceiling.");
      }

      const strictGrant = yield* strictDecodeGrant(expiredRecord.grant);
      return {
        grant: strictGrant,
        effectiveScopes,
        ...(strictGrant.maxRuntimeMode !== undefined
          ? { maxRuntimeMode: strictGrant.maxRuntimeMode }
          : {}),
      };
    });

    const notifyHostIdentityChanged: LinkedAccountGrantService["Service"]["notifyHostIdentityChanged"] =
      Effect.fn("LinkedAccountGrantService.notifyHostIdentityChanged")(
        function* (hostInstanceId, newBindingGeneration, options) {
          const validatedGeneration = yield* decodePositiveInt(newBindingGeneration).pipe(
            Effect.mapError(() =>
              makeError("identity_changed", "Invalid host account binding generation."),
            ),
          );

          yield* store.setHostInstanceGeneration(
            hostInstanceId,
            validatedGeneration,
            options?.hostEnvironmentId,
          );

          const records = yield* store.listHostedGrantsByInstance(
            hostInstanceId,
            options?.hostEnvironmentId,
          );
          const safeReason =
            sanitizeText(options?.reason, "Host account identity changed or signed out.") ??
            "Host account identity changed or signed out.";

          const updatedGrantIds: Array<LinkedAccountGrantId> = [];
          const grants: Array<LinkedProviderAccountGrant> = [];

          for (const record of records) {
            if (record.grant.status === "revoked" || record.grant.status === "expired") {
              continue;
            }
            const invalidatedGrant = yield* strictDecodeGrant({
              ...record.grant,
              status: "identity_changed",
              scopes: [],
              statusReason: safeReason,
            });
            yield* store.saveHostedGrant({
              ...record,
              grant: invalidatedGrant,
            });
            updatedGrantIds.push(invalidatedGrant.grantId);
            grants.push(invalidatedGrant);
          }

          return {
            updatedCount: updatedGrantIds.length,
            updatedGrantIds,
            grants,
          };
        },
      );

    const revokeGrant: LinkedAccountGrantService["Service"]["revokeGrant"] = Effect.fn(
      "LinkedAccountGrantService.revokeGrant",
    )(function* (input) {
      const decodedInput = yield* decodeRevokeInput(input).pipe(
        Effect.mapError((cause) =>
          redactPortabilityError(cause, {
            fallbackReason: "unauthorized",
            fallbackMessage: "Invalid grant revocation input.",
          }),
        ),
      );

      const recordOption = yield* store.getHostedGrant(decodedInput.grantId);
      if (Option.isNone(recordOption)) {
        return yield* makeError("unauthorized", "Linked account grant was not found.");
      }
      const existing = recordOption.value;
      const nowIso = formatIsoFromMs(yield* Clock.currentTimeMillis);
      const safeReason = sanitizeText(decodedInput.reason, "Linked account grant revoked by host.");

      const revokedGrant = yield* strictDecodeGrant({
        ...existing.grant,
        status: "revoked",
        scopes: [],
        revokedAt: existing.grant.revokedAt ?? nowIso,
        statusReason: safeReason ?? existing.grant.statusReason ?? "Revoked by host.",
      });

      yield* store.saveHostedGrant({
        ...existing,
        grant: revokedGrant,
      });
      yield* store.markRevokedTombstone(revokedGrant.grantId);
      return revokedGrant;
    });

    const listHostedGrants: LinkedAccountGrantService["Service"]["listHostedGrants"] = Effect.fn(
      "LinkedAccountGrantService.listHostedGrants",
    )(function* (hostEnvironmentId) {
      const nowMs = yield* Clock.currentTimeMillis;
      const records = yield* store.listHostedGrants(hostEnvironmentId);
      const grants: Array<LinkedProviderAccountGrant> = [];
      for (const record of records) {
        const refreshed = yield* expireHostedGrantIfNeeded(record, nowMs);
        grants.push(yield* strictDecodeGrant(refreshed.grant));
      }
      return grants;
    });

    const importInertReference: LinkedAccountGrantService["Service"]["importInertReference"] =
      Effect.fn("LinkedAccountGrantService.importInertReference")(
        function* (hint, consumerInstanceId, displayName, options) {
          const decodedHint = yield* decodeLinkedHint(hint).pipe(
            Effect.mapError((cause) =>
              redactPortabilityError(cause, {
                fallbackReason: "invalid_archive",
                fallbackMessage: "Invalid linked account hint.",
              }),
            ),
          );

          const safeDisplayName =
            sanitizeText(displayName, "Linked Account", MAX_DISPLAY_NAME_LENGTH) ??
            "Linked Account";
          const safeHostLabel = sanitizeText(
            decodedHint.hostLabel,
            "Host",
            MAX_DISPLAY_NAME_LENGTH,
          );
          const safeAccountHint = sanitizeText(decodedHint.accountHint, "account", MAX_HINT_LENGTH);

          const sequence = yield* Ref.updateAndGet(operationRef, (n) => n + 1);
          const uuid = yield* random.uuidV4();
          const grantId =
            options?.grantId ?? LinkedAccountGrantId.make(`inert-ref-${sequence}-${uuid}`);

          const reference = yield* strictDecodeReference({
            grantId,
            hostEnvironmentId: decodedHint.hostEnvironmentId,
            ...(safeHostLabel !== undefined ? { hostLabel: safeHostLabel } : {}),
            hostInstanceId: decodedHint.sourceInstanceId ?? UNLINKED_HOST_INSTANCE_ID,
            consumerInstanceId,
            driver: options?.driver ?? DEFAULT_DRIVER_KIND,
            displayName: safeDisplayName,
            ...(safeAccountHint !== undefined ? { accountHint: safeAccountHint } : {}),
            bindingGeneration: PositiveInt.make(1),
            allowedExecutionModes: [],
            status: "pending",
            lastVerifiedAt: null,
          });

          yield* store.saveConsumerReference({
            ...(options?.consumerEnvironmentId !== undefined
              ? { consumerEnvironmentId: options.consumerEnvironmentId }
              : {}),
            reference,
            isInertBackupReference: true,
            pendingHostRevocation: false,
            locallyUnlinked: false,
          });

          return reference;
        },
      );

    const adoptGrantReference: LinkedAccountGrantService["Service"]["adoptGrantReference"] =
      Effect.fn("LinkedAccountGrantService.adoptGrantReference")(function* (input) {
        const strictGrant = yield* strictDecodeGrant(input.grant);
        if (strictGrant.consumer.environmentId !== input.consumerEnvironmentId) {
          return yield* makeError(
            "unauthorized",
            "Grant is not issued to this consumer environment.",
          );
        }

        const isTombstoned = yield* store.isRevokedTombstone(strictGrant.grantId);
        const effectiveStatus: LinkedAccountGrantStatus = isTombstoned
          ? "revoked"
          : strictGrant.status;
        const effectiveModes =
          effectiveStatus === "active" ? [...strictGrant.allowedExecutionModes] : [];
        const preferredMode =
          input.preferredExecutionMode !== undefined &&
          effectiveModes.includes(input.preferredExecutionMode)
            ? input.preferredExecutionMode
            : effectiveModes[0];
        const safeDisplayName =
          sanitizeText(input.displayName, "Linked Account", MAX_DISPLAY_NAME_LENGTH) ??
          "Linked Account";
        const nowIso = formatIsoFromMs(yield* Clock.currentTimeMillis);

        const lastError =
          effectiveStatus === "revoked"
            ? yield* buildSafeRedactedError(
                "grant_revoked",
                strictGrant.statusReason ?? "Grant has been revoked.",
              )
            : effectiveStatus === "identity_changed"
              ? yield* buildSafeRedactedError(
                  "identity_changed",
                  "Host account identity changed; fresh host approval is required.",
                )
              : undefined;

        const reference = yield* strictDecodeReference({
          grantId: strictGrant.grantId,
          hostEnvironmentId: strictGrant.hostEnvironmentId,
          ...(strictGrant.hostLabel !== undefined ? { hostLabel: strictGrant.hostLabel } : {}),
          hostInstanceId: strictGrant.hostInstanceId,
          consumerInstanceId: input.consumerInstanceId,
          driver: strictGrant.driver,
          displayName: safeDisplayName,
          ...(strictGrant.accountHint !== undefined
            ? { accountHint: strictGrant.accountHint }
            : {}),
          bindingGeneration: strictGrant.bindingGeneration,
          allowedExecutionModes: effectiveModes,
          ...(preferredMode !== undefined ? { preferredExecutionMode: preferredMode } : {}),
          status: effectiveStatus,
          lastVerifiedAt: nowIso,
          ...(lastError !== undefined ? { lastError } : {}),
        });

        yield* store.saveConsumerReference({
          consumerEnvironmentId: input.consumerEnvironmentId,
          reference,
          isInertBackupReference: false,
          pendingHostRevocation: false,
          locallyUnlinked: effectiveStatus === "revoked",
          identityFingerprint: input.identityFingerprint,
        });

        return reference;
      });

    const verifyReferenceForUse: LinkedAccountGrantService["Service"]["verifyReferenceForUse"] =
      Effect.fn("LinkedAccountGrantService.verifyReferenceForUse")(function* (input) {
        const recordOption = yield* store.getConsumerReference(input.grantId);
        if (Option.isNone(recordOption)) {
          return yield* makeError("unauthorized", "Linked account reference was not found.");
        }
        const record = recordOption.value;

        if (
          input.consumerEnvironmentId !== undefined &&
          record.consumerEnvironmentId !== undefined &&
          record.consumerEnvironmentId !== input.consumerEnvironmentId
        ) {
          return yield* makeError(
            "unauthorized",
            "Linked account reference does not belong to this consumer environment.",
          );
        }

        const isTombstoned = yield* store.isRevokedTombstone(input.grantId);
        if (
          isTombstoned ||
          record.pendingHostRevocation ||
          record.locallyUnlinked ||
          record.reference.status === "pending_host_revocation" ||
          record.reference.status === "revoked"
        ) {
          return yield* makeError(
            "grant_revoked",
            "Linked account reference has been unlinked or revoked.",
          );
        }

        if (record.reference.status === "identity_changed") {
          return yield* makeError(
            "identity_changed",
            "Host account identity changed; fresh host approval is required.",
          );
        }
        if (record.reference.status === "expired") {
          return yield* makeError("grant_expired", "Linked account grant has expired.");
        }
        if (record.reference.status === "host_offline") {
          return yield* makeError("host_offline", "Host environment is currently offline.", true);
        }
        if (record.isInertBackupReference || record.reference.status !== "active") {
          return yield* makeError(
            "unauthorized",
            "Linked account reference requires fresh host approval.",
          );
        }

        if (
          input.currentHostBindingGeneration !== undefined &&
          input.currentHostBindingGeneration !== record.reference.bindingGeneration
        ) {
          return yield* makeError(
            "identity_changed",
            "Host account binding generation changed; fresh host approval is required.",
          );
        }

        if (!record.reference.allowedExecutionModes.includes(input.executionMode)) {
          return yield* makeError(
            "unsupported_mode",
            `Execution mode '${input.executionMode}' is not permitted for this linked reference.`,
          );
        }

        return yield* strictDecodeReference(record.reference);
      });

    const unlinkAccount: LinkedAccountGrantService["Service"]["unlinkAccount"] = Effect.fn(
      "LinkedAccountGrantService.unlinkAccount",
    )(function* (input, options) {
      const decodedInput = yield* decodeUnlinkInput(input).pipe(
        Effect.mapError((cause) =>
          redactPortabilityError(cause, {
            fallbackReason: "unauthorized",
            fallbackMessage: "Invalid unlink input.",
          }),
        ),
      );

      const refOption = yield* store.getConsumerReference(decodedInput.grantId);
      const hostedOption = yield* store.getHostedGrant(decodedInput.grantId);

      if (Option.isNone(refOption) && Option.isNone(hostedOption)) {
        return yield* makeError("unauthorized", "Linked account grant or reference was not found.");
      }

      if (
        Option.isSome(refOption) &&
        options?.consumerEnvironmentId !== undefined &&
        refOption.value.consumerEnvironmentId !== undefined &&
        refOption.value.consumerEnvironmentId !== options.consumerEnvironmentId
      ) {
        return yield* makeError(
          "unauthorized",
          "Linked account reference does not belong to this consumer environment.",
        );
      }

      if (
        Option.isNone(refOption) &&
        Option.isSome(hostedOption) &&
        options?.consumerEnvironmentId !== undefined &&
        hostedOption.value.grant.consumer.environmentId !== options.consumerEnvironmentId
      ) {
        return yield* makeError(
          "unauthorized",
          "Linked account grant does not belong to this consumer environment.",
        );
      }

      const safeReason =
        sanitizeText(options?.reason, "Unlinked by consumer.") ?? "Unlinked by consumer.";
      const nowIso = formatIsoFromMs(yield* Clock.currentTimeMillis);

      if (!decodedInput.offline) {
        if (options?.hostReachable === false) {
          return yield* makeError(
            "host_offline",
            "Host environment is offline; use offline unlink to revoke locally until reconnect.",
            true,
          );
        }

        if (options?.revokeOnHost !== undefined) {
          yield* options.revokeOnHost(decodedInput.grantId);
        }

        if (Option.isSome(hostedOption)) {
          const revokedHostGrant = yield* strictDecodeGrant({
            ...hostedOption.value.grant,
            status: "revoked",
            scopes: [],
            revokedAt: hostedOption.value.grant.revokedAt ?? nowIso,
            statusReason: safeReason,
          });
          yield* store.saveHostedGrant({
            ...hostedOption.value,
            grant: revokedHostGrant,
          });
        }

        yield* store.markRevokedTombstone(decodedInput.grantId);
        yield* store.removeConsumerReference(decodedInput.grantId);

        return yield* Effect.try({
          try: () =>
            decodeUnlinkResultStrict({
              grantId: decodedInput.grantId,
              unlinked: true,
              status: "revoked",
            }),
          catch: (cause) =>
            redactPortabilityError(cause, {
              fallbackReason: "storage",
              fallbackMessage: "Unlink result failed strict validation.",
            }),
        });
      }

      const refRecord = Option.isSome(refOption) ? refOption.value : undefined;
      const hostedRecord = Option.isSome(hostedOption) ? hostedOption.value : undefined;
      if (refRecord === undefined && hostedRecord === undefined) {
        return yield* makeError("unauthorized", "Linked account grant or reference was not found.");
      }

      const baseReference: LinkedProviderAccountReference =
        refRecord !== undefined
          ? refRecord.reference
          : yield* strictDecodeReference({
              grantId: hostedRecord!.grant.grantId,
              hostEnvironmentId: hostedRecord!.grant.hostEnvironmentId,
              ...(hostedRecord!.grant.hostLabel !== undefined
                ? { hostLabel: hostedRecord!.grant.hostLabel }
                : {}),
              hostInstanceId: hostedRecord!.grant.hostInstanceId,
              consumerInstanceId: ProviderInstanceId.make(
                `linked-${hostedRecord!.grant.hostInstanceId}`,
              ),
              driver: hostedRecord!.grant.driver,
              displayName: TrimmedNonEmptyString.make(
                hostedRecord!.grant.accountHint ?? hostedRecord!.grant.hostInstanceId,
              ),
              ...(hostedRecord!.grant.accountHint !== undefined
                ? { accountHint: hostedRecord!.grant.accountHint }
                : {}),
              bindingGeneration: hostedRecord!.grant.bindingGeneration,
              allowedExecutionModes: [],
              status: "pending_host_revocation",
              lastVerifiedAt: nowIso,
            });

      const pendingError = yield* buildSafeRedactedError(
        "grant_revoked",
        "Unlinked offline; pending host revocation confirmation.",
      );
      const pendingReference = yield* buildUpdatedReference(baseReference, {
        status: "pending_host_revocation",
        allowedExecutionModes: [],
        lastVerifiedAt: baseReference.lastVerifiedAt ?? nowIso,
        lastError: pendingError,
      });

      yield* store.saveConsumerReference({
        consumerEnvironmentId:
          refRecord !== undefined
            ? refRecord.consumerEnvironmentId
            : hostedRecord!.grant.consumer.environmentId,
        reference: pendingReference,
        isInertBackupReference: refRecord !== undefined ? refRecord.isInertBackupReference : false,
        pendingHostRevocation: true,
        pendingHostRevocationReason: safeReason,
        locallyUnlinked: true,
        identityFingerprint: refRecord !== undefined ? refRecord.identityFingerprint : undefined,
      });

      return yield* Effect.try({
        try: () =>
          decodeUnlinkResultStrict({
            grantId: decodedInput.grantId,
            unlinked: true,
            status: "pending_host_revocation",
          }),
        catch: (cause) =>
          redactPortabilityError(cause, {
            fallbackReason: "storage",
            fallbackMessage: "Unlink result failed strict validation.",
          }),
      });
    });

    const reconcileWithHost: LinkedAccountGrantService["Service"]["reconcileWithHost"] = Effect.fn(
      "LinkedAccountGrantService.reconcileWithHost",
    )(function* (hostEnvironmentId, hostSnapshot, options) {
      if (hostSnapshot.hostEnvironmentId !== hostEnvironmentId) {
        return yield* makeError(
          "unauthorized",
          "Host reconciliation snapshot does not match target host environment.",
        );
      }

      if (hostSnapshot.routeVerified === false) {
        return yield* makeError("unauthorized", "Host reconciliation requires a verified route.");
      }

      if (options?.transport !== undefined && !isConfidentialVerifiedTransport(options.transport)) {
        return yield* makeError(
          "unauthorized",
          "Host reconciliation requires a verified transport route.",
        );
      }

      const decodedSnapshotGrants = yield* Effect.forEach(hostSnapshot.grants, strictDecodeGrant);

      const allConsumerRecords = yield* store.listConsumerReferences(
        options?.consumerEnvironmentId,
      );
      const matchingRecords = allConsumerRecords.filter(
        (record) => record.reference.hostEnvironmentId === hostEnvironmentId,
      );

      const nowMs = yield* Clock.currentTimeMillis;
      const nowIso = formatIsoFromMs(nowMs);
      const safeHostLabel = sanitizeText(hostSnapshot.hostLabel, "Host", MAX_DISPLAY_NAME_LENGTH);

      const updatedReferences: Array<LinkedProviderAccountReference> = [];
      const flushedUnlinkGrantIds: Array<LinkedAccountGrantId> = [];
      const blockedGrantIds: Array<LinkedAccountGrantId> = [];

      if (!hostSnapshot.online) {
        for (const record of matchingRecords) {
          const current = record.reference;
          if (
            current.status === "revoked" ||
            current.status === "identity_changed" ||
            current.status === "pending_host_revocation" ||
            record.pendingHostRevocation ||
            record.isInertBackupReference
          ) {
            updatedReferences.push(yield* strictDecodeReference(current));
            blockedGrantIds.push(current.grantId);
            continue;
          }

          const offlineError = yield* buildSafeRedactedError(
            "host_offline",
            "Host environment is offline.",
            true,
          );
          const offlineRef = yield* buildUpdatedReference(current, {
            hostLabel: safeHostLabel,
            status: "host_offline",
            allowedExecutionModes: [],
            lastVerifiedAt: current.lastVerifiedAt ?? null,
            lastError: offlineError,
          });
          yield* store.saveConsumerReference({
            ...record,
            reference: offlineRef,
          });
          updatedReferences.push(offlineRef);
          blockedGrantIds.push(offlineRef.grantId);
        }

        return {
          hostEnvironmentId,
          online: false,
          references: updatedReferences,
          flushedUnlinkGrantIds,
          blockedGrantIds,
        };
      }

      const hostGrantById = new Map<LinkedAccountGrantId, LinkedProviderAccountGrant>();
      for (const hostGrant of decodedSnapshotGrants) {
        if (hostGrant.hostEnvironmentId === hostEnvironmentId) {
          hostGrantById.set(hostGrant.grantId, hostGrant);
        }
      }

      const hostInstanceById = new Map<ProviderInstanceId, HostInstanceReconciliationState>();
      for (const instance of hostSnapshot.hostInstances ?? []) {
        hostInstanceById.set(instance.hostInstanceId, instance);
      }

      for (const record of matchingRecords) {
        const current = record.reference;

        if (record.pendingHostRevocation || current.status === "pending_host_revocation") {
          if (options?.flushHostRevocation !== undefined) {
            yield* options.flushHostRevocation(current.grantId);
          }
          const hostedOption = yield* store.getHostedGrant(current.grantId);
          if (Option.isSome(hostedOption)) {
            const revokedGrant = yield* strictDecodeGrant({
              ...hostedOption.value.grant,
              status: "revoked",
              scopes: [],
              revokedAt: hostedOption.value.grant.revokedAt ?? nowIso,
              statusReason: record.pendingHostRevocationReason ?? "Unlinked by consumer offline.",
            });
            yield* store.saveHostedGrant({
              ...hostedOption.value,
              grant: revokedGrant,
            });
          }
          yield* store.markRevokedTombstone(current.grantId);
          yield* store.removeConsumerReference(current.grantId);
          flushedUnlinkGrantIds.push(current.grantId);
          blockedGrantIds.push(current.grantId);
          continue;
        }

        if (record.isInertBackupReference) {
          const inertRef = yield* buildUpdatedReference(current, {
            status: "pending",
            allowedExecutionModes: [],
          });
          yield* store.saveConsumerReference({
            ...record,
            reference: inertRef,
          });
          updatedReferences.push(inertRef);
          blockedGrantIds.push(inertRef.grantId);
          continue;
        }

        const isTombstoned = yield* store.isRevokedTombstone(current.grantId);
        if (isTombstoned || current.status === "revoked") {
          yield* store.markRevokedTombstone(current.grantId);
          const revokedError =
            current.lastError ??
            (yield* buildSafeRedactedError(
              "grant_revoked",
              "Linked account grant remains revoked.",
            ));
          const stayedRevoked = yield* buildUpdatedReference(current, {
            hostLabel: safeHostLabel,
            status: "revoked",
            allowedExecutionModes: [],
            lastVerifiedAt: nowIso,
            lastError: revokedError,
          });
          yield* store.saveConsumerReference({
            ...record,
            reference: stayedRevoked,
            locallyUnlinked: true,
          });
          updatedReferences.push(stayedRevoked);
          blockedGrantIds.push(stayedRevoked.grantId);
          continue;
        }

        if (current.status === "identity_changed") {
          const stayedChanged = yield* buildUpdatedReference(current, {
            status: "identity_changed",
            allowedExecutionModes: [],
            lastVerifiedAt: nowIso,
            ...(current.lastError !== undefined ? { lastError: current.lastError } : {}),
          });
          yield* store.saveConsumerReference({
            ...record,
            reference: stayedChanged,
          });
          updatedReferences.push(stayedChanged);
          blockedGrantIds.push(stayedChanged.grantId);
          continue;
        }

        const hostGrant = hostGrantById.get(current.grantId);
        const hostInstance = hostInstanceById.get(current.hostInstanceId);

        if (hostGrant === undefined) {
          if (current.status === "pending") {
            updatedReferences.push(yield* strictDecodeReference(current));
            blockedGrantIds.push(current.grantId);
            continue;
          }
          yield* store.markRevokedTombstone(current.grantId);
          const missingError = yield* buildSafeRedactedError(
            "grant_revoked",
            "Linked account grant is no longer present on the host.",
          );
          const revokedRef = yield* buildUpdatedReference(current, {
            hostLabel: safeHostLabel,
            status: "revoked",
            allowedExecutionModes: [],
            lastVerifiedAt: nowIso,
            lastError: missingError,
          });
          yield* store.saveConsumerReference({
            ...record,
            reference: revokedRef,
            locallyUnlinked: true,
          });
          updatedReferences.push(revokedRef);
          blockedGrantIds.push(revokedRef.grantId);
          continue;
        }

        if (hostGrant.status === "revoked") {
          yield* store.markRevokedTombstone(current.grantId);
          const revokedError = yield* buildSafeRedactedError(
            "grant_revoked",
            hostGrant.statusReason ?? "Linked account grant was revoked on the host.",
          );
          const revokedRef = yield* buildUpdatedReference(current, {
            hostLabel: safeHostLabel,
            driver: hostGrant.driver,
            status: "revoked",
            allowedExecutionModes: [],
            lastVerifiedAt: nowIso,
            lastError: revokedError,
          });
          yield* store.saveConsumerReference({
            ...record,
            reference: revokedRef,
            locallyUnlinked: true,
          });
          updatedReferences.push(revokedRef);
          blockedGrantIds.push(revokedRef.grantId);
          continue;
        }

        const identityMismatched =
          hostGrant.status === "identity_changed" ||
          hostGrant.bindingGeneration !== current.bindingGeneration ||
          (hostInstance !== undefined &&
            (hostInstance.signedOutOrMissing === true ||
              hostInstance.bindingGeneration !== current.bindingGeneration ||
              (hostInstance.identityFingerprint !== undefined &&
                record.identityFingerprint !== undefined &&
                hostInstance.identityFingerprint !== record.identityFingerprint) ||
              (hostInstance.accountHint !== undefined &&
                current.accountHint !== undefined &&
                hostInstance.accountHint !== current.accountHint))) ||
          (hostGrant.accountHint !== undefined &&
            current.accountHint !== undefined &&
            hostGrant.accountHint !== current.accountHint);

        if (identityMismatched) {
          const identityError = yield* buildSafeRedactedError(
            "identity_changed",
            "Host account identity or generation changed; fresh host approval is required.",
          );
          const changedRef = yield* buildUpdatedReference(current, {
            hostLabel: safeHostLabel,
            driver: hostGrant.driver,
            status: "identity_changed",
            allowedExecutionModes: [],
            lastVerifiedAt: nowIso,
            lastError: identityError,
          });
          yield* store.saveConsumerReference({
            ...record,
            reference: changedRef,
          });
          updatedReferences.push(changedRef);
          blockedGrantIds.push(changedRef.grantId);
          continue;
        }

        const hostExpiresMs =
          hostGrant.expiresAt !== null ? parseIsoMs(hostGrant.expiresAt) : undefined;
        if (
          hostGrant.status === "expired" ||
          (hostExpiresMs !== undefined && nowMs >= hostExpiresMs)
        ) {
          const expiredError = yield* buildSafeRedactedError(
            "grant_expired",
            "Linked account grant has expired.",
          );
          const expiredRef = yield* buildUpdatedReference(current, {
            hostLabel: safeHostLabel,
            driver: hostGrant.driver,
            status: "expired",
            allowedExecutionModes: [],
            lastVerifiedAt: nowIso,
            lastError: expiredError,
          });
          yield* store.saveConsumerReference({
            ...record,
            reference: expiredRef,
          });
          updatedReferences.push(expiredRef);
          blockedGrantIds.push(expiredRef.grantId);
          continue;
        }

        if (hostGrant.status === "active") {
          const preferredMode =
            current.preferredExecutionMode !== undefined &&
            hostGrant.allowedExecutionModes.includes(current.preferredExecutionMode)
              ? current.preferredExecutionMode
              : hostGrant.allowedExecutionModes[0];
          const activeRef = yield* buildUpdatedReference(current, {
            hostLabel: safeHostLabel ?? hostGrant.hostLabel,
            driver: hostGrant.driver,
            accountHint: hostGrant.accountHint,
            bindingGeneration: hostGrant.bindingGeneration,
            allowedExecutionModes: hostGrant.allowedExecutionModes,
            preferredExecutionMode: preferredMode,
            status: "active",
            lastVerifiedAt: nowIso,
          });
          yield* store.saveConsumerReference({
            ...record,
            reference: activeRef,
          });
          updatedReferences.push(activeRef);
          continue;
        }

        const fallbackRef = yield* buildUpdatedReference(current, {
          hostLabel: safeHostLabel,
          driver: hostGrant.driver,
          status: hostGrant.status,
          allowedExecutionModes: [],
          lastVerifiedAt: nowIso,
        });
        yield* store.saveConsumerReference({
          ...record,
          reference: fallbackRef,
        });
        updatedReferences.push(fallbackRef);
        blockedGrantIds.push(fallbackRef.grantId);
      }

      return {
        hostEnvironmentId,
        online: true,
        references: updatedReferences,
        flushedUnlinkGrantIds,
        blockedGrantIds,
      };
    });

    const listAccounts: LinkedAccountGrantService["Service"]["listAccounts"] = Effect.fn(
      "LinkedAccountGrantService.listAccounts",
    )(function* (environmentId) {
      const hostedGrants = yield* listHostedGrants(environmentId);
      const consumerRecords = yield* store.listConsumerReferences(environmentId);
      const linkedReferences = yield* Effect.forEach(consumerRecords, (record) =>
        strictDecodeReference(record.reference),
      );

      return yield* Effect.try({
        try: () =>
          decodeAccountsListStrict({
            environmentId,
            hostedGrants,
            linkedReferences,
          }),
        catch: (cause) =>
          redactPortabilityError(cause, {
            fallbackReason: "storage",
            fallbackMessage: "Linked accounts list failed strict public validation.",
          }),
      });
    });

    return LinkedAccountGrantService.of({
      requestGrant,
      decideGrant,
      verifyGrantForUse,
      notifyHostIdentityChanged,
      revokeGrant,
      listHostedGrants,
      importInertReference,
      adoptGrantReference,
      verifyReferenceForUse,
      unlinkAccount,
      reconcileWithHost,
      listAccounts,
    });
  },
);

export const layer = Layer.effect(LinkedAccountGrantService, makeLinkedAccountGrantService());

export const inMemoryLayer = layer.pipe(Layer.provide(inMemoryStoreLayer));
