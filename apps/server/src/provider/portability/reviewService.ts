import {
  IsoDateTime,
  NonNegativeInt,
  type AuthSessionId,
  type EnvironmentId,
} from "@t3tools/contracts/baseSchemas";
import type { ProviderDriverKind } from "@t3tools/contracts/providerInstance";
import { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PORTABILITY_STRICT_PARSE_OPTIONS,
  PortabilityDuplicateResolution,
  PortabilityEndpointReviewItem,
  PortabilityEntryCompatibilityStatus,
  PortabilityError,
  PortabilityFallbackAlternative,
  PortabilityInspectSecretInput,
  PortabilityInspectionReview,
  PortabilityReasonDetail,
  PortabilityReviewBinding,
  PortabilityReviewEntry,
  PortabilityReviewId,
  PortabilityReviewStatus,
  PortabilityVaultReviewItem,
  PortabilityWarmUpReviewSummary,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  T3_ACCOUNTS_MAX_PASSWORD_LENGTH,
  decodePortabilityPublicStrict,
  type PortabilityArchiveEntry,
  type PortabilityArchivePayload,
  type PortabilityConflictStatus,
  type PortabilityDisposition,
  type PortabilityErrorReason,
  type PortabilityIdentityHint,
} from "@t3tools/contracts/providerPortability";
import type { SecretProviderId } from "@t3tools/contracts/secretReference";
import { WARM_UP_DEFAULT_PROMPT } from "@t3tools/contracts/warmUp";
import {
  resolveDriverPortability,
  resolveMethodPortability,
  type PortabilityDriverDescriptor,
  type ResolvedProviderPortabilityMethod,
} from "@t3tools/provider-core/server/portability";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";

import { PortabilityArchiveCodec } from "./archiveCodec.ts";
import { redactPortabilityError } from "./credentialPortability.ts";

const DEFAULT_REVIEW_TTL = Duration.minutes(15);
const DEFAULT_MAX_ACTIVE_REVIEWS = 32;
const MAX_ARCHIVE_BASE64_CHARS = Math.ceil(T3_ACCOUNTS_MAX_ARCHIVE_BYTES / 3) * 4 + 64;
const BASE64_OR_URL_PATTERN = /^[A-Za-z0-9+/_-]+={0,2}$/;

const decodeInspectSecretInput = Schema.decodeUnknownEffect(
  Schema.toType(PortabilityInspectSecretInput),
);
const decodeBindingStrict = decodePortabilityPublicStrict(PortabilityReviewBinding);
const decodeReviewStrict = decodePortabilityPublicStrict(PortabilityInspectionReview);
const decodeNonNegativeInt = Schema.decodeUnknownSync(NonNegativeInt);
const decodeInstanceId = Schema.decodeUnknownSync(ProviderInstanceId);

export type PortabilityEnvironmentOs = "darwin" | "linux" | "windows" | "unknown";

export interface PortabilityReviewDestinationInstance {
  readonly instanceId: ProviderInstanceId;
  readonly driver: ProviderDriverKind;
  readonly displayName?: string | undefined;
  readonly authMethodId?: string | undefined;
  readonly identityHint?: PortabilityIdentityHint | undefined;
  readonly isActiveOrShared?: boolean | undefined;
  readonly hasActiveSessions?: boolean | undefined;
  readonly hasLinkedGrants?: boolean | undefined;
  readonly supportsMultipleInstances?: boolean | undefined;
  readonly revision?: number | undefined;
}

export interface PortabilityReviewDestinationDriver {
  readonly driver: PortabilityDriverDescriptor;
  readonly installed: boolean;
  readonly availableModels?: ReadonlyArray<string> | undefined;
  readonly supportsMultipleInstances?: boolean | undefined;
}

export interface PortabilityDestinationFreshnessSnapshot {
  readonly destinationEnvironmentId: EnvironmentId;
  readonly instanceRevisions: Readonly<Record<string, number>>;
  readonly destinationSettingsRevision?: number | undefined;
}

export interface PortabilityReviewDestinationSnapshot extends PortabilityDestinationFreshnessSnapshot {
  readonly destinationOs?: PortabilityEnvironmentOs | undefined;
  readonly drivers:
    | ReadonlyMap<ProviderDriverKind, PortabilityReviewDestinationDriver>
    | ReadonlyArray<PortabilityReviewDestinationDriver>;
  readonly instances: ReadonlyArray<PortabilityReviewDestinationInstance>;
  readonly availableSecretProviders?:
    | ReadonlyArray<SecretProviderId>
    | ReadonlySet<SecretProviderId>
    | undefined;
  readonly destinationWarmUpPrompt?: string | undefined;
}

export interface InspectArchiveInput {
  readonly sessionId: AuthSessionId;
  readonly secretInput: PortabilityInspectSecretInput;
  readonly destination: PortabilityReviewDestinationSnapshot;
}

export interface PortabilityReviewServiceOptions {
  readonly ttl?: Duration.Input | undefined;
  readonly maxActiveReviews?: number | undefined;
}

interface ReviewRecord {
  readonly reviewId: PortabilityReviewId;
  readonly sessionId: AuthSessionId;
  readonly binding: PortabilityReviewBinding;
  readonly review: PortabilityInspectionReview;
  readonly expiresAtMs: number;
  readonly status: PortabilityReviewStatus;
  readonly payload: PortabilityArchivePayload | undefined;
}

function makeError(
  reason: PortabilityErrorReason,
  message: string,
  retryable = false,
): PortabilityError {
  return new PortabilityError({
    reason,
    message: message.slice(0, 512),
    retryable,
  });
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let mismatch = 0;
  for (let index = 0; index < a.length; index += 1) {
    mismatch |= a.charCodeAt(index) ^ b.charCodeAt(index);
  }
  return mismatch === 0;
}

function platformToEnvironmentOs(platform: NodeJS.Platform): PortabilityEnvironmentOs {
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

function wipePayloadInPlace(payload: PortabilityArchivePayload | undefined): void {
  if (payload === undefined) return;
  for (const entry of payload.entries) {
    if (entry.credential?.kind !== "reusable_secret") continue;
    const fields = entry.credential.fields as Record<string, string>;
    if (Object.isFrozen(fields)) continue;
    for (const key of Object.keys(fields)) {
      fields[key] = "";
      delete fields[key];
    }
  }
}

function wipeRecord(
  record: ReviewRecord,
  nextStatus: Exclude<PortabilityReviewStatus, "active">,
): ReviewRecord {
  wipePayloadInPlace(record.payload);
  return {
    ...record,
    status: nextStatus,
    review: { ...record.review, status: nextStatus },
    payload: undefined,
  };
}

function pruneReviewRecords(
  records: ReadonlyMap<string, ReviewRecord>,
  nowMs: number,
  maxHistoryReviews: number,
): Map<string, ReviewRecord> {
  const next = new Map<string, ReviewRecord>();
  const historicalKeys: Array<string> = [];

  for (const [id, record] of records) {
    const updated =
      record.status === "active" && nowMs >= record.expiresAtMs
        ? wipeRecord(record, "expired")
        : record;
    next.set(id, updated);
    if (updated.status !== "active") {
      historicalKeys.push(id);
    }
  }

  let excess = historicalKeys.length - maxHistoryReviews;
  for (const key of historicalKeys) {
    if (excess <= 0) break;
    next.delete(key);
    excess -= 1;
  }

  return next;
}

function countActiveReviews(records: ReadonlyMap<string, ReviewRecord>): number {
  let count = 0;
  for (const record of records.values()) {
    if (record.status === "active") {
      count += 1;
    }
  }
  return count;
}

function decodeArchiveBase64(value: string): Effect.Effect<Uint8Array, PortabilityError> {
  const trimmed = value.trim();
  if (trimmed.length > MAX_ARCHIVE_BASE64_CHARS) {
    return Effect.fail(makeError("limit_exceeded", "Archive exceeds maximum allowed byte size."));
  }
  if (trimmed.length === 0 || !BASE64_OR_URL_PATTERN.test(trimmed)) {
    return Effect.fail(makeError("invalid_archive", "Archive encoding is invalid."));
  }
  const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  if (normalized.length % 4 === 1) {
    return Effect.fail(makeError("invalid_archive", "Archive encoding is invalid."));
  }
  const padded =
    normalized.length % 4 === 0 ? normalized : normalized + "=".repeat(4 - (normalized.length % 4));
  const decoded = Buffer.from(padded, "base64");
  if (decoded.byteLength === 0 || decoded.toString("base64") !== padded) {
    return Effect.fail(makeError("invalid_archive", "Archive encoding is invalid."));
  }
  if (decoded.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
    return Effect.fail(makeError("limit_exceeded", "Archive exceeds maximum allowed byte size."));
  }
  return Effect.succeed(decoded);
}

type NonNegativeIntValue = typeof NonNegativeInt.Type;

function normalizeInstanceRevisions(
  revisions: Readonly<Record<string, number>>,
): Effect.Effect<Record<ProviderInstanceId, NonNegativeIntValue>, PortabilityError> {
  return Effect.try({
    try: () => {
      const normalized: Record<string, NonNegativeIntValue> = {};
      const keys = Object.keys(revisions).toSorted();
      for (const key of keys) {
        const instanceId = decodeInstanceId(key);
        const rev = decodeNonNegativeInt(revisions[key]);
        normalized[instanceId] = rev;
      }
      return normalized as Record<ProviderInstanceId, NonNegativeIntValue>;
    },
    catch: () => makeError("stale_review", "Destination instance revision snapshot is malformed."),
  });
}

function areInstanceRevisionsEqual(
  left: Readonly<Record<string, number>>,
  right: Readonly<Record<string, number>>,
): boolean {
  const leftKeys = Object.keys(left);
  const rightKeys = Object.keys(right);
  if (leftKeys.length !== rightKeys.length) return false;
  for (const key of leftKeys) {
    if (!Object.hasOwn(right, key) || left[key] !== right[key]) {
      return false;
    }
  }
  return true;
}

function toDriverMap(
  drivers: PortabilityReviewDestinationSnapshot["drivers"],
): ReadonlyMap<ProviderDriverKind, PortabilityReviewDestinationDriver> {
  if (!Array.isArray(drivers)) {
    return drivers as ReadonlyMap<ProviderDriverKind, PortabilityReviewDestinationDriver>;
  }
  const map = new Map<ProviderDriverKind, PortabilityReviewDestinationDriver>();
  for (const entry of drivers) {
    map.set(entry.driver.driverKind, entry);
  }
  return map;
}

function toSecretProviderSet(
  providers: PortabilityReviewDestinationSnapshot["availableSecretProviders"],
): ReadonlySet<string> {
  if (providers === undefined) return new Set();
  return new Set(providers);
}

function resolveDestinationMethod(
  driver: PortabilityDriverDescriptor,
  driverKind: ProviderDriverKind,
  authMethodId: string | undefined,
): ResolvedProviderPortabilityMethod | undefined {
  if (authMethodId === undefined) return undefined;
  const direct = resolveMethodPortability(driver, authMethodId);
  if (direct.declared) return direct;
  if (driverKind === "codex" && authMethodId.startsWith("chatgpt-profile:")) {
    const normalized = resolveMethodPortability(driver, "chatgpt");
    if (normalized.declared) return normalized;
  }
  return direct;
}

type IdentityComparison = "match" | "mismatch" | "unknown";

function compareIdentityHints(
  entryHint: PortabilityIdentityHint | undefined,
  targetHint: PortabilityIdentityHint | undefined,
): IdentityComparison {
  if (entryHint === undefined || targetHint === undefined) {
    return "unknown";
  }

  let matchedAny = false;

  const entrySubject = entryHint.subject?.trim();
  const targetSubject = targetHint.subject?.trim();
  if (entrySubject && targetSubject) {
    if (entrySubject !== targetSubject) return "mismatch";
    matchedAny = true;
  }

  const entryEmail = entryHint.accountEmail?.trim().toLowerCase();
  const targetEmail = targetHint.accountEmail?.trim().toLowerCase();
  if (entryEmail && targetEmail) {
    if (entryEmail !== targetEmail) return "mismatch";
    matchedAny = true;
  }

  const entryProfile = entryHint.profileId?.trim();
  const targetProfile = targetHint.profileId?.trim();
  if (entryProfile && targetProfile) {
    if (entryProfile !== targetProfile) return "mismatch";
    matchedAny = true;
  }

  const entryWorkspace = entryHint.workspaceId?.trim();
  const targetWorkspace = targetHint.workspaceId?.trim();
  if (entryWorkspace && targetWorkspace) {
    if (entryWorkspace !== targetWorkspace) return "mismatch";
    matchedAny = true;
  }

  return matchedAny ? "match" : "unknown";
}

function normalizeDisplayNameKey(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed && trimmed.length > 0 ? trimmed.toLowerCase() : undefined;
}

function buildEndpointWarning(kind: PortabilityEndpointReviewItem["kind"], origin: string): string {
  switch (kind) {
    case "local_service":
      return `Local service endpoint (${origin}) targets a host service; verify it is running and trusted on this destination.`;
    case "external_server":
      return `External server endpoint (${origin}) sends provider traffic outside this host; confirm you trust this server.`;
    case "custom_base_url":
      return `Custom base URL (${origin}) overrides the default provider endpoint; confirm you trust this destination.`;
    case "router":
      return `Model router endpoint (${origin}) routes requests through an external gateway; confirm you trust this router.`;
  }
}

function allocateUniqueInstanceId(baseCandidate: string, usedIds: Set<string>): ProviderInstanceId {
  const sanitized = baseCandidate
    .replace(/[^a-zA-Z0-9_-]/g, "-")
    .replace(/^[^a-zA-Z]+/, "")
    .slice(0, 48);
  const safeBase = sanitized.length > 0 ? sanitized : "imported-account";

  if (!usedIds.has(safeBase)) {
    usedIds.add(safeBase);
    return decodeInstanceId(safeBase);
  }

  const importedCandidate = `${safeBase.slice(0, 55)}-imported`;
  if (!usedIds.has(importedCandidate)) {
    usedIds.add(importedCandidate);
    return decodeInstanceId(importedCandidate);
  }

  for (let suffix = 2; suffix < 10_000; suffix += 1) {
    const candidate = `${safeBase.slice(0, 49)}-imported-${suffix}`;
    if (!usedIds.has(candidate)) {
      usedIds.add(candidate);
      return decodeInstanceId(candidate);
    }
  }

  const fallback = `${safeBase.slice(0, 48)}-${usedIds.size + 1}`;
  usedIds.add(fallback);
  return decodeInstanceId(fallback);
}

function allocateUniqueDisplayName(desiredName: string, usedLowerNames: Set<string>): string {
  const base = desiredName.trim().slice(0, 128) || "Imported account";
  if (!usedLowerNames.has(base.toLowerCase())) {
    usedLowerNames.add(base.toLowerCase());
    return base;
  }
  const imported = `${base.slice(0, 117)} (Imported)`;
  if (!usedLowerNames.has(imported.toLowerCase())) {
    usedLowerNames.add(imported.toLowerCase());
    return imported;
  }
  for (let suffix = 2; suffix < 1_000; suffix += 1) {
    const candidate = `${base.slice(0, 110)} (Imported ${suffix})`;
    if (!usedLowerNames.has(candidate.toLowerCase())) {
      usedLowerNames.add(candidate.toLowerCase());
      return candidate;
    }
  }
  return imported;
}

function addFallback(
  fallbacks: Array<PortabilityFallbackAlternative>,
  seen: Set<PortabilityFallbackAlternative["kind"]>,
  candidate: PortabilityFallbackAlternative,
): void {
  if (seen.has(candidate.kind)) return;
  seen.add(candidate.kind);
  fallbacks.push(candidate);
}

function analyzeArchiveEntry(input: {
  readonly entry: PortabilityArchiveEntry;
  readonly driverMap: ReadonlyMap<ProviderDriverKind, PortabilityReviewDestinationDriver>;
  readonly destinationInstances: ReadonlyArray<PortabilityReviewDestinationInstance>;
  readonly availableSecretProviders: ReadonlySet<string>;
  readonly usedInstanceIds: Set<string>;
  readonly usedDisplayNamesByDriver: Map<ProviderDriverKind, Set<string>>;
  readonly sourceOs: PortabilityEnvironmentOs | undefined;
  readonly destinationOs: PortabilityEnvironmentOs;
}): PortabilityReviewEntry {
  const { entry, driverMap, destinationInstances, availableSecretProviders } = input;
  const destDriver = driverMap.get(entry.driver);
  const driverInstalled = destDriver !== undefined && destDriver.installed;
  const entryDisplayName = (
    entry.settings.displayName?.trim() ||
    destDriver?.driver.metadata.displayName.trim() ||
    entry.driver
  ).slice(0, 128);

  const reasons: Array<PortabilityReasonDetail> = [];
  const fallbacks: Array<PortabilityFallbackAlternative> = [];
  const seenFallbacks = new Set<PortabilityFallbackAlternative["kind"]>();

  const endpointReviewItems: Array<PortabilityEndpointReviewItem> = [];
  if (entry.settings.endpoint !== undefined) {
    endpointReviewItems.push({
      endpointOrigin: entry.settings.endpoint.origin,
      kind: entry.settings.endpoint.kind,
      requiresExplicitApproval: true,
      approved: false,
      warning: buildEndpointWarning(entry.settings.endpoint.kind, entry.settings.endpoint.origin),
    });
    reasons.push({
      code: "endpoint_review_required",
      message: `Endpoint ${entry.settings.endpoint.origin} (${entry.settings.endpoint.kind}) requires explicit destination approval before import.`,
      severity: "warning",
    });
  }

  const vaultReviewItems: Array<PortabilityVaultReviewItem> = [];
  const seenVaultRefs = new Set<string>();
  const addVaultRef = (
    provider: SecretProviderId,
    referencePath: string,
    targetField: string,
  ): void => {
    const key = `${provider}:${referencePath}:${targetField}`;
    if (seenVaultRefs.has(key)) return;
    seenVaultRefs.add(key);
    const availableOnDestination = availableSecretProviders.has(provider);
    vaultReviewItems.push({
      secretProvider: provider,
      referencePath,
      targetField: targetField.slice(0, 128),
      availableOnDestination,
      requiresExplicitBinding: true,
      approved: false,
    });
    reasons.push({
      code: "vault_reference_unresolved",
      message: availableOnDestination
        ? `Secret reference (${provider}) requires explicit destination binding confirmation; no secret value is stored in the archive.`
        : `Secret provider '${provider}' is not configured on this destination; rebind or enter credentials on destination.`,
      severity: availableOnDestination ? "info" : "warning",
    });
    addFallback(fallbacks, seenFallbacks, {
      kind: "bind_secret_reference",
      label: "Bind secret reference on destination",
    });
  };

  for (const ref of entry.secretReferences ?? []) {
    const targetField =
      ref.targetField?.trim() || (ref.envVarName ? `env:${ref.envVarName}` : "secret");
    addVaultRef(ref.reference.provider, ref.reference.reference, targetField);
  }
  if (entry.credential?.kind === "external_reference") {
    const targetField =
      entry.credential.targetField?.trim() ||
      (entry.credential.envVarName ? `env:${entry.credential.envVarName}` : "credential");
    addVaultRef(
      entry.credential.reference.provider,
      entry.credential.reference.reference,
      targetField,
    );
  }

  const hasCredential = entry.credential?.kind === "reusable_secret";
  const sessionBundle = entry.sessionBundle;
  const fullSessionFileCount = sessionBundle?.authFiles?.length ?? 0;
  const hasAmbientEnvVars =
    Object.keys(sessionBundle?.envVars ?? {}).length > 0 ||
    Object.keys(sessionBundle?.configFields ?? {}).length > 0;
  const hasResolvedVaultSecrets = (sessionBundle?.resolvedSecrets?.length ?? 0) > 0;
  const hasFullSessionBundle =
    fullSessionFileCount > 0 || hasAmbientEnvVars || hasResolvedVaultSecrets;
  const hasRotatingSession = sessionBundle?.rotatingSession === true;
  const hasWarmUpPreference = entry.warmUpPreference !== undefined;

  const resolvedVaultReviewItems = hasResolvedVaultSecrets
    ? (() => {
        const resolvedSet = new Set(
          (sessionBundle?.resolvedSecrets ?? []).map(
            (secret) => `${secret.reference.provider}\0${secret.reference.reference}`,
          ),
        );
        return vaultReviewItems.map((item) =>
          resolvedSet.has(`${item.secretProvider}\0${item.referencePath}`)
            ? { ...item, requiresExplicitBinding: false }
            : item,
        );
      })()
    : vaultReviewItems;

  if (hasResolvedVaultSecrets) {
    reasons.push({
      code: "resolved_vault_secret_included",
      message:
        "Backup includes resolved vault secret snapshot(s); destination can use them without the secret manager.",
      severity: "info",
    });
  }
  if (hasFullSessionBundle) {
    reasons.push({
      code: "full_session_files_included",
      message:
        fullSessionFileCount > 0
          ? `Backup includes ${fullSessionFileCount} local auth file(s) restored into an isolated provider folder.`
          : "Backup includes opt-in credentials/env values restored onto this provider instance.",
      severity: "info",
    });
  }
  if (hasRotatingSession) {
    reasons.push({
      code: "full_session_rotating_warning",
      message:
        "Backup contains a rotating OAuth session. Running both devices online simultaneously may sign one device out.",
      severity: "warning",
    });
  }

  if (
    input.sourceOs !== undefined &&
    input.sourceOs !== "unknown" &&
    input.destinationOs !== "unknown" &&
    input.sourceOs !== input.destinationOs
  ) {
    reasons.push({
      code: "ambient_credential_excluded",
      message: `Exported from ${input.sourceOs} for ${input.destinationOs}; host binary paths and ambient credentials were omitted and local tooling may need destination setup.`,
      severity: "info",
    });
  }

  // Model availability against destination catalog (passive read-only check).
  const unavailableModels: Array<string> = [];
  if (driverInstalled && destDriver.availableModels !== undefined) {
    const availableSet = new Set(destDriver.availableModels);
    const referencedModels = new Set<string>();
    if (entry.settings.defaultModel !== undefined) {
      referencedModels.add(entry.settings.defaultModel);
    }
    for (const model of entry.settings.customModels ?? []) {
      referencedModels.add(model);
    }
    if (entry.warmUpPreference !== undefined) {
      referencedModels.add(entry.warmUpPreference.model);
    }
    for (const model of referencedModels) {
      if (!availableSet.has(model)) {
        unavailableModels.push(model);
      }
    }
    if (unavailableModels.length > 0) {
      reasons.push({
        code: "missing_runtime",
        message: `Models not available in destination catalog: ${unavailableModels.join(", ")}.`,
        severity: "warning",
      });
    }
  }

  // Conflict analysis against destination instances of the same driver.
  const sameDriverInstances = destinationInstances.filter(
    (instance) => instance.driver === entry.driver,
  );
  const supportsMultipleInstances = destDriver?.supportsMultipleInstances ?? true;

  const targetById =
    entry.sourceInstanceIdHint !== undefined
      ? sameDriverInstances.find((instance) => instance.instanceId === entry.sourceInstanceIdHint)
      : undefined;

  const targetByIdentity =
    entry.identityHint !== undefined
      ? sameDriverInstances.find(
          (instance) => compareIdentityHints(entry.identityHint, instance.identityHint) === "match",
        )
      : undefined;

  const entryNameLower = entryDisplayName.toLowerCase();
  const targetByName = sameDriverInstances.find(
    (instance) => normalizeDisplayNameKey(instance.displayName) === entryNameLower,
  );

  const singleInstanceTarget =
    !supportsMultipleInstances && sameDriverInstances.length > 0
      ? sameDriverInstances[0]
      : undefined;

  const targetInstance = targetById ?? targetByIdentity ?? targetByName ?? singleInstanceTarget;

  let conflictStatus: PortabilityConflictStatus = "none";
  if (targetInstance !== undefined) {
    const identityComparison = compareIdentityHints(
      entry.identityHint,
      targetInstance.identityHint,
    );
    if (identityComparison === "mismatch") {
      conflictStatus = "verified_identity_mismatch";
      reasons.push({
        code: "policy_restricted",
        message:
          "Destination instance belongs to a different verified account identity; replacing it is blocked.",
        severity: "blocking",
      });
    } else if (
      targetInstance.isActiveOrShared === true ||
      targetInstance.hasActiveSessions === true ||
      targetInstance.hasLinkedGrants === true
    ) {
      conflictStatus = "target_active_or_shared";
      reasons.push({
        code: "policy_restricted",
        message:
          "Destination instance has active runs or shared linked grants; replacing it is blocked.",
        severity: "warning",
      });
    } else if (identityComparison === "match") {
      conflictStatus = "verified_identity_match";
    } else {
      conflictStatus = "display_name_collision";
    }
  }

  let disposition: PortabilityDisposition;
  let compatibility: PortabilityEntryCompatibilityStatus;
  let allowedResolutions: Array<PortabilityDuplicateResolution>;
  let defaultResolution: PortabilityDuplicateResolution;

  if (!driverInstalled) {
    disposition = "uninstalled_driver";
    compatibility = "uninstalled_driver";
    allowedResolutions = ["skip"];
    defaultResolution = "skip";
    reasons.push({
      code: "driver_not_installed",
      message:
        destDriver === undefined
          ? `Provider driver '${entry.driver}' is unknown or unavailable in this environment.`
          : `Provider driver '${entry.driver}' is not installed on this destination.`,
      severity: "blocking",
    });
    addFallback(fallbacks, seenFallbacks, {
      kind: "install_driver",
      label: "Install provider runtime",
    });
  } else {
    const resolvedDriver = resolveDriverPortability(destDriver.driver);
    const resolvedMethod = resolveDestinationMethod(
      destDriver.driver,
      entry.driver,
      entry.authMethodId,
    );

    if (resolvedMethod !== undefined) {
      for (const reason of resolvedMethod.reasons) {
        reasons.push(reason);
      }
      for (const fallback of resolvedMethod.fallbackAlternatives) {
        addFallback(fallbacks, seenFallbacks, fallback);
      }
    } else {
      for (const reason of resolvedDriver.reasons) {
        reasons.push(reason);
      }
      for (const fallback of resolvedDriver.fallbackAlternatives) {
        addFallback(fallbacks, seenFallbacks, fallback);
      }
    }

    if (
      hasFullSessionBundle ||
      (hasCredential && resolvedMethod?.declared && resolvedMethod.credentialExportable)
    ) {
      disposition = "independent_reusable";
    } else if (hasCredential && resolvedMethod?.declared && !resolvedMethod.credentialExportable) {
      disposition = resolvedMethod.disposition;
      reasons.push({
        code: "policy_restricted",
        message: `Archive contains credentials for '${resolvedMethod.label}', which does not support reusable credential import on destination.`,
        severity: "warning",
      });
    } else if (resolvedMethod?.declared && resolvedMethod.singleOwnerTransferSupported) {
      disposition = "single_owner_handoff";
    } else if (
      resolvedMethod?.declared &&
      resolvedMethod.disposition === "external_sign_in_required"
    ) {
      disposition = "external_sign_in_required";
    } else {
      disposition = hasCredential ? "independent_reusable" : "config_only";
    }

    if (conflictStatus === "verified_identity_mismatch") {
      compatibility = "incompatible_identity";
    } else if (entry.linkedAccountHint !== undefined && !hasCredential && !hasFullSessionBundle) {
      compatibility = "linked_hint_only";
      reasons.push({
        code: "local_execution_unsupported",
        message:
          "Linked account hint is informational only and grants no host authority on destination; request a linked grant or sign in directly.",
        severity: "info",
      });
      addFallback(fallbacks, seenFallbacks, {
        kind: "link_account",
        label: "Link host account",
        ...(entry.linkedAccountHint.suggestedModes.length > 0
          ? { supportedExecutionModes: [...entry.linkedAccountHint.suggestedModes] }
          : {}),
      });
      addFallback(fallbacks, seenFallbacks, {
        kind: "sign_in",
        label: "Sign in on destination",
      });
    } else if (unavailableModels.length > 0) {
      compatibility = "unsupported_models";
    } else if (
      endpointReviewItems.length > 0 ||
      vaultReviewItems.length > 0 ||
      (!hasCredential && !hasFullSessionBundle && disposition !== "config_only") ||
      (input.sourceOs !== undefined &&
        input.sourceOs !== "unknown" &&
        input.destinationOs !== "unknown" &&
        input.sourceOs !== input.destinationOs)
    ) {
      compatibility = "compatible_with_setup";
    } else {
      compatibility = "compatible";
    }

    if (conflictStatus === "none") {
      allowedResolutions = ["skip", "import_as_new"];
      defaultResolution = compatibility === "linked_hint_only" ? "skip" : "import_as_new";
    } else if (
      conflictStatus === "verified_identity_mismatch" ||
      conflictStatus === "target_active_or_shared"
    ) {
      allowedResolutions = supportsMultipleInstances ? ["skip", "import_as_new"] : ["skip"];
      defaultResolution = "skip";
    } else {
      allowedResolutions = supportsMultipleInstances
        ? ["skip", "import_as_new", "replace"]
        : ["skip", "replace"];
      defaultResolution = "skip";
    }
  }

  let suggestedNewInstanceId: ProviderInstanceId | undefined;
  let suggestedDisplayName: string | undefined;
  if (allowedResolutions.includes("import_as_new")) {
    const baseId = entry.sourceInstanceIdHint ?? entry.driver;
    suggestedNewInstanceId = allocateUniqueInstanceId(baseId, input.usedInstanceIds);

    let driverNames = input.usedDisplayNamesByDriver.get(entry.driver);
    if (driverNames === undefined) {
      driverNames = new Set<string>();
      for (const instance of sameDriverInstances) {
        const key = normalizeDisplayNameKey(instance.displayName);
        if (key !== undefined) driverNames.add(key);
      }
      input.usedDisplayNamesByDriver.set(entry.driver, driverNames);
    }
    suggestedDisplayName = allocateUniqueDisplayName(entryDisplayName, driverNames);
  }

  return {
    archiveLocalId: entry.archiveLocalId,
    driver: entry.driver,
    displayName: entryDisplayName,
    ...(entry.sourceInstanceIdHint !== undefined
      ? { sourceInstanceIdHint: entry.sourceInstanceIdHint }
      : {}),
    ...(entry.authMethodId !== undefined ? { authMethodId: entry.authMethodId } : {}),
    disposition,
    compatibility,
    conflictStatus,
    defaultResolution,
    allowedResolutions,
    ...(targetInstance !== undefined && driverInstalled
      ? { suggestedTargetInstanceId: targetInstance.instanceId }
      : {}),
    ...(suggestedNewInstanceId !== undefined ? { suggestedNewInstanceId } : {}),
    ...(suggestedDisplayName !== undefined ? { suggestedDisplayName } : {}),
    ...(entry.identityHint !== undefined ? { identityHint: entry.identityHint } : {}),
    hasCredential: hasCredential || hasFullSessionBundle,
    hasFullSessionBundle,
    fullSessionFileCount: decodeNonNegativeInt(fullSessionFileCount),
    hasAmbientEnvVars,
    hasResolvedVaultSecrets,
    hasRotatingSession,
    hasWarmUpPreference,
    ...(entry.linkedAccountHint !== undefined
      ? { linkedAccountHint: entry.linkedAccountHint }
      : {}),
    unavailableModels,
    endpointReviewItems,
    vaultReviewItems: resolvedVaultReviewItems,
    reasons,
    fallbackAlternatives: fallbacks,
  };
}

function buildWarmUpReviewSummary(
  payload: PortabilityArchivePayload,
  destinationWarmUpPrompt: string | undefined,
): PortabilityWarmUpReviewSummary | undefined {
  const entryCount = payload.entries.filter((entry) => entry.warmUpPreference !== undefined).length;
  const archivePrompt = payload.warmUp?.sharedPrompt?.trim();
  const hasSharedPrompt = archivePrompt !== undefined && archivePrompt.length > 0;
  if (entryCount === 0 && !hasSharedPrompt) {
    return undefined;
  }
  const destPrompt = destinationWarmUpPrompt?.trim() || WARM_UP_DEFAULT_PROMPT;
  const sharedPromptDiffersFromDestination = hasSharedPrompt && archivePrompt !== destPrompt;
  return {
    hasSharedPrompt,
    sharedPromptDiffersFromDestination,
    entryCount: decodeNonNegativeInt(entryCount),
    replaceSharedPromptDefault: false,
    enableAutomationDefault: false,
  };
}

function checkFreshnessAndConsume(input: {
  readonly record: ReviewRecord | undefined;
  readonly sessionId: AuthSessionId;
  readonly expectedBinding: PortabilityReviewBinding;
  readonly currentSnapshot: PortabilityDestinationFreshnessSnapshot;
  readonly nowMs: number;
  readonly consume: boolean;
}):
  | {
      readonly ok: true;
      readonly nextRecord: ReviewRecord;
      readonly payload: PortabilityArchivePayload | undefined;
    }
  | {
      readonly ok: false;
      readonly error: PortabilityError;
      readonly nextRecord: ReviewRecord | undefined;
    } {
  const { record, sessionId, expectedBinding, currentSnapshot, nowMs, consume } = input;

  if (record === undefined) {
    return {
      ok: false,
      error: makeError("stale_review", "Import review was not found."),
      nextRecord: undefined,
    };
  }

  if (!constantTimeEqual(record.sessionId, sessionId)) {
    return {
      ok: false,
      error: makeError("unauthorized", "Session is not authorized for this import review."),
      nextRecord: record,
    };
  }

  if (record.status === "cancelled") {
    return {
      ok: false,
      error: makeError("review_cancelled", "Import review has been cancelled."),
      nextRecord: record,
    };
  }

  if (record.status === "expired" || nowMs >= record.expiresAtMs) {
    return {
      ok: false,
      error: makeError(
        "review_expired",
        "Import review has expired. Inspect the archive again to continue.",
        true,
      ),
      nextRecord: record.status === "active" ? wipeRecord(record, "expired") : record,
    };
  }

  if (record.status === "committed") {
    return {
      ok: false,
      error: makeError("stale_review", "Import review has already been consumed."),
      nextRecord: record,
    };
  }

  if (record.status === "stale") {
    return {
      ok: false,
      error: makeError(
        "stale_review",
        "Import review is stale because destination state or archive changed.",
      ),
      nextRecord: record,
    };
  }

  if (record.payload === undefined) {
    return {
      ok: false,
      error: makeError("stale_review", "Import review payload is no longer available."),
      nextRecord: wipeRecord(record, "stale"),
    };
  }

  if (!constantTimeEqual(expectedBinding.sessionId, sessionId)) {
    return {
      ok: false,
      error: makeError("unauthorized", "Expected review binding session does not match caller."),
      nextRecord: record,
    };
  }

  const archiveChanged = !constantTimeEqual(
    expectedBinding.archiveDigest,
    record.binding.archiveDigest,
  );
  const envChanged =
    expectedBinding.destinationEnvironmentId !== record.binding.destinationEnvironmentId ||
    currentSnapshot.destinationEnvironmentId !== record.binding.destinationEnvironmentId;
  const settingsChanged =
    expectedBinding.destinationSettingsRevision !== record.binding.destinationSettingsRevision ||
    currentSnapshot.destinationSettingsRevision !== record.binding.destinationSettingsRevision;
  const revisionsChanged =
    !areInstanceRevisionsEqual(
      expectedBinding.instanceRevisions,
      record.binding.instanceRevisions,
    ) ||
    !areInstanceRevisionsEqual(currentSnapshot.instanceRevisions, record.binding.instanceRevisions);

  if (archiveChanged || envChanged || settingsChanged || revisionsChanged) {
    return {
      ok: false,
      error: makeError(
        "stale_review",
        archiveChanged
          ? "Archive digest changed since preview; re-inspect the archive before importing."
          : "Destination configuration changed since preview; re-inspect the archive before importing.",
      ),
      nextRecord: wipeRecord(record, "stale"),
    };
  }

  if (consume) {
    const payload = record.payload;
    return {
      ok: true,
      nextRecord: {
        ...record,
        status: "committed",
        review: { ...record.review, status: "committed" },
        payload: undefined,
      },
      payload,
    };
  }

  return {
    ok: true,
    nextRecord: record,
    payload: undefined,
  };
}

export class PortabilityReviewService extends Context.Service<
  PortabilityReviewService,
  {
    readonly inspectArchive: (
      input: InspectArchiveInput,
    ) => Effect.Effect<PortabilityInspectionReview, PortabilityError>;
    readonly assertFreshReview: (
      reviewId: PortabilityReviewId,
      sessionId: AuthSessionId,
      expectedBinding: PortabilityReviewBinding,
      currentSnapshot: PortabilityDestinationFreshnessSnapshot,
    ) => Effect.Effect<PortabilityInspectionReview, PortabilityError>;
    readonly consumeReviewPayload: (
      reviewId: PortabilityReviewId,
      sessionId: AuthSessionId,
      expectedBinding: PortabilityReviewBinding,
      currentSnapshot: PortabilityDestinationFreshnessSnapshot,
    ) => Effect.Effect<PortabilityArchivePayload, PortabilityError>;
    readonly cancelReview: (
      reviewId: PortabilityReviewId,
      sessionId: AuthSessionId,
    ) => Effect.Effect<PortabilityInspectionReview, PortabilityError>;
    readonly getReview: (
      reviewId: PortabilityReviewId,
      sessionId: AuthSessionId,
    ) => Effect.Effect<PortabilityInspectionReview, PortabilityError>;
    readonly activeCount: Effect.Effect<number>;
  }
>()("t3/provider/portability/reviewService/PortabilityReviewService") {}

export const makePortabilityReviewService = Effect.fn("PortabilityReviewService.make")(function* (
  options?: PortabilityReviewServiceOptions,
) {
  const codec = yield* PortabilityArchiveCodec;
  const random = yield* SecureRandom.SecureRandom;

  const ttlMs = Math.max(
    1,
    Duration.toMillis(Duration.fromInputUnsafe(options?.ttl ?? DEFAULT_REVIEW_TTL)),
  );
  const maxActiveReviews = Math.max(
    1,
    Math.floor(options?.maxActiveReviews ?? DEFAULT_MAX_ACTIVE_REVIEWS),
  );
  const maxHistoryReviews = Math.max(maxActiveReviews, 64);

  const recordsRef = yield* Ref.make(new Map<string, ReviewRecord>());

  yield* Effect.addFinalizer(() =>
    Ref.modify(recordsRef, (current) => {
      for (const record of current.values()) {
        wipePayloadInPlace(record.payload);
      }
      return [undefined, new Map<string, ReviewRecord>()] as const;
    }),
  );

  const inspectArchive: PortabilityReviewService["Service"]["inspectArchive"] = Effect.fn(
    "PortabilityReviewService.inspectArchive",
  )(function* (input) {
    const normalizedSessionId = input.sessionId.trim();
    if (normalizedSessionId.length === 0) {
      return yield* makeError(
        "unauthorized",
        "Session identity is required to inspect an archive.",
      );
    }

    const rawBase64 =
      typeof input.secretInput === "object" &&
      input.secretInput !== null &&
      "archiveBytesBase64" in input.secretInput &&
      typeof input.secretInput.archiveBytesBase64 === "string"
        ? input.secretInput.archiveBytesBase64
        : "";
    if (rawBase64.trim().length > MAX_ARCHIVE_BASE64_CHARS) {
      return yield* makeError("limit_exceeded", "Archive exceeds maximum allowed byte size.");
    }

    const rawPassword =
      typeof input.secretInput === "object" &&
      input.secretInput !== null &&
      "password" in input.secretInput &&
      Redacted.isRedacted(input.secretInput.password)
        ? Redacted.value(input.secretInput.password)
        : undefined;
    if (typeof rawPassword === "string" && rawPassword.length > T3_ACCOUNTS_MAX_PASSWORD_LENGTH) {
      return yield* makeError(
        "limit_exceeded",
        "Archive password exceeds the maximum allowed length.",
      );
    }
    const redactValues =
      typeof rawPassword === "string" && rawPassword.trim().length >= 3 ? [rawPassword] : [];

    const decodedSecretInput = yield* decodeInspectSecretInput(
      input.secretInput,
      PORTABILITY_STRICT_PARSE_OPTIONS,
    ).pipe(
      Effect.mapError((err) =>
        redactPortabilityError(err, {
          fallbackReason: "invalid_archive",
          fallbackMessage: "Archive inspection input is invalid.",
          redactValues,
        }),
      ),
    );

    const archiveBytes = yield* decodeArchiveBase64(decodedSecretInput.archiveBytesBase64);

    const preCheckNowMs = yield* Clock.currentTimeMillis;
    const hasCapacity = yield* Ref.modify(recordsRef, (current) => {
      const pruned = pruneReviewRecords(current, preCheckNowMs, maxHistoryReviews);
      return [countActiveReviews(pruned) < maxActiveReviews, pruned] as const;
    });
    if (!hasCapacity) {
      return yield* makeError(
        "limit_exceeded",
        "Too many active import reviews; cancel or complete an active review first.",
        true,
      );
    }

    const decrypted = yield* codec
      .decrypt({
        archiveBytes,
        password: decodedSecretInput.password,
      })
      .pipe(
        Effect.mapError((err) =>
          redactPortabilityError(err, {
            fallbackReason: "invalid_archive",
            fallbackMessage: "Failed to decrypt or verify the archive.",
            redactValues,
          }),
        ),
      );

    const normalizedRevisions = yield* normalizeInstanceRevisions(
      input.destination.instanceRevisions,
    );

    const binding = yield* Effect.try({
      try: () =>
        decodeBindingStrict({
          sessionId: input.sessionId,
          destinationEnvironmentId: input.destination.destinationEnvironmentId,
          archiveDigest: decrypted.digest,
          instanceRevisions: normalizedRevisions,
          ...(input.destination.destinationSettingsRevision !== undefined
            ? { destinationSettingsRevision: input.destination.destinationSettingsRevision }
            : {}),
        }),
      catch: () => makeError("invalid_archive", "Destination binding snapshot is invalid."),
    });

    const driverMap = toDriverMap(input.destination.drivers);
    const availableSecretProviders = toSecretProviderSet(
      input.destination.availableSecretProviders,
    );
    const usedInstanceIds = new Set<string>(
      input.destination.instances.map((instance) => instance.instanceId),
    );
    const usedDisplayNamesByDriver = new Map<ProviderDriverKind, Set<string>>();
    const destinationOs =
      input.destination.destinationOs ?? platformToEnvironmentOs(yield* HostProcess.Platform);
    const sourceOs = decrypted.payload.sourceEnvironmentHint?.os;

    const entries = decrypted.payload.entries.map((entry) =>
      analyzeArchiveEntry({
        entry,
        driverMap,
        destinationInstances: input.destination.instances,
        availableSecretProviders,
        usedInstanceIds,
        usedDisplayNamesByDriver,
        sourceOs,
        destinationOs,
      }),
    );

    const warmUp = buildWarmUpReviewSummary(
      decrypted.payload,
      input.destination.destinationWarmUpPrompt,
    );

    const reviewId = PortabilityReviewId.make(`rev-${yield* random.uuidV4()}`);
    const inspectedAtMs = yield* Clock.currentTimeMillis;
    const expiresAtMs = inspectedAtMs + ttlMs;
    const inspectedAt = IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(inspectedAtMs)));
    const expiresAt = IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(expiresAtMs)));

    const review = yield* Effect.try({
      try: () =>
        decodeReviewStrict({
          reviewId,
          formatVersion: decrypted.header.version,
          binding,
          inspectedAt,
          expiresAt,
          ...(decrypted.payload.sourceEnvironmentHint !== undefined
            ? { sourceEnvironmentHint: decrypted.payload.sourceEnvironmentHint }
            : {}),
          entries,
          ...(warmUp !== undefined ? { warmUp } : {}),
          status: "active",
        }),
      catch: () => {
        wipePayloadInPlace(decrypted.payload);
        return makeError("invalid_archive", "Archive review failed strict schema validation.");
      },
    });

    const stored = yield* Ref.modify(recordsRef, (current) => {
      const pruned = pruneReviewRecords(current, inspectedAtMs, maxHistoryReviews);
      if (countActiveReviews(pruned) >= maxActiveReviews) {
        return [false, pruned] as const;
      }
      pruned.set(reviewId, {
        reviewId,
        sessionId: input.sessionId,
        binding,
        review,
        expiresAtMs,
        status: "active",
        payload: decrypted.payload,
      });
      return [true, pruned] as const;
    });

    if (!stored) {
      wipePayloadInPlace(decrypted.payload);
      return yield* makeError(
        "limit_exceeded",
        "Too many active import reviews; cancel or complete an active review first.",
        true,
      );
    }

    return review;
  });

  const assertFreshReview: PortabilityReviewService["Service"]["assertFreshReview"] = Effect.fn(
    "PortabilityReviewService.assertFreshReview",
  )(function* (reviewId, sessionId, expectedBinding, currentSnapshot) {
    if (sessionId.trim().length === 0) {
      return yield* makeError("unauthorized", "Session identity is required.");
    }

    const validatedBinding = yield* Effect.try({
      try: () => decodeBindingStrict(expectedBinding),
      catch: () => makeError("stale_review", "Expected review binding is invalid."),
    });
    const normalizedCurrentRevisions = yield* normalizeInstanceRevisions(
      currentSnapshot.instanceRevisions,
    );

    const nowMs = yield* Clock.currentTimeMillis;

    const outcome = yield* Ref.modify(
      recordsRef,
      (
        current,
      ): readonly [
        (
          | { readonly ok: true; readonly review: PortabilityInspectionReview }
          | { readonly ok: false; readonly error: PortabilityError }
        ),
        Map<string, ReviewRecord>,
      ] => {
        const next = new Map(current);
        const check = checkFreshnessAndConsume({
          record: next.get(reviewId),
          sessionId,
          expectedBinding: validatedBinding,
          currentSnapshot: {
            ...currentSnapshot,
            instanceRevisions: normalizedCurrentRevisions,
          },
          nowMs,
          consume: false,
        });
        if (check.nextRecord !== undefined) {
          next.set(reviewId, check.nextRecord);
        }
        if (!check.ok) {
          return [{ ok: false, error: check.error }, next];
        }
        return [{ ok: true, review: check.nextRecord.review }, next];
      },
    );

    if (!outcome.ok) {
      return yield* outcome.error;
    }

    return yield* Effect.try({
      try: () => decodeReviewStrict(outcome.review),
      catch: () => makeError("stale_review", "Review failed strict public validation."),
    });
  });

  const consumeReviewPayload: PortabilityReviewService["Service"]["consumeReviewPayload"] =
    Effect.fn("PortabilityReviewService.consumeReviewPayload")(
      function* (reviewId, sessionId, expectedBinding, currentSnapshot) {
        if (sessionId.trim().length === 0) {
          return yield* makeError("unauthorized", "Session identity is required.");
        }

        const validatedBinding = yield* Effect.try({
          try: () => decodeBindingStrict(expectedBinding),
          catch: () => makeError("stale_review", "Expected review binding is invalid."),
        });
        const normalizedCurrentRevisions = yield* normalizeInstanceRevisions(
          currentSnapshot.instanceRevisions,
        );

        const nowMs = yield* Clock.currentTimeMillis;

        const outcome = yield* Ref.modify(
          recordsRef,
          (
            current,
          ): readonly [
            (
              | { readonly ok: true; readonly payload: PortabilityArchivePayload }
              | { readonly ok: false; readonly error: PortabilityError }
            ),
            Map<string, ReviewRecord>,
          ] => {
            const next = new Map(current);
            const check = checkFreshnessAndConsume({
              record: next.get(reviewId),
              sessionId,
              expectedBinding: validatedBinding,
              currentSnapshot: {
                ...currentSnapshot,
                instanceRevisions: normalizedCurrentRevisions,
              },
              nowMs,
              consume: true,
            });
            if (check.nextRecord !== undefined) {
              next.set(reviewId, check.nextRecord);
            }
            if (!check.ok) {
              return [{ ok: false, error: check.error }, next];
            }
            if (check.payload === undefined) {
              return [
                {
                  ok: false,
                  error: makeError("stale_review", "Import review payload is no longer available."),
                },
                next,
              ];
            }
            return [{ ok: true, payload: check.payload }, next];
          },
        );

        if (!outcome.ok) {
          return yield* outcome.error;
        }

        return outcome.payload;
      },
    );

  const cancelReview: PortabilityReviewService["Service"]["cancelReview"] = Effect.fn(
    "PortabilityReviewService.cancelReview",
  )(function* (reviewId, sessionId) {
    if (sessionId.trim().length === 0) {
      return yield* makeError("unauthorized", "Session identity is required.");
    }

    const nowMs = yield* Clock.currentTimeMillis;

    const outcome = yield* Ref.modify(
      recordsRef,
      (
        current,
      ): readonly [
        (
          | { readonly ok: true; readonly review: PortabilityInspectionReview }
          | { readonly ok: false; readonly error: PortabilityError }
        ),
        Map<string, ReviewRecord>,
      ] => {
        const next = new Map(current);
        const existing = next.get(reviewId);
        if (existing === undefined) {
          return [
            { ok: false, error: makeError("stale_review", "Import review was not found.") },
            next,
          ];
        }
        if (!constantTimeEqual(existing.sessionId, sessionId)) {
          return [
            {
              ok: false,
              error: makeError("unauthorized", "Session is not authorized for this import review."),
            },
            next,
          ];
        }
        if (existing.status === "cancelled") {
          return [
            {
              ok: false,
              error: makeError("review_cancelled", "Import review has already been cancelled."),
            },
            next,
          ];
        }
        if (existing.status === "committed" || existing.status === "stale") {
          return [
            {
              ok: false,
              error: makeError("stale_review", "Import review can no longer be cancelled."),
            },
            next,
          ];
        }
        if (existing.status === "expired" || nowMs >= existing.expiresAtMs) {
          next.set(reviewId, wipeRecord(existing, "expired"));
          return [
            {
              ok: false,
              error: makeError("review_expired", "Import review has already expired.", true),
            },
            next,
          ];
        }

        const cancelled = wipeRecord(existing, "cancelled");
        next.set(reviewId, cancelled);
        return [{ ok: true, review: cancelled.review }, next];
      },
    );

    if (!outcome.ok) {
      return yield* outcome.error;
    }

    return yield* Effect.try({
      try: () => decodeReviewStrict(outcome.review),
      catch: () => makeError("review_cancelled", "Cancelled review failed validation."),
    });
  });

  const getReview: PortabilityReviewService["Service"]["getReview"] = Effect.fn(
    "PortabilityReviewService.getReview",
  )(function* (reviewId, sessionId) {
    if (sessionId.trim().length === 0) {
      return yield* makeError("unauthorized", "Session identity is required.");
    }

    const nowMs = yield* Clock.currentTimeMillis;

    const outcome = yield* Ref.modify(
      recordsRef,
      (
        current,
      ): readonly [
        (
          | { readonly ok: true; readonly review: PortabilityInspectionReview }
          | { readonly ok: false; readonly error: PortabilityError }
        ),
        Map<string, ReviewRecord>,
      ] => {
        const next = new Map(current);
        const existing = next.get(reviewId);
        if (existing === undefined) {
          return [
            { ok: false, error: makeError("stale_review", "Import review was not found.") },
            next,
          ];
        }
        if (!constantTimeEqual(existing.sessionId, sessionId)) {
          return [
            {
              ok: false,
              error: makeError("unauthorized", "Session is not authorized for this import review."),
            },
            next,
          ];
        }
        if (existing.status === "active" && nowMs >= existing.expiresAtMs) {
          const expired = wipeRecord(existing, "expired");
          next.set(reviewId, expired);
          return [{ ok: true, review: expired.review }, next];
        }
        return [{ ok: true, review: existing.review }, next];
      },
    );

    if (!outcome.ok) {
      return yield* outcome.error;
    }

    return yield* Effect.try({
      try: () => decodeReviewStrict(outcome.review),
      catch: () => makeError("stale_review", "Review failed strict public validation."),
    });
  });

  const activeCount: PortabilityReviewService["Service"]["activeCount"] = Effect.zipWith(
    Ref.get(recordsRef),
    Clock.currentTimeMillis,
    (records, nowMs) => countActiveReviews(pruneReviewRecords(records, nowMs, maxHistoryReviews)),
  );

  return PortabilityReviewService.of({
    inspectArchive,
    assertFreshReview,
    consumeReviewPayload,
    cancelReview,
    getReview,
    activeCount,
  });
});

export const layer = Layer.effect(PortabilityReviewService, makePortabilityReviewService());
