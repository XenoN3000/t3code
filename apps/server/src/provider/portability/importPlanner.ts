import {
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
  type ProviderDriverKind,
  type ProviderInstanceConfig,
  type ProviderInstanceConfigMap,
  type ProviderInstanceEnvironment,
  type ProviderInstanceEnvironmentVariable,
  type ProviderInstanceMutation,
  type ProviderUsageAccess,
} from "@t3tools/contracts/providerInstance";
import {
  FORBIDDEN_PORTABILITY_SECRET_KEYS,
  PortabilityFallbackAlternative,
  PortabilityReasonDetail,
  PortabilityRedactedError,
  type PortabilityArchiveEntry,
  type PortabilityArchiveLocalId,
  type PortabilityCommitEntryDecision,
  type PortabilityDuplicateResolution,
  type PortabilityErrorReason,
  type PortabilityIdentityHint,
} from "@t3tools/contracts/providerPortability";
import type { SecretReference } from "@t3tools/contracts/secretReference";
import type { AnyProviderDriver } from "@t3tools/provider-core/server/driver";
import {
  resolveMethodPortability,
  type PortabilityDriverDescriptor,
  type ResolvedProviderPortabilityMethod,
} from "@t3tools/provider-core/server/portability";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import * as SchemaAST from "effect/SchemaAST";

import type { BuiltInDriversEnv } from "../builtInDrivers.ts";
import { sanitizePortabilityErrorMessage } from "./credentialPortability.ts";

const decodeInstanceId = Schema.decodeUnknownSync(ProviderInstanceId);
const decodeEnvVarName = Schema.decodeUnknownSync(ProviderInstanceEnvironmentVariableName);
const decodeRedactedError = Schema.decodeUnknownSync(PortabilityRedactedError);
const decodeReasonDetail = Schema.decodeUnknownSync(PortabilityReasonDetail);
const decodeFallbackAlternative = Schema.decodeUnknownSync(PortabilityFallbackAlternative);

const HOST_ONLY_CONFIG_KEYS = new Set([
  "binaryPath",
  "commandPath",
  "executablePath",
  "homePath",
  "shadowHomePath",
  "environment",
  "permissions",
  "permissionMode",
  "runtimeMode",
  "approvalMode",
  "__proto__",
  "constructor",
  "prototype",
]);

const FORBIDDEN_SECRET_KEY_LOWER = new Set(
  FORBIDDEN_PORTABILITY_SECRET_KEYS.map((key) => key.toLowerCase()),
);

const SECRET_LIKE_NAME_PATTERN =
  /(?:^|_|-)(?:secret|token|password|passphrase|apikey|api_key|privatekey|private_key|credential|credentials|auth_token)$/i;

const LAUNCH_ARG_UNSAFE_PATTERN =
  /(?:^|\s)(?:~\/|\/|[A-Za-z]:\\)|\$\(|`|;|&&|\|\||--?(?:api[-_]?key|token|password|passphrase|secret|auth)\b/i;

function isSafeLaunchArgs(value: unknown): boolean {
  if (typeof value === "string") {
    return !LAUNCH_ARG_UNSAFE_PATTERN.test(value);
  }
  if (Array.isArray(value)) {
    return value.every((item) => typeof item === "string" && !LAUNCH_ARG_UNSAFE_PATTERN.test(item));
  }
  return false;
}

export type PortabilityImportDriverCandidate =
  | AnyProviderDriver<BuiltInDriversEnv>
  | PortabilityDriverDescriptor<unknown, never>;

export interface PortabilityImportDriverCapability {
  readonly driver: PortabilityImportDriverCandidate;
  readonly installed: boolean;
  readonly supportsMultipleInstances?: boolean | undefined;
}

export type PortabilityImportDriverLookup =
  | ReadonlyMap<ProviderDriverKind, PortabilityImportDriverCapability>
  | ReadonlyArray<PortabilityImportDriverCapability>;

export interface PortabilityImportDestinationInstanceState {
  readonly isActive?: boolean | undefined;
  readonly isBusy?: boolean | undefined;
  readonly hasActiveSessions?: boolean | undefined;
  readonly hasSharedBinding?: boolean | undefined;
  readonly hasSharedCredentialBinding?: boolean | undefined;
  readonly hasLinkedGrants?: boolean | undefined;
  readonly isActiveOrShared?: boolean | undefined;
  readonly credentialBindingKey?: string | undefined;
  readonly identityHint?: PortabilityIdentityHint | undefined;
  readonly authMethodId?: string | undefined;
  readonly threadIds?: ReadonlyArray<string> | undefined;
}

export interface PortabilityImportDestinationState {
  readonly instances: ProviderInstanceConfigMap;
  readonly instanceStates?:
    | ReadonlyMap<ProviderInstanceId, PortabilityImportDestinationInstanceState>
    | Readonly<Record<string, PortabilityImportDestinationInstanceState | undefined>>
    | undefined;
  readonly drivers: PortabilityImportDriverLookup;
}

export interface PlannedImportPreservedState {
  readonly usageAccess?: ProviderUsageAccess | undefined;
  readonly preservedConfigKeys: ReadonlyArray<string>;
  readonly preservedEnvVarNames: ReadonlyArray<string>;
  readonly overwrittenEnvVarNames: ReadonlyArray<string>;
  readonly threadAssociationsPreserved: true;
}

export interface PlannedImportSkipAction {
  readonly kind: "skip";
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly resolution: "skip";
  readonly targetInstanceId?: ProviderInstanceId | undefined;
  readonly reasons: ReadonlyArray<PortabilityReasonDetail>;
}

export interface PlannedImportCreateAction {
  readonly kind: "create";
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly resolution: "import_as_new";
  readonly instanceId: ProviderInstanceId;
  readonly displayName: string;
  readonly instance: ProviderInstanceConfig;
  readonly mutation: Extract<ProviderInstanceMutation, { readonly operation: "create" }>;
  readonly disabledConfigOnly: boolean;
  readonly linkedHintOnly: boolean;
  readonly requiresCredentialApply: boolean;
  readonly hasRunnableCredential: boolean;
  readonly credentialFieldKeys: ReadonlyArray<string>;
  readonly approvedEndpointOrigins: ReadonlyArray<string>;
  readonly approvedVaultReferences: ReadonlyArray<SecretReference>;
  readonly includeWarmUpPreference: boolean;
  readonly reasons: ReadonlyArray<PortabilityReasonDetail>;
}

export interface PlannedImportReplaceAction {
  readonly kind: "replace";
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly resolution: "replace";
  readonly targetInstanceId: ProviderInstanceId;
  readonly instanceId: ProviderInstanceId;
  readonly displayName: string;
  readonly instance: ProviderInstanceConfig;
  readonly mutation: Extract<ProviderInstanceMutation, { readonly operation: "upsert" }>;
  readonly preserved: PlannedImportPreservedState;
  readonly disabledConfigOnly: boolean;
  readonly linkedHintOnly: boolean;
  readonly requiresCredentialApply: boolean;
  readonly hasRunnableCredential: boolean;
  readonly credentialFieldKeys: ReadonlyArray<string>;
  readonly approvedEndpointOrigins: ReadonlyArray<string>;
  readonly approvedVaultReferences: ReadonlyArray<SecretReference>;
  readonly includeWarmUpPreference: boolean;
  readonly reasons: ReadonlyArray<PortabilityReasonDetail>;
}

export interface PlannedImportRejectedAction {
  readonly kind: "rejected";
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: ProviderDriverKind;
  readonly resolution: PortabilityDuplicateResolution;
  readonly targetInstanceId?: ProviderInstanceId | undefined;
  readonly errorReason: PortabilityErrorReason;
  readonly error: PortabilityRedactedError;
  readonly reasons: ReadonlyArray<PortabilityReasonDetail>;
  readonly fallbackAlternatives: ReadonlyArray<PortabilityFallbackAlternative>;
}

export type PlannedImportAction =
  | PlannedImportSkipAction
  | PlannedImportCreateAction
  | PlannedImportReplaceAction
  | PlannedImportRejectedAction;

export interface PlanPortabilityEntryImportInput {
  readonly entry: PortabilityArchiveEntry;
  readonly decision: PortabilityCommitEntryDecision;
  readonly destination: PortabilityImportDestinationState;
}

export interface PlanPortabilityImportBatchInput {
  readonly entries: ReadonlyArray<PortabilityArchiveEntry>;
  readonly decisions: ReadonlyArray<PortabilityCommitEntryDecision>;
  readonly destination: PortabilityImportDestinationState;
}

export interface PlannedImportBatch {
  readonly actions: ReadonlyArray<PlannedImportAction>;
  readonly nextInstances: ProviderInstanceConfigMap;
  readonly mutations: ReadonlyArray<ProviderInstanceMutation>;
}

interface ResolvedImportDriverCapability {
  readonly driver: PortabilityDriverDescriptor<unknown, never>;
  readonly installed: boolean;
  readonly supportsMultipleInstances?: boolean | undefined;
}

interface PlanningContext {
  readonly driverMap: ReadonlyMap<ProviderDriverKind, ResolvedImportDriverCapability>;
  readonly usedInstanceIds: Set<string>;
  readonly usedDisplayNamesByDriver: Map<ProviderDriverKind, Set<string>>;
  readonly claimedReplaceTargets: Set<string>;
  readonly bindingKeyCounts: ReadonlyMap<string, number>;
  readonly instanceStates: PortabilityImportDestinationState["instanceStates"];
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asPassiveDriverDescriptor(
  candidate: PortabilityImportDriverCandidate,
): PortabilityDriverDescriptor<unknown, never> {
  return candidate as unknown as PortabilityDriverDescriptor<unknown, never>;
}

function toDriverMap(
  drivers: PortabilityImportDriverLookup,
): ReadonlyMap<ProviderDriverKind, ResolvedImportDriverCapability> {
  const map = new Map<ProviderDriverKind, ResolvedImportDriverCapability>();
  const entries = Array.isArray(drivers)
    ? drivers
    : Array.from(
        (drivers as ReadonlyMap<ProviderDriverKind, PortabilityImportDriverCapability>).values(),
      );
  for (const entry of entries) {
    map.set(entry.driver.driverKind, {
      driver: asPassiveDriverDescriptor(entry.driver),
      installed: entry.installed,
      ...(entry.supportsMultipleInstances !== undefined
        ? { supportsMultipleInstances: entry.supportsMultipleInstances }
        : {}),
    });
  }
  return map;
}

function readInstanceState(
  states: PortabilityImportDestinationState["instanceStates"],
  instanceId: ProviderInstanceId,
): PortabilityImportDestinationInstanceState | undefined {
  if (states === undefined) return undefined;
  if (states instanceof Map) {
    return states.get(instanceId);
  }
  const record = states as Readonly<
    Record<string, PortabilityImportDestinationInstanceState | undefined>
  >;
  return Object.hasOwn(record, instanceId) ? record[instanceId] : undefined;
}

function normalizeDisplayNameKey(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed && trimmed.length > 0 ? trimmed.toLowerCase() : undefined;
}

function normalizeEndpointOrigin(origin: string): string {
  const trimmed = origin.trim();
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin.toLowerCase();
    }
  } catch {
    // Fall back to string normalization for pre-validated descriptors.
  }
  return trimmed.toLowerCase().replace(/\/+$/, "");
}

function sameSecretReference(a: SecretReference, b: SecretReference): boolean {
  return a.provider === b.provider && a.reference === b.reference;
}

function collectRedactValues(entry: PortabilityArchiveEntry): Array<string> {
  const values: Array<string> = [];
  if (entry.credential?.kind === "reusable_secret") {
    for (const value of Object.values(entry.credential.fields)) {
      if (value.trim().length >= 3) {
        values.push(value);
      }
    }
  }
  return values;
}

function safeReason(
  code: PortabilityReasonDetail["code"],
  message: string,
  severity: PortabilityReasonDetail["severity"],
  redactValues: ReadonlyArray<string>,
): PortabilityReasonDetail {
  return decodeReasonDetail({
    code,
    message: sanitizePortabilityErrorMessage(
      message,
      redactValues,
      "Portability import validation notice.",
    ),
    severity,
  });
}

function safeRedactedError(
  code: string,
  message: string,
  redactValues: ReadonlyArray<string>,
  options?: {
    readonly retryable?: boolean;
    readonly remediation?: PortabilityFallbackAlternative;
  },
): PortabilityRedactedError {
  return decodeRedactedError({
    code,
    message: sanitizePortabilityErrorMessage(
      message,
      redactValues,
      "Portability import action was rejected.",
    ),
    retryable: options?.retryable ?? false,
    ...(options?.remediation !== undefined
      ? {
          remediation: decodeFallbackAlternative({
            kind: options.remediation.kind,
            label: sanitizePortabilityErrorMessage(
              options.remediation.label,
              redactValues,
              options.remediation.kind,
            ),
            ...(options.remediation.description !== undefined
              ? {
                  description: sanitizePortabilityErrorMessage(
                    options.remediation.description,
                    redactValues,
                    options.remediation.label,
                  ),
                }
              : {}),
          }),
        }
      : {}),
  });
}

function extractSchemaSecretFields(
  schema: Schema.Codec<unknown, unknown> | undefined,
): Set<string> {
  const fields = new Set<string>();
  if (schema === undefined) return fields;

  if ("fields" in schema && isPlainRecord(schema.fields)) {
    for (const [field, fieldSchema] of Object.entries(schema.fields)) {
      const top = fieldSchema as Schema.Top;
      const annotations = Schema.resolveAnnotationsKey(top) ?? Schema.resolveAnnotations(top);
      if (
        annotations?.settingsSecret === true ||
        annotations?.settingsSecretReference === true ||
        annotations?.providerSettingsForm?.control === "password"
      ) {
        fields.add(field);
      }
    }
  }

  if (SchemaAST.isObjects(schema.ast)) {
    for (const signature of schema.ast.propertySignatures) {
      if (typeof signature.name !== "string") continue;
      const annotations = signature.type.context?.annotations;
      if (
        annotations?.settingsSecret === true ||
        annotations?.settingsSecretReference === true ||
        annotations?.providerSettingsForm?.control === "password"
      ) {
        fields.add(signature.name);
      }
    }
  }

  return fields;
}

function isForbiddenOrSecretConfigKey(
  key: string,
  schemaSecretFields: ReadonlySet<string>,
): boolean {
  if (HOST_ONLY_CONFIG_KEYS.has(key)) return true;
  if (schemaSecretFields.has(key)) return true;
  if (FORBIDDEN_SECRET_KEY_LOWER.has(key.toLowerCase())) return true;
  return SECRET_LIKE_NAME_PATTERN.test(key);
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

interface CollectedVaultBinding {
  readonly reference: SecretReference;
  readonly targetField?: string | undefined;
  readonly envVarName?: ProviderInstanceEnvironmentVariableName | undefined;
}

function collectEntryVaultBindings(
  entry: PortabilityArchiveEntry,
): ReadonlyArray<CollectedVaultBinding> {
  const bindings: Array<CollectedVaultBinding> = [];
  const seen = new Set<string>();
  const pushBinding = (binding: CollectedVaultBinding) => {
    const key = `${binding.reference.provider}:${binding.reference.reference}:${binding.targetField ?? ""}:${binding.envVarName ?? ""}`;
    if (seen.has(key)) return;
    seen.add(key);
    bindings.push(binding);
  };

  for (const ref of entry.secretReferences ?? []) {
    pushBinding({
      reference: ref.reference,
      ...(ref.targetField !== undefined ? { targetField: ref.targetField } : {}),
      ...(ref.envVarName !== undefined ? { envVarName: ref.envVarName } : {}),
    });
  }
  if (entry.credential?.kind === "external_reference") {
    pushBinding({
      reference: entry.credential.reference,
      ...(entry.credential.targetField !== undefined
        ? { targetField: entry.credential.targetField }
        : {}),
      ...(entry.credential.envVarName !== undefined
        ? { envVarName: entry.credential.envVarName }
        : {}),
    });
  }
  return bindings;
}

function validateApprovals(
  entry: PortabilityArchiveEntry,
  decision: PortabilityCommitEntryDecision,
  redactValues: ReadonlyArray<string>,
):
  | {
      readonly ok: true;
      readonly approvedEndpointOrigins: ReadonlyArray<string>;
      readonly approvedVaultReferences: ReadonlyArray<SecretReference>;
      readonly vaultBindings: ReadonlyArray<CollectedVaultBinding>;
    }
  | {
      readonly ok: false;
      readonly rejected: PlannedImportRejectedAction;
    } {
  const approvedEndpointOrigins: Array<string> = [];
  if (entry.settings.endpoint !== undefined) {
    const requiredOrigin = normalizeEndpointOrigin(entry.settings.endpoint.origin);
    const approvedSet = new Set(decision.approvedEndpointOrigins.map(normalizeEndpointOrigin));
    if (!approvedSet.has(requiredOrigin)) {
      const msg = `Endpoint ${entry.settings.endpoint.origin} (${entry.settings.endpoint.kind}) requires explicit destination approval before import.`;
      return {
        ok: false,
        rejected: {
          kind: "rejected",
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          resolution: decision.resolution,
          ...(decision.targetInstanceId !== undefined
            ? { targetInstanceId: decision.targetInstanceId }
            : {}),
          errorReason: "conflict_unresolvable",
          error: safeRedactedError("endpoint_review_required", msg, redactValues),
          reasons: [safeReason("endpoint_review_required", msg, "blocking", redactValues)],
          fallbackAlternatives: [],
        },
      };
    }
    approvedEndpointOrigins.push(entry.settings.endpoint.origin);
  }

  const vaultBindings = collectEntryVaultBindings(entry);
  const approvedVaultReferences: Array<SecretReference> = [];
  for (const binding of vaultBindings) {
    const approved = decision.approvedVaultReferences.some((candidate) =>
      sameSecretReference(candidate, binding.reference),
    );
    if (!approved) {
      const msg = `Secret reference (${binding.reference.provider}) requires explicit vault approval on destination before import.`;
      return {
        ok: false,
        rejected: {
          kind: "rejected",
          archiveLocalId: entry.archiveLocalId,
          driver: entry.driver,
          resolution: decision.resolution,
          ...(decision.targetInstanceId !== undefined
            ? { targetInstanceId: decision.targetInstanceId }
            : {}),
          errorReason: "conflict_unresolvable",
          error: safeRedactedError("vault_reference_unresolved", msg, redactValues, {
            remediation: {
              kind: "bind_secret_reference",
              label: "Approve or rebind secret reference on destination",
            },
          }),
          reasons: [safeReason("vault_reference_unresolved", msg, "blocking", redactValues)],
          fallbackAlternatives: [
            {
              kind: "bind_secret_reference",
              label: "Bind secret reference on destination",
            },
          ],
        },
      };
    }
    if (!approvedVaultReferences.some((ref) => sameSecretReference(ref, binding.reference))) {
      approvedVaultReferences.push(binding.reference);
    }
  }

  return {
    ok: true,
    approvedEndpointOrigins,
    approvedVaultReferences,
    vaultBindings,
  };
}

function setVaultConfigField(
  config: Record<string, unknown>,
  targetField: string,
  reference: SecretReference,
): void {
  const trimmed = targetField.trim();
  if (trimmed.length === 0) return;
  const segments = trimmed.split(".").filter((segment) => segment.length > 0);
  if (segments.length === 0 || segments.some((segment) => HOST_ONLY_CONFIG_KEYS.has(segment))) {
    return;
  }
  if (segments.length === 1) {
    const key = segments[0]!;
    config[key] = reference;
    return;
  }
  if (segments.length === 2) {
    const [parent, child] = segments as [string, string];
    const existingParent = isPlainRecord(config[parent]) ? { ...config[parent] } : {};
    existingParent[child] = reference;
    config[parent] = existingParent;
  }
}

function buildSanitizedConfig(input: {
  readonly baseConfig: unknown;
  readonly entry: PortabilityArchiveEntry;
  readonly schemaSecretFields: ReadonlySet<string>;
  readonly vaultBindings: ReadonlyArray<CollectedVaultBinding>;
  readonly applyVaultBindings: boolean;
}): {
  readonly config: Record<string, unknown> | undefined;
  readonly preservedConfigKeys: ReadonlyArray<string>;
} {
  const nextConfig: Record<string, unknown> = isPlainRecord(input.baseConfig)
    ? { ...input.baseConfig }
    : {};
  const preservedConfigKeys = Object.keys(nextConfig);

  const writtenSafeKeys = new Set<string>();

  for (const [key, value] of Object.entries(input.entry.settings.portableOptions ?? {})) {
    if (isForbiddenOrSecretConfigKey(key, input.schemaSecretFields)) continue;
    if ((key === "launchArgs" || key === "commandArgs") && !isSafeLaunchArgs(value)) continue;
    nextConfig[key] = value;
    writtenSafeKeys.add(key);
  }

  if (input.entry.settings.customModels !== undefined) {
    nextConfig.customModels = [...input.entry.settings.customModels];
    writtenSafeKeys.add("customModels");
  }

  if (input.applyVaultBindings) {
    for (const binding of input.vaultBindings) {
      if (binding.targetField === undefined) continue;
      setVaultConfigField(nextConfig, binding.targetField, binding.reference);
      const topKey = binding.targetField.split(".")[0]?.trim();
      if (topKey) writtenSafeKeys.add(topKey);
    }
  }

  const actuallyPreserved = preservedConfigKeys.filter((key) => !writtenSafeKeys.has(key));
  return {
    config: Object.keys(nextConfig).length > 0 ? nextConfig : undefined,
    preservedConfigKeys: actuallyPreserved,
  };
}

function buildMergedEnvironment(input: {
  readonly existingEnvironment: ProviderInstanceEnvironment | undefined;
  readonly vaultBindings: ReadonlyArray<CollectedVaultBinding>;
  readonly applyVaultBindings: boolean;
  readonly pendingCredentialFieldKeys?: ReadonlyArray<string>;
}): {
  readonly environment: ProviderInstanceEnvironment | undefined;
  readonly preservedEnvVarNames: ReadonlyArray<string>;
  readonly overwrittenEnvVarNames: ReadonlyArray<string>;
} {
  const existing = input.existingEnvironment ?? [];
  const vaultEnvVars = new Map<ProviderInstanceEnvironmentVariableName, SecretReference>();
  if (input.applyVaultBindings) {
    for (const binding of input.vaultBindings) {
      if (binding.envVarName === undefined) continue;
      vaultEnvVars.set(decodeEnvVarName(binding.envVarName), binding.reference);
    }
  }
  const pendingCredentialEnvNames = new Set(input.pendingCredentialFieldKeys ?? []);

  const preservedEnvVarNames: Array<string> = [];
  const overwrittenEnvVarNames: Array<string> = [];
  const nextEnvironment: Array<ProviderInstanceEnvironmentVariable> = [];
  const seenNames = new Set<string>();

  for (const variable of existing) {
    const replacementRef = vaultEnvVars.get(variable.name);
    if (replacementRef !== undefined) {
      nextEnvironment.push({
        name: variable.name,
        value: replacementRef,
        sensitive: true,
      });
      overwrittenEnvVarNames.push(variable.name);
      seenNames.add(variable.name);
    } else if (pendingCredentialEnvNames.has(variable.name)) {
      // Drop stale literal credential env var that credential apply will replace; never embed raw secret here.
      overwrittenEnvVarNames.push(variable.name);
      seenNames.add(variable.name);
    } else {
      nextEnvironment.push(variable);
      preservedEnvVarNames.push(variable.name);
      seenNames.add(variable.name);
    }
  }

  for (const [name, reference] of vaultEnvVars) {
    if (seenNames.has(name)) continue;
    nextEnvironment.push({
      name,
      value: reference,
      sensitive: true,
    });
    overwrittenEnvVarNames.push(name);
  }

  return {
    environment: nextEnvironment.length > 0 ? nextEnvironment : undefined,
    preservedEnvVarNames,
    overwrittenEnvVarNames,
  };
}

function createPlanningContext(destination: PortabilityImportDestinationState): PlanningContext {
  const driverMap = toDriverMap(destination.drivers);
  const usedInstanceIds = new Set<string>(Object.keys(destination.instances));
  const usedDisplayNamesByDriver = new Map<ProviderDriverKind, Set<string>>();
  const bindingKeyCounts = new Map<string, number>();

  for (const [rawId, config] of Object.entries(destination.instances)) {
    let driverNames = usedDisplayNamesByDriver.get(config.driver);
    if (driverNames === undefined) {
      driverNames = new Set<string>();
      usedDisplayNamesByDriver.set(config.driver, driverNames);
    }
    const nameKey = normalizeDisplayNameKey(config.displayName);
    if (nameKey !== undefined) {
      driverNames.add(nameKey);
    }

    const state = readInstanceState(destination.instanceStates, rawId as ProviderInstanceId);
    const bindingKey = state?.credentialBindingKey?.trim();
    if (bindingKey) {
      bindingKeyCounts.set(bindingKey, (bindingKeyCounts.get(bindingKey) ?? 0) + 1);
    }
  }

  return {
    driverMap,
    usedInstanceIds,
    usedDisplayNamesByDriver,
    claimedReplaceTargets: new Set<string>(),
    bindingKeyCounts,
    instanceStates: destination.instanceStates,
  };
}

function evaluateCredentialApplication(input: {
  readonly entry: PortabilityArchiveEntry;
  readonly decision: PortabilityCommitEntryDecision;
  readonly destDriver: ResolvedImportDriverCapability;
  readonly linkedHintOnly: boolean;
  readonly redactValues: ReadonlyArray<string>;
}): {
  readonly requiresCredentialApply: boolean;
  readonly hasRunnableCredential: boolean;
  readonly credentialFieldKeys: ReadonlyArray<string>;
  readonly reasons: ReadonlyArray<PortabilityReasonDetail>;
} {
  const reasons: Array<PortabilityReasonDetail> = [];
  if (input.linkedHintOnly) {
    reasons.push(
      safeReason(
        "local_execution_unsupported",
        "Linked account hint is informational only and grants no host authority or runnable local credentials on destination.",
        "info",
        input.redactValues,
      ),
    );
    return {
      requiresCredentialApply: false,
      hasRunnableCredential: false,
      credentialFieldKeys: [],
      reasons,
    };
  }

  if (input.entry.credential?.kind !== "reusable_secret") {
    return {
      requiresCredentialApply: false,
      hasRunnableCredential: false,
      credentialFieldKeys: [],
      reasons,
    };
  }

  const fieldKeys = Object.keys(input.entry.credential.fields);

  if (input.decision.allowDisabledConfigOnly) {
    reasons.push(
      safeReason(
        "ambient_credential_excluded",
        "Imported as disabled config-only entry; stored credentials were not applied.",
        "info",
        input.redactValues,
      ),
    );
    return {
      requiresCredentialApply: false,
      hasRunnableCredential: false,
      credentialFieldKeys: [],
      reasons,
    };
  }

  const resolvedMethod = resolveDestinationMethod(
    input.destDriver.driver,
    input.entry.driver,
    input.entry.authMethodId,
  );
  if (resolvedMethod !== undefined && !resolvedMethod.credentialExportable) {
    reasons.push(
      safeReason(
        "policy_restricted",
        `Method '${resolvedMethod.label}' does not accept reusable credential import on destination; credentials were omitted.`,
        "warning",
        input.redactValues,
      ),
    );
    return {
      requiresCredentialApply: false,
      hasRunnableCredential: false,
      credentialFieldKeys: [],
      reasons,
    };
  }

  if (resolvedMethod === undefined && input.destDriver.driver.portability === undefined) {
    reasons.push(
      safeReason(
        "undeclared_driver_default",
        "Driver does not declare credential portability; credentials were omitted.",
        "warning",
        input.redactValues,
      ),
    );
    return {
      requiresCredentialApply: false,
      hasRunnableCredential: false,
      credentialFieldKeys: [],
      reasons,
    };
  }

  return {
    requiresCredentialApply: fieldKeys.length > 0,
    hasRunnableCredential: fieldKeys.length > 0,
    credentialFieldKeys: fieldKeys,
    reasons,
  };
}

function planSingleEntryWithContext(
  entry: PortabilityArchiveEntry,
  decision: PortabilityCommitEntryDecision,
  destination: PortabilityImportDestinationState,
  context: PlanningContext,
): PlannedImportAction {
  const redactValues = collectRedactValues(entry);

  if (decision.archiveLocalId !== entry.archiveLocalId) {
    const msg = "Commit decision archiveLocalId does not match archive entry.";
    return {
      kind: "rejected",
      archiveLocalId: decision.archiveLocalId,
      driver: entry.driver,
      resolution: decision.resolution,
      ...(decision.targetInstanceId !== undefined
        ? { targetInstanceId: decision.targetInstanceId }
        : {}),
      errorReason: "invalid_archive",
      error: safeRedactedError("invalid_archive", msg, redactValues),
      reasons: [safeReason("policy_restricted", msg, "blocking", redactValues)],
      fallbackAlternatives: [],
    };
  }

  if (decision.resolution === "skip") {
    return {
      kind: "skip",
      archiveLocalId: entry.archiveLocalId,
      driver: entry.driver,
      resolution: "skip",
      ...(decision.targetInstanceId !== undefined
        ? { targetInstanceId: decision.targetInstanceId }
        : {}),
      reasons: [],
    };
  }

  const destDriver = context.driverMap.get(entry.driver);
  if (destDriver === undefined || !destDriver.installed) {
    const msg =
      destDriver === undefined
        ? `Provider driver '${entry.driver}' is unknown or unavailable on this destination.`
        : `Provider driver '${entry.driver}' is not installed on this destination.`;
    return {
      kind: "rejected",
      archiveLocalId: entry.archiveLocalId,
      driver: entry.driver,
      resolution: decision.resolution,
      ...(decision.targetInstanceId !== undefined
        ? { targetInstanceId: decision.targetInstanceId }
        : {}),
      errorReason: "unsupported_mode",
      error: safeRedactedError("driver_not_installed", msg, redactValues, {
        remediation: { kind: "install_driver", label: "Install provider runtime" },
      }),
      reasons: [safeReason("driver_not_installed", msg, "blocking", redactValues)],
      fallbackAlternatives: [{ kind: "install_driver", label: "Install provider runtime" }],
    };
  }

  const linkedHintOnly =
    entry.linkedAccountHint !== undefined &&
    entry.credential?.kind !== "reusable_secret" &&
    entry.sessionBundle === undefined;

  const schemaSecretFields = extractSchemaSecretFields(
    destDriver.driver.configSchema as Schema.Codec<unknown, unknown> | undefined,
  );

  if (decision.resolution === "import_as_new") {
    const supportsMultipleInstances = destDriver.supportsMultipleInstances ?? true;
    const hasExistingSameDriver = Object.values(destination.instances).some(
      (instance) => instance.driver === entry.driver,
    );
    if (!supportsMultipleInstances && hasExistingSameDriver) {
      const msg = `Provider driver '${entry.driver}' supports only a single instance on this destination.`;
      return {
        kind: "rejected",
        archiveLocalId: entry.archiveLocalId,
        driver: entry.driver,
        resolution: "import_as_new",
        errorReason: "conflict_unresolvable",
        error: safeRedactedError("conflict_unresolvable", msg, redactValues),
        reasons: [safeReason("policy_restricted", msg, "blocking", redactValues)],
        fallbackAlternatives: [],
      };
    }

    const approvalCheck = validateApprovals(entry, decision, redactValues);
    if (!approvalCheck.ok) {
      return approvalCheck.rejected;
    }

    const credentialEvaluation = evaluateCredentialApplication({
      entry,
      decision,
      destDriver,
      linkedHintOnly,
      redactValues,
    });

    const instanceId = allocateUniqueInstanceId(
      entry.sourceInstanceIdHint ?? entry.driver,
      context.usedInstanceIds,
    );

    let driverNames = context.usedDisplayNamesByDriver.get(entry.driver);
    if (driverNames === undefined) {
      driverNames = new Set<string>();
      context.usedDisplayNamesByDriver.set(entry.driver, driverNames);
    }

    const requestedDisplayName =
      decision.displayName?.trim() ||
      entry.settings.displayName?.trim() ||
      destDriver.driver.metadata.displayName.trim() ||
      entry.driver;
    const displayName = allocateUniqueDisplayName(requestedDisplayName, driverNames);

    const applyVaultBindings = !decision.allowDisabledConfigOnly && !linkedHintOnly;
    const { config } = buildSanitizedConfig({
      baseConfig: undefined,
      entry,
      schemaSecretFields,
      vaultBindings: approvalCheck.vaultBindings,
      applyVaultBindings,
    });
    const { environment } = buildMergedEnvironment({
      existingEnvironment: undefined,
      vaultBindings: approvalCheck.vaultBindings,
      applyVaultBindings,
    });

    const enabled = decision.allowDisabledConfigOnly ? false : entry.settings.enabled;
    const instance: ProviderInstanceConfig = {
      driver: entry.driver,
      displayName,
      ...(entry.settings.accentColor !== undefined
        ? { accentColor: entry.settings.accentColor }
        : {}),
      ...(environment !== undefined ? { environment } : {}),
      enabled,
      ...(entry.settings.usageAccess !== undefined
        ? { usageAccess: entry.settings.usageAccess }
        : {}),
      ...(config !== undefined ? { config } : {}),
    };

    return {
      kind: "create",
      archiveLocalId: entry.archiveLocalId,
      driver: entry.driver,
      resolution: "import_as_new",
      instanceId,
      displayName,
      instance,
      mutation: {
        operation: "create",
        instanceId,
        instance,
      },
      disabledConfigOnly: decision.allowDisabledConfigOnly,
      linkedHintOnly,
      requiresCredentialApply: credentialEvaluation.requiresCredentialApply,
      hasRunnableCredential: credentialEvaluation.hasRunnableCredential,
      credentialFieldKeys: credentialEvaluation.credentialFieldKeys,
      approvedEndpointOrigins: approvalCheck.approvedEndpointOrigins,
      approvedVaultReferences: approvalCheck.approvedVaultReferences,
      includeWarmUpPreference:
        decision.includeWarmUpPreference && entry.warmUpPreference !== undefined,
      reasons: credentialEvaluation.reasons,
    };
  }

  // `replace` resolution
  const targetInstanceId = decision.targetInstanceId;
  if (targetInstanceId === undefined) {
    const msg = "Explicit targetInstanceId is required when resolution is 'replace'.";
    return {
      kind: "rejected",
      archiveLocalId: entry.archiveLocalId,
      driver: entry.driver,
      resolution: "replace",
      errorReason: "conflict_unresolvable",
      error: safeRedactedError("conflict_unresolvable", msg, redactValues),
      reasons: [safeReason("policy_restricted", msg, "blocking", redactValues)],
      fallbackAlternatives: [],
    };
  }

  const target = Object.hasOwn(destination.instances, targetInstanceId)
    ? destination.instances[targetInstanceId]
    : undefined;
  if (target === undefined) {
    const msg = `Target provider instance '${targetInstanceId}' does not exist on destination.`;
    return {
      kind: "rejected",
      archiveLocalId: entry.archiveLocalId,
      driver: entry.driver,
      resolution: "replace",
      targetInstanceId,
      errorReason: "conflict_unresolvable",
      error: safeRedactedError("conflict_unresolvable", msg, redactValues),
      reasons: [safeReason("policy_restricted", msg, "blocking", redactValues)],
      fallbackAlternatives: [],
    };
  }

  if (target.driver !== entry.driver) {
    const msg = `Target provider instance '${targetInstanceId}' belongs to driver '${target.driver}', not '${entry.driver}'.`;
    return {
      kind: "rejected",
      archiveLocalId: entry.archiveLocalId,
      driver: entry.driver,
      resolution: "replace",
      targetInstanceId,
      errorReason: "conflict_unresolvable",
      error: safeRedactedError("conflict_unresolvable", msg, redactValues),
      reasons: [safeReason("policy_restricted", msg, "blocking", redactValues)],
      fallbackAlternatives: [],
    };
  }

  if (context.claimedReplaceTargets.has(targetInstanceId)) {
    const msg = `Target provider instance '${targetInstanceId}' was already targeted by an earlier decision in this batch.`;
    return {
      kind: "rejected",
      archiveLocalId: entry.archiveLocalId,
      driver: entry.driver,
      resolution: "replace",
      targetInstanceId,
      errorReason: "conflict_unresolvable",
      error: safeRedactedError("conflict_unresolvable", msg, redactValues),
      reasons: [safeReason("policy_restricted", msg, "blocking", redactValues)],
      fallbackAlternatives: [],
    };
  }

  const targetState = readInstanceState(context.instanceStates, targetInstanceId);
  if (
    targetState?.isActive === true ||
    targetState?.isBusy === true ||
    targetState?.hasActiveSessions === true
  ) {
    const msg = `Target provider instance '${targetInstanceId}' is currently active or busy and cannot be replaced.`;
    return {
      kind: "rejected",
      archiveLocalId: entry.archiveLocalId,
      driver: entry.driver,
      resolution: "replace",
      targetInstanceId,
      errorReason: "target_busy",
      error: safeRedactedError("target_busy", msg, redactValues, { retryable: true }),
      reasons: [safeReason("policy_restricted", msg, "blocking", redactValues)],
      fallbackAlternatives: [{ kind: "retry", label: "Retry after active runs finish" }],
    };
  }

  const targetBindingKey = targetState?.credentialBindingKey?.trim();
  const hasSharedBindingKey =
    targetBindingKey !== undefined &&
    targetBindingKey.length > 0 &&
    (context.bindingKeyCounts.get(targetBindingKey) ?? 0) > 1;

  if (
    targetState?.hasSharedBinding === true ||
    targetState?.hasSharedCredentialBinding === true ||
    targetState?.hasLinkedGrants === true ||
    targetState?.isActiveOrShared === true ||
    hasSharedBindingKey
  ) {
    const msg = `Target provider instance '${targetInstanceId}' shares a credential binding or linked grant with another instance and cannot be replaced.`;
    return {
      kind: "rejected",
      archiveLocalId: entry.archiveLocalId,
      driver: entry.driver,
      resolution: "replace",
      targetInstanceId,
      errorReason: "conflict_unresolvable",
      error: safeRedactedError("conflict_unresolvable", msg, redactValues),
      reasons: [safeReason("policy_restricted", msg, "blocking", redactValues)],
      fallbackAlternatives: [
        { kind: "sign_in", label: "Sign in on a separate new instance" },
        { kind: "config_only_import", label: "Import safe configuration as new" },
      ],
    };
  }

  const identityComparison = compareIdentityHints(entry.identityHint, targetState?.identityHint);
  if (identityComparison === "mismatch") {
    const msg = `Verified provider identity on target '${targetInstanceId}' differs from the archive entry; replacement is blocked to preserve existing threads.`;
    return {
      kind: "rejected",
      archiveLocalId: entry.archiveLocalId,
      driver: entry.driver,
      resolution: "replace",
      targetInstanceId,
      errorReason: "conflict_unresolvable",
      error: safeRedactedError("conflict_unresolvable", msg, redactValues),
      reasons: [safeReason("policy_restricted", msg, "blocking", redactValues)],
      fallbackAlternatives: [{ kind: "sign_in", label: "Create a separate new instance" }],
    };
  }

  const approvalCheck = validateApprovals(entry, decision, redactValues);
  if (!approvalCheck.ok) {
    return approvalCheck.rejected;
  }

  context.claimedReplaceTargets.add(targetInstanceId);

  const credentialEvaluation = evaluateCredentialApplication({
    entry,
    decision,
    destDriver,
    linkedHintOnly,
    redactValues,
  });

  // Check display name collisions against other instances of the same driver (excluding target).
  const otherDriverNames = new Set<string>();
  for (const [rawId, other] of Object.entries(destination.instances)) {
    if (rawId === targetInstanceId || other.driver !== entry.driver) continue;
    const key = normalizeDisplayNameKey(other.displayName);
    if (key !== undefined) otherDriverNames.add(key);
  }
  const trackedDriverNames = context.usedDisplayNamesByDriver.get(entry.driver);
  if (trackedDriverNames !== undefined) {
    const targetOldKey = normalizeDisplayNameKey(target.displayName);
    for (const key of trackedDriverNames) {
      if (key !== targetOldKey) {
        otherDriverNames.add(key);
      }
    }
  }

  const desiredDisplayName =
    decision.displayName?.trim() ||
    entry.settings.displayName?.trim() ||
    target.displayName?.trim();
  const resolvedDisplayName =
    desiredDisplayName !== undefined && desiredDisplayName.length > 0
      ? allocateUniqueDisplayName(desiredDisplayName, otherDriverNames)
      : undefined;

  if (resolvedDisplayName !== undefined) {
    let driverNames = context.usedDisplayNamesByDriver.get(entry.driver);
    if (driverNames === undefined) {
      driverNames = new Set<string>();
      context.usedDisplayNamesByDriver.set(entry.driver, driverNames);
    }
    driverNames.add(resolvedDisplayName.toLowerCase());
  }

  const applyVaultBindings = !decision.allowDisabledConfigOnly && !linkedHintOnly;
  const { config, preservedConfigKeys } = buildSanitizedConfig({
    baseConfig: target.config,
    entry,
    schemaSecretFields,
    vaultBindings: approvalCheck.vaultBindings,
    applyVaultBindings,
  });
  const { environment, preservedEnvVarNames, overwrittenEnvVarNames } = buildMergedEnvironment({
    existingEnvironment: target.environment,
    vaultBindings: approvalCheck.vaultBindings,
    applyVaultBindings,
    pendingCredentialFieldKeys: credentialEvaluation.requiresCredentialApply
      ? credentialEvaluation.credentialFieldKeys
      : [],
  });

  const accentColor = entry.settings.accentColor ?? target.accentColor;
  const enabled = decision.allowDisabledConfigOnly ? false : entry.settings.enabled;

  // Target's local usageAccess permission is always preserved across replacement.
  const instance: ProviderInstanceConfig = {
    driver: target.driver,
    ...(resolvedDisplayName !== undefined ? { displayName: resolvedDisplayName } : {}),
    ...(accentColor !== undefined ? { accentColor } : {}),
    ...(environment !== undefined ? { environment } : {}),
    enabled,
    ...(target.usageAccess !== undefined ? { usageAccess: target.usageAccess } : {}),
    ...(config !== undefined ? { config } : {}),
  };

  return {
    kind: "replace",
    archiveLocalId: entry.archiveLocalId,
    driver: target.driver,
    resolution: "replace",
    targetInstanceId,
    instanceId: targetInstanceId,
    displayName:
      resolvedDisplayName ?? destDriver.driver.metadata.displayName.trim() ?? target.driver,
    instance,
    mutation: {
      operation: "upsert",
      instanceId: targetInstanceId,
      instance,
    },
    preserved: {
      ...(target.usageAccess !== undefined ? { usageAccess: target.usageAccess } : {}),
      preservedConfigKeys,
      preservedEnvVarNames,
      overwrittenEnvVarNames,
      threadAssociationsPreserved: true,
    },
    disabledConfigOnly: decision.allowDisabledConfigOnly,
    linkedHintOnly,
    requiresCredentialApply: credentialEvaluation.requiresCredentialApply,
    hasRunnableCredential: credentialEvaluation.hasRunnableCredential,
    credentialFieldKeys: credentialEvaluation.credentialFieldKeys,
    approvedEndpointOrigins: approvalCheck.approvedEndpointOrigins,
    approvedVaultReferences: approvalCheck.approvedVaultReferences,
    includeWarmUpPreference:
      decision.includeWarmUpPreference && entry.warmUpPreference !== undefined,
    reasons: credentialEvaluation.reasons,
  };
}

/**
 * Applies a single `PlannedImportAction` deterministically to a `ProviderInstanceConfigMap`,
 * returning the updated map without mutating unrelated instances.
 */
export function applyPlannedInstanceMutation(
  currentMap: ProviderInstanceConfigMap,
  action: PlannedImportAction,
): ProviderInstanceConfigMap {
  if (action.kind === "skip" || action.kind === "rejected") {
    return currentMap;
  }

  if (action.kind === "create") {
    if (Object.hasOwn(currentMap, action.instanceId)) {
      throw new Error(
        `Cannot apply create mutation: instance '${action.instanceId}' already exists.`,
      );
    }
    return {
      ...currentMap,
      [action.instanceId]: action.instance,
    };
  }

  if (!Object.hasOwn(currentMap, action.targetInstanceId)) {
    throw new Error(
      `Cannot apply replace mutation: target instance '${action.targetInstanceId}' does not exist.`,
    );
  }
  return {
    ...currentMap,
    [action.targetInstanceId]: action.instance,
  };
}

/** Applies a sequence of `PlannedImportAction`s to a `ProviderInstanceConfigMap`. */
function applyPlannedInstanceMutations(
  currentMap: ProviderInstanceConfigMap,
  actions: ReadonlyArray<PlannedImportAction>,
): ProviderInstanceConfigMap {
  let next = currentMap;
  for (const action of actions) {
    next = applyPlannedInstanceMutation(next, action);
  }
  return next;
}

/** Plans a single `(entry, decision)` import against destination state. */
export function planPortabilityEntryImport(
  input: PlanPortabilityEntryImportInput,
): PlannedImportAction {
  const context = createPlanningContext(input.destination);
  return planSingleEntryWithContext(input.entry, input.decision, input.destination, context);
}

/**
 * Plans a batch of archive entries and commit decisions sequentially, guaranteeing unique
 * `ProviderInstanceId` and display-name allocations across all entries in the batch.
 */
export function planPortabilityImportBatch(
  input: PlanPortabilityImportBatchInput,
): PlannedImportBatch {
  const context = createPlanningContext(input.destination);
  const entriesByLocalId = new Map<string, PortabilityArchiveEntry>();
  for (const entry of input.entries) {
    entriesByLocalId.set(entry.archiveLocalId, entry);
  }

  const seenDecisionIds = new Set<string>();
  const actions: Array<PlannedImportAction> = [];

  for (const decision of input.decisions) {
    const entry = entriesByLocalId.get(decision.archiveLocalId);
    if (entry === undefined) {
      const msg = `Archive entry '${decision.archiveLocalId}' was not found in the inspected archive.`;
      actions.push({
        kind: "rejected",
        archiveLocalId: decision.archiveLocalId,
        driver: "codex" as ProviderDriverKind,
        resolution: decision.resolution,
        ...(decision.targetInstanceId !== undefined
          ? { targetInstanceId: decision.targetInstanceId }
          : {}),
        errorReason: "invalid_archive",
        error: safeRedactedError("invalid_archive", msg, []),
        reasons: [safeReason("policy_restricted", msg, "blocking", [])],
        fallbackAlternatives: [],
      });
      continue;
    }

    if (seenDecisionIds.has(decision.archiveLocalId)) {
      const redactValues = collectRedactValues(entry);
      const msg = `Duplicate commit decision for archive entry '${decision.archiveLocalId}'.`;
      actions.push({
        kind: "rejected",
        archiveLocalId: decision.archiveLocalId,
        driver: entry.driver,
        resolution: decision.resolution,
        ...(decision.targetInstanceId !== undefined
          ? { targetInstanceId: decision.targetInstanceId }
          : {}),
        errorReason: "conflict_unresolvable",
        error: safeRedactedError("conflict_unresolvable", msg, redactValues),
        reasons: [safeReason("policy_restricted", msg, "blocking", redactValues)],
        fallbackAlternatives: [],
      });
      continue;
    }

    seenDecisionIds.add(decision.archiveLocalId);
    actions.push(planSingleEntryWithContext(entry, decision, input.destination, context));
  }

  const nextInstances = applyPlannedInstanceMutations(input.destination.instances, actions);
  const mutations: Array<ProviderInstanceMutation> = [];
  for (const action of actions) {
    if (action.kind === "create" || action.kind === "replace") {
      mutations.push(action.mutation);
    }
  }

  return {
    actions,
    nextInstances,
    mutations,
  };
}

const planPortabilityEntryImportEffect = Effect.fn("PortabilityImportPlanner.planEntry")(function* (
  input: PlanPortabilityEntryImportInput,
) {
  return yield* Effect.sync(() => planPortabilityEntryImport(input));
});

const planPortabilityImportBatchEffect = Effect.fn("PortabilityImportPlanner.planBatch")(function* (
  input: PlanPortabilityImportBatchInput,
) {
  return yield* Effect.sync(() => planPortabilityImportBatch(input));
});

const applyPlannedInstanceMutationEffect = Effect.fn("PortabilityImportPlanner.applyMutation")(
  function* (currentMap: ProviderInstanceConfigMap, action: PlannedImportAction) {
    return yield* Effect.sync(() => applyPlannedInstanceMutation(currentMap, action));
  },
);

const applyPlannedInstanceMutationsEffect = Effect.fn("PortabilityImportPlanner.applyMutations")(
  function* (currentMap: ProviderInstanceConfigMap, actions: ReadonlyArray<PlannedImportAction>) {
    return yield* Effect.sync(() => applyPlannedInstanceMutations(currentMap, actions));
  },
);

export class PortabilityImportPlanner extends Context.Service<
  PortabilityImportPlanner,
  {
    readonly planEntry: (
      input: PlanPortabilityEntryImportInput,
    ) => Effect.Effect<PlannedImportAction>;
    readonly planBatch: (
      input: PlanPortabilityImportBatchInput,
    ) => Effect.Effect<PlannedImportBatch>;
    readonly applyMutation: (
      currentMap: ProviderInstanceConfigMap,
      action: PlannedImportAction,
    ) => Effect.Effect<ProviderInstanceConfigMap>;
    readonly applyMutations: (
      currentMap: ProviderInstanceConfigMap,
      actions: ReadonlyArray<PlannedImportAction>,
    ) => Effect.Effect<ProviderInstanceConfigMap>;
  }
>()("t3/provider/portability/importPlanner/PortabilityImportPlanner") {}

export const layer = Layer.succeed(
  PortabilityImportPlanner,
  PortabilityImportPlanner.of({
    planEntry: planPortabilityEntryImportEffect,
    planBatch: planPortabilityImportBatchEffect,
    applyMutation: applyPlannedInstanceMutationEffect,
    applyMutations: applyPlannedInstanceMutationsEffect,
  }),
);
