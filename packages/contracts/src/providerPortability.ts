import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

import { AuthGrantScope } from "./auth.ts";
import {
  AuthSessionId,
  EnvironmentId,
  IsoDateTime,
  NonNegativeInt,
  PositiveInt,
  ProjectId,
  RunId,
  ThreadId,
  TrimmedNonEmptyString,
  TurnId,
} from "./baseSchemas.ts";
import { ProviderOptionSelection } from "./model.ts";
import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
  ProviderUsageAccess,
} from "./providerInstance.ts";
import { RuntimeMode } from "./providerPolicy.ts";
import { SecretProviderId, SecretReference, SecretReferencePath } from "./secretReference.ts";
import { WarmUpPrompt } from "./warmUp.ts";

// ── Archive Format Framing, Version & Envelope Bounds ──

export const T3_ACCOUNTS_FORMAT_VERSION = 1 as const;
export const T3_ACCOUNTS_FILE_EXTENSION = ".t3accounts" as const;
export const T3_ACCOUNTS_MAGIC = "T3ACCOUNTS" as const;

export const T3_ACCOUNTS_MAX_ARCHIVE_BYTES = 8 * 1024 * 1024;
export const T3_ACCOUNTS_MAX_HEADER_BYTES = 16 * 1024;
export const T3_ACCOUNTS_MAX_ENTRIES = 128;
export const T3_ACCOUNTS_MAX_ENTRY_BYTES = 512 * 1024;
export const T3_ACCOUNTS_MAX_AUTH_FILE_BYTES = 128 * 1024;
export const T3_ACCOUNTS_MAX_AUTH_FILES_PER_ENTRY = 8;
export const T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS = 2;
export const T3_ACCOUNTS_MIN_PASSWORD_LENGTH = 8;
export const T3_ACCOUNTS_MAX_PASSWORD_LENGTH = 1024;

export const T3_ACCOUNTS_KDF_MIN_N = 16_384;
export const T3_ACCOUNTS_KDF_MAX_N = 131_072;
export const T3_ACCOUNTS_KDF_MAX_R = 16;
export const T3_ACCOUNTS_KDF_MAX_P = 4;
export const T3_ACCOUNTS_KDF_KEY_BYTES = 32;
export const T3_ACCOUNTS_KDF_MAX_MEMORY_BYTES = 128 * 1024 * 1024;
export const T3_ACCOUNTS_AEAD_IV_BYTES = 12;
export const T3_ACCOUNTS_AEAD_TAG_BYTES = 16;

// Base64 expansion upper bound for ciphertext transport.
const MAX_ARCHIVE_BASE64_CHARS = Math.ceil(T3_ACCOUNTS_MAX_ARCHIVE_BYTES / 3) * 4 + 64;
const BASE64_OR_URL_PATTERN = /^[A-Za-z0-9+/_-]+={0,2}$/;
const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/;
const ORIGIN_PATTERN = /^https?:\/\/[^/\s?#]+$/i;

export const PortabilityArchiveFormatVersion = Schema.Literal(T3_ACCOUNTS_FORMAT_VERSION);
export type PortabilityArchiveFormatVersion = typeof PortabilityArchiveFormatVersion.Type;

export const PortabilityArchiveLocalId = TrimmedNonEmptyString.check(Schema.isMaxLength(64)).pipe(
  Schema.brand("PortabilityArchiveLocalId"),
);
export type PortabilityArchiveLocalId = typeof PortabilityArchiveLocalId.Type;

export const PortabilityReviewId = TrimmedNonEmptyString.check(Schema.isMaxLength(128)).pipe(
  Schema.brand("PortabilityReviewId"),
);
export type PortabilityReviewId = typeof PortabilityReviewId.Type;

export const PortabilityOperationId = TrimmedNonEmptyString.check(Schema.isMaxLength(128)).pipe(
  Schema.brand("PortabilityOperationId"),
);
export type PortabilityOperationId = typeof PortabilityOperationId.Type;

export const PortabilityTransferId = TrimmedNonEmptyString.check(Schema.isMaxLength(128)).pipe(
  Schema.brand("PortabilityTransferId"),
);
export type PortabilityTransferId = typeof PortabilityTransferId.Type;

export const LinkedAccountGrantId = TrimmedNonEmptyString.check(Schema.isMaxLength(128)).pipe(
  Schema.brand("LinkedAccountGrantId"),
);
export type LinkedAccountGrantId = typeof LinkedAccountGrantId.Type;

export const ArchiveDigest = Schema.String.check(Schema.isPattern(SHA256_HEX_PATTERN)).pipe(
  Schema.brand("ArchiveDigest"),
);
export type ArchiveDigest = typeof ArchiveDigest.Type;

const isPowerOfTwo = (value: number): boolean => value > 0 && (value & (value - 1)) === 0;

export const PortabilityKdfParams = Schema.Struct({
  algorithm: Schema.Literal("scrypt"),
  costN: Schema.Int.check(
    Schema.isBetween({ minimum: T3_ACCOUNTS_KDF_MIN_N, maximum: T3_ACCOUNTS_KDF_MAX_N }),
    Schema.makeFilter(isPowerOfTwo, { expected: "a power of two scrypt cost N" }),
  ),
  blockSizeR: Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: T3_ACCOUNTS_KDF_MAX_R })),
  parallelizationP: Schema.Int.check(
    Schema.isBetween({ minimum: 1, maximum: T3_ACCOUNTS_KDF_MAX_P }),
  ),
  keyLengthBytes: Schema.Literal(T3_ACCOUNTS_KDF_KEY_BYTES),
  salt: TrimmedNonEmptyString.check(
    Schema.isMinLength(16),
    Schema.isMaxLength(128),
    Schema.isPattern(BASE64_OR_URL_PATTERN),
  ),
}).check(
  Schema.makeFilter(
    (params) =>
      128 * params.costN * params.blockSizeR * params.parallelizationP <=
        T3_ACCOUNTS_KDF_MAX_MEMORY_BYTES || "scrypt parameters exceed maximum memory budget",
  ),
);
export type PortabilityKdfParams = typeof PortabilityKdfParams.Type;

export const PortabilityAeadParams = Schema.Struct({
  algorithm: Schema.Literal("aes-256-gcm"),
  iv: TrimmedNonEmptyString.check(
    Schema.isMinLength(16),
    Schema.isMaxLength(32),
    Schema.isPattern(BASE64_OR_URL_PATTERN),
  ),
  authTag: TrimmedNonEmptyString.check(
    Schema.isMinLength(20),
    Schema.isMaxLength(32),
    Schema.isPattern(BASE64_OR_URL_PATTERN),
  ),
});
export type PortabilityAeadParams = typeof PortabilityAeadParams.Type;

/** Public archive framing authenticated as AAD; contains cryptographic parameters only, never account metadata. */
export const PortabilityArchiveHeader = Schema.Struct({
  magic: Schema.Literal(T3_ACCOUNTS_MAGIC),
  version: PortabilityArchiveFormatVersion,
  kdf: PortabilityKdfParams,
  aead: PortabilityAeadParams,
  ciphertextLength: PositiveInt.check(Schema.isLessThanOrEqualTo(T3_ACCOUNTS_MAX_ARCHIVE_BYTES)),
});
export type PortabilityArchiveHeader = typeof PortabilityArchiveHeader.Type;

/** Wire/file representation of an encrypted `.t3accounts` archive; never returned by public status schemas. */
export const PortabilityArchiveEnvelope = Schema.Struct({
  header: PortabilityArchiveHeader,
  ciphertext: TrimmedNonEmptyString.check(
    Schema.isMaxLength(MAX_ARCHIVE_BASE64_CHARS),
    Schema.isPattern(BASE64_OR_URL_PATTERN),
  ),
});
export type PortabilityArchiveEnvelope = typeof PortabilityArchiveEnvelope.Type;

// ── Portability & Eligibility Descriptors ──

export const PortabilityCredentialOwner = Schema.Literals([
  "t3",
  "provider",
  "env",
  "vault",
  "none",
]);
export type PortabilityCredentialOwner = typeof PortabilityCredentialOwner.Type;

export const PortabilityDisposition = Schema.Literals([
  "independent_reusable",
  "single_owner_handoff",
  "external_sign_in_required",
  "config_only",
  "expired",
  "unavailable",
  "uninstalled_driver",
]);
export type PortabilityDisposition = typeof PortabilityDisposition.Type;

export const LinkedExecutionMode = Schema.Literals(["host", "local_host_auth"]);
export type LinkedExecutionMode = typeof LinkedExecutionMode.Type;

export const PortabilityReasonCode = Schema.Literals([
  "reusable_credential_supported",
  "undeclared_driver_default",
  "provider_external_login",
  "concurrent_oauth_prohibited",
  "single_owner_exchange_only",
  "credential_expired",
  "credential_unverified",
  "driver_not_installed",
  "vault_reference_unresolved",
  "local_execution_unsupported",
  "local_execution_supported",
  "endpoint_review_required",
  "ambient_credential_excluded",
  "full_session_rotating_warning",
  "full_session_files_included",
  "resolved_vault_secret_included",
  "os_keychain_not_portable",
  "missing_runtime",
  "policy_restricted",
]);
export type PortabilityReasonCode = typeof PortabilityReasonCode.Type;

export const PortabilityReasonDetail = Schema.Struct({
  code: PortabilityReasonCode,
  message: TrimmedNonEmptyString.check(Schema.isMaxLength(512)),
  severity: Schema.Literals(["info", "warning", "blocking"]).pipe(
    Schema.withDecodingDefault(Effect.succeed("info" as const)),
  ),
});
export type PortabilityReasonDetail = typeof PortabilityReasonDetail.Type;

export const PortabilityFallbackAlternativeKind = Schema.Literals([
  "sign_in",
  "single_owner_handoff",
  "link_account",
  "config_only_import",
  "install_driver",
  "bind_secret_reference",
  "retry",
]);
export type PortabilityFallbackAlternativeKind = typeof PortabilityFallbackAlternativeKind.Type;

export const PortabilityFallbackAlternative = Schema.Struct({
  kind: PortabilityFallbackAlternativeKind,
  label: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  description: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(512))),
  supportedExecutionModes: Schema.optionalKey(Schema.Array(LinkedExecutionMode)),
});
export type PortabilityFallbackAlternative = typeof PortabilityFallbackAlternative.Type;

export const PortabilityIdentityHint = Schema.Struct({
  accountEmail: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
  subject: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
  workspaceId: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
  profileId: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
});
export type PortabilityIdentityHint = typeof PortabilityIdentityHint.Type;

export const PortabilityEnvironmentHint = Schema.Struct({
  environmentId: Schema.optionalKey(EnvironmentId),
  label: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  os: Schema.optionalKey(Schema.Literals(["darwin", "linux", "windows", "unknown"])),
});
export type PortabilityEnvironmentHint = typeof PortabilityEnvironmentHint.Type;

export const PortabilityMethodEligibility = Schema.Struct({
  methodId: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  methodName: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  credentialOwner: PortabilityCredentialOwner,
  disposition: PortabilityDisposition,
  canExportConfig: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(true))),
  canExportCredential: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  canExportSecretReference: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  requiresSingleOwnerHandoff: Schema.Boolean.pipe(
    Schema.withDecodingDefault(Effect.succeed(false)),
  ),
  supportedExecutionModes: Schema.Array(LinkedExecutionMode).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  reasons: Schema.Array(PortabilityReasonDetail).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  fallbackAlternatives: Schema.Array(PortabilityFallbackAlternative).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type PortabilityMethodEligibility = typeof PortabilityMethodEligibility.Type;

export const PortabilityAccountEligibility = Schema.Struct({
  instanceId: ProviderInstanceId,
  driver: ProviderDriverKind,
  displayName: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  authMethodId: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  disposition: PortabilityDisposition,
  canExportConfig: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(true))),
  canExportCredential: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  canExportSecretReference: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  canExportFullSession: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  canResolveVaultSecrets: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  fullSessionRequiresRotatingWarning: Schema.Boolean.pipe(
    Schema.withDecodingDefault(Effect.succeed(false)),
  ),
  fullSessionNote: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
  canIncludeWarmUp: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  supportedExecutionModes: Schema.Array(LinkedExecutionMode).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  reasons: Schema.Array(PortabilityReasonDetail).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  fallbackAlternatives: Schema.Array(PortabilityFallbackAlternative).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  methods: Schema.Array(PortabilityMethodEligibility).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  identityHint: Schema.optionalKey(PortabilityIdentityHint),
  hasEndpointReviewItem: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  hasVaultReference: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
});
export type PortabilityAccountEligibility = typeof PortabilityAccountEligibility.Type;

export const PortabilityEligibilityListResult = Schema.Struct({
  environmentId: EnvironmentId,
  accounts: Schema.Array(PortabilityAccountEligibility),
});
export type PortabilityEligibilityListResult = typeof PortabilityEligibilityListResult.Type;

// ── Decrypted Archive Payload & Entries (In-Memory Only) ──

export const PortabilityEndpointDescriptor = Schema.Struct({
  origin: TrimmedNonEmptyString.check(Schema.isMaxLength(512), Schema.isPattern(ORIGIN_PATTERN)),
  kind: Schema.Literals(["local_service", "external_server", "custom_base_url", "router"]),
});
export type PortabilityEndpointDescriptor = typeof PortabilityEndpointDescriptor.Type;

export const PortabilityPortableOptionValue = Schema.Union([
  Schema.String.check(Schema.isMaxLength(1024)),
  Schema.Boolean,
  Schema.Finite,
]);
export type PortabilityPortableOptionValue = typeof PortabilityPortableOptionValue.Type;

/** Safe portable settings; excludes launch commands, paths, permissions, and arbitrary env vars. */
export const PortabilitySafeSettings = Schema.Struct({
  displayName: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  accentColor: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(64))),
  enabled: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(true))),
  usageAccess: Schema.optionalKey(ProviderUsageAccess),
  defaultModel: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
  modelOptions: Schema.optionalKey(
    Schema.Array(ProviderOptionSelection).check(Schema.isMaxLength(64)),
  ),
  customModels: Schema.optionalKey(
    Schema.Array(TrimmedNonEmptyString.check(Schema.isMaxLength(256))).check(
      Schema.isMaxLength(128),
    ),
  ),
  endpoint: Schema.optionalKey(PortabilityEndpointDescriptor),
  portableOptions: Schema.optionalKey(
    Schema.Record(
      TrimmedNonEmptyString.check(Schema.isMaxLength(64)),
      PortabilityPortableOptionValue,
    ).check(Schema.isMaxProperties(32)),
  ),
});
export type PortabilitySafeSettings = typeof PortabilitySafeSettings.Type;

export const PortabilityExportedSecretReference = Schema.Struct({
  reference: SecretReference,
  targetField: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  envVarName: Schema.optionalKey(ProviderInstanceEnvironmentVariableName),
});
export type PortabilityExportedSecretReference = typeof PortabilityExportedSecretReference.Type;

export const PortabilityAuthFileTargetRoot = Schema.Literals([
  "provider_home",
  "xdg_data",
  "xdg_config",
  "user_home",
]);
export type PortabilityAuthFileTargetRoot = typeof PortabilityAuthFileTargetRoot.Type;

const MAX_AUTH_FILE_BASE64_CHARS = Math.ceil(T3_ACCOUNTS_MAX_AUTH_FILE_BYTES / 3) * 4 + 16;

export function isSafeRelativeAuthPath(value: string): boolean {
  if (value.length === 0 || value.length > 256) return false;
  if (value.startsWith("/") || value.startsWith("\\") || value.startsWith("~")) return false;
  if (value.includes("\\") || value.includes("\0") || value.includes(":")) return false;
  const segments = value.split("/");
  if (segments.length === 0) return false;
  return segments.every(
    (segment) =>
      segment.length > 0 && segment !== "." && segment !== ".." && segment.trim() === segment,
  );
}

/** Auth file payload captured only inside an encrypted archive with explicit full-session opt-in. */
export const PortabilityExportedAuthFile = Schema.Struct({
  relativePath: TrimmedNonEmptyString.check(
    Schema.isMaxLength(256),
    Schema.makeFilter(isSafeRelativeAuthPath, {
      expected: "a safe relative auth file path without traversal segments",
    }),
  ),
  targetRoot: PortabilityAuthFileTargetRoot,
  contentBase64: TrimmedNonEmptyString.check(
    Schema.isMaxLength(MAX_AUTH_FILE_BASE64_CHARS),
    Schema.isPattern(BASE64_OR_URL_PATTERN),
  ),
  mode: Schema.optionalKey(Schema.Int.check(Schema.isBetween({ minimum: 0o400, maximum: 0o777 }))),
});
export type PortabilityExportedAuthFile = typeof PortabilityExportedAuthFile.Type;

/** Snapshot of a resolved vault secret; only stored inside an encrypted archive on explicit opt-in. */
export const PortabilityExportedResolvedSecret = Schema.Struct({
  reference: SecretReference,
  targetField: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  envVarName: Schema.optionalKey(ProviderInstanceEnvironmentVariableName),
  value: TrimmedNonEmptyString.check(Schema.isMaxLength(16_384)),
});
export type PortabilityExportedResolvedSecret = typeof PortabilityExportedResolvedSecret.Type;

/** Opt-in encrypted full-session bundle for login-free restore across devices. */
export const PortabilityFullSessionBundle = Schema.Struct({
  authFiles: Schema.optionalKey(
    Schema.Array(PortabilityExportedAuthFile).check(
      Schema.isMaxLength(T3_ACCOUNTS_MAX_AUTH_FILES_PER_ENTRY),
    ),
  ),
  envVars: Schema.optionalKey(
    Schema.Record(
      TrimmedNonEmptyString.check(Schema.isMaxLength(64)),
      TrimmedNonEmptyString.check(Schema.isMaxLength(16_384)),
    ).check(Schema.isMaxProperties(16)),
  ),
  configFields: Schema.optionalKey(
    Schema.Record(
      TrimmedNonEmptyString.check(Schema.isMaxLength(64)),
      TrimmedNonEmptyString.check(Schema.isMaxLength(16_384)),
    ).check(Schema.isMaxProperties(16)),
  ),
  resolvedSecrets: Schema.optionalKey(
    Schema.Array(PortabilityExportedResolvedSecret).check(Schema.isMaxLength(16)),
  ),
  rotatingSession: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  warnings: Schema.Array(TrimmedNonEmptyString.check(Schema.isMaxLength(256))).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type PortabilityFullSessionBundle = typeof PortabilityFullSessionBundle.Type;

/** Secret-bearing archive credential union; decrypted in server memory only, never in public schemas. */
export const PortabilityExportedCredential = Schema.Union([
  Schema.Struct({
    kind: Schema.Literal("reusable_secret"),
    fields: Schema.Record(
      TrimmedNonEmptyString.check(Schema.isMaxLength(64)),
      TrimmedNonEmptyString.check(Schema.isMaxLength(16_384)),
    ).check(Schema.isMaxProperties(16)),
  }),
  Schema.Struct({
    kind: Schema.Literal("external_reference"),
    reference: SecretReference,
    targetField: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
    envVarName: Schema.optionalKey(ProviderInstanceEnvironmentVariableName),
  }),
  Schema.Struct({
    kind: Schema.Literal("config_only"),
  }),
]);
export type PortabilityExportedCredential = typeof PortabilityExportedCredential.Type;

/** Hint-only reference to a host account; importing it grants no authority without host approval. */
export const PortabilityLinkedAccountHint = Schema.Struct({
  hostEnvironmentId: EnvironmentId,
  hostLabel: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  accountHint: TrimmedNonEmptyString.check(Schema.isMaxLength(256)),
  sourceInstanceId: Schema.optionalKey(ProviderInstanceId),
  suggestedModes: Schema.Array(LinkedExecutionMode).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type PortabilityLinkedAccountHint = typeof PortabilityLinkedAccountHint.Type;

/** Warm-up preference carried in an archive without run history, errors, or active timers. */
export const PortabilityWarmUpEntryPreference = Schema.Struct({
  model: TrimmedNonEmptyString.check(Schema.isMaxLength(256)),
  selected: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  warmOnStart: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  warmEvery5h: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  sortOrder: Schema.optionalKey(NonNegativeInt),
});
export type PortabilityWarmUpEntryPreference = typeof PortabilityWarmUpEntryPreference.Type;

export const PortabilityArchiveWarmUpBundle = Schema.Struct({
  sharedPrompt: Schema.optionalKey(WarmUpPrompt),
});
export type PortabilityArchiveWarmUpBundle = typeof PortabilityArchiveWarmUpBundle.Type;

export const PortabilityArchiveEntry = Schema.Struct({
  archiveLocalId: PortabilityArchiveLocalId,
  driver: ProviderDriverKind,
  sourceInstanceIdHint: Schema.optionalKey(ProviderInstanceId),
  authMethodId: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  credentialOwner: PortabilityCredentialOwner.pipe(
    Schema.withDecodingDefault(Effect.succeed("none" as const)),
  ),
  settings: PortabilitySafeSettings,
  identityHint: Schema.optionalKey(PortabilityIdentityHint),
  credential: Schema.optionalKey(PortabilityExportedCredential),
  secretReferences: Schema.optionalKey(
    Schema.Array(PortabilityExportedSecretReference).check(Schema.isMaxLength(16)),
  ),
  sessionBundle: Schema.optionalKey(PortabilityFullSessionBundle),
  linkedAccountHint: Schema.optionalKey(PortabilityLinkedAccountHint),
  warmUpPreference: Schema.optionalKey(PortabilityWarmUpEntryPreference),
});
export type PortabilityArchiveEntry = typeof PortabilityArchiveEntry.Type;

export const PortabilityArchivePayload = Schema.Struct({
  version: PortabilityArchiveFormatVersion,
  exportedAt: IsoDateTime,
  sourceEnvironmentHint: Schema.optionalKey(PortabilityEnvironmentHint),
  entries: Schema.Array(PortabilityArchiveEntry).check(Schema.isMaxLength(T3_ACCOUNTS_MAX_ENTRIES)),
  warmUp: Schema.optionalKey(PortabilityArchiveWarmUpBundle),
});
export type PortabilityArchivePayload = typeof PortabilityArchivePayload.Type;

// ── Export Selection, Request & Redacted Response Schemas ──

export const PortabilitySecretPassword = Schema.RedactedFromValue(
  TrimmedNonEmptyString.check(
    Schema.isMinLength(T3_ACCOUNTS_MIN_PASSWORD_LENGTH),
    Schema.isMaxLength(T3_ACCOUNTS_MAX_PASSWORD_LENGTH),
  ),
);
export type PortabilitySecretPassword = typeof PortabilitySecretPassword.Type;

export const PortabilityExportAccountSelection = Schema.Struct({
  instanceId: ProviderInstanceId,
  includeSettings: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(true))),
  includeCredential: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  includeSecretReferences: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  includeFullSession: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  includeResolvedVaultSecrets: Schema.Boolean.pipe(
    Schema.withDecodingDefault(Effect.succeed(false)),
  ),
  includeWarmUpPreference: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  includeLinkedHint: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
});
export type PortabilityExportAccountSelection = typeof PortabilityExportAccountSelection.Type;

export const PortabilityExportRequest = Schema.Struct({
  operationId: Schema.optionalKey(PortabilityOperationId),
  selections: Schema.NonEmptyArray(PortabilityExportAccountSelection).check(
    Schema.isMaxLength(T3_ACCOUNTS_MAX_ENTRIES),
  ),
  includeWarmUpPrompt: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  acknowledgePasswordLossWarning: Schema.Boolean.pipe(
    Schema.withDecodingDefault(Effect.succeed(false)),
  ),
  acknowledgeRotatingSessionWarning: Schema.Boolean.pipe(
    Schema.withDecodingDefault(Effect.succeed(false)),
  ),
});
export type PortabilityExportRequest = typeof PortabilityExportRequest.Type;

/** Confidential interactive export input; carries redacted password over verified routes only. */
export const PortabilityExportSecretRequest = Schema.Struct({
  ...PortabilityExportRequest.fields,
  password: PortabilitySecretPassword,
});
export type PortabilityExportSecretRequest = typeof PortabilityExportSecretRequest.Type;

export const PortabilityExportedEntrySummary = Schema.Struct({
  archiveLocalId: PortabilityArchiveLocalId,
  sourceInstanceId: ProviderInstanceId,
  driver: ProviderDriverKind,
  displayName: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  includedSettings: Schema.Boolean,
  includedCredential: Schema.Boolean,
  includedSecretReferencesCount: NonNegativeInt.pipe(Schema.withDecodingDefault(Effect.succeed(0))),
  includedFullSessionFilesCount: NonNegativeInt.pipe(Schema.withDecodingDefault(Effect.succeed(0))),
  includedAmbientEnvCount: NonNegativeInt.pipe(Schema.withDecodingDefault(Effect.succeed(0))),
  includedResolvedSecretsCount: NonNegativeInt.pipe(Schema.withDecodingDefault(Effect.succeed(0))),
  includedWarmUpPreference: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  includedLinkedHint: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  disposition: PortabilityDisposition,
  warnings: Schema.Array(PortabilityReasonDetail).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type PortabilityExportedEntrySummary = typeof PortabilityExportedEntrySummary.Type;

export const PortabilityExportStatusResult = Schema.Struct({
  operationId: PortabilityOperationId,
  environmentId: EnvironmentId,
  formatVersion: PortabilityArchiveFormatVersion,
  archiveDigest: ArchiveDigest,
  exportedAt: IsoDateTime,
  byteLength: NonNegativeInt,
  entryCount: NonNegativeInt,
  entries: Schema.Array(PortabilityExportedEntrySummary),
  containsCredentials: Schema.Boolean,
  warnings: Schema.Array(PortabilityReasonDetail).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type PortabilityExportStatusResult = typeof PortabilityExportStatusResult.Type;

// ── Inspection & Session-Bound Review Schemas ──

export const PortabilityDuplicateResolution = Schema.Literals(["skip", "import_as_new", "replace"]);
export type PortabilityDuplicateResolution = typeof PortabilityDuplicateResolution.Type;

export const PortabilityEntryCompatibilityStatus = Schema.Literals([
  "compatible",
  "compatible_with_setup",
  "uninstalled_driver",
  "unsupported_models",
  "incompatible_identity",
  "expired_credential",
  "unverifiable_credential",
  "linked_hint_only",
]);
export type PortabilityEntryCompatibilityStatus = typeof PortabilityEntryCompatibilityStatus.Type;

export const PortabilityConflictStatus = Schema.Literals([
  "none",
  "display_name_collision",
  "verified_identity_match",
  "verified_identity_mismatch",
  "target_active_or_shared",
]);
export type PortabilityConflictStatus = typeof PortabilityConflictStatus.Type;

export const PortabilityEndpointReviewItem = Schema.Struct({
  endpointOrigin: TrimmedNonEmptyString.check(
    Schema.isMaxLength(512),
    Schema.isPattern(ORIGIN_PATTERN),
  ),
  kind: Schema.Literals(["local_service", "external_server", "custom_base_url", "router"]),
  requiresExplicitApproval: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(true))),
  approved: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  warning: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(512))),
});
export type PortabilityEndpointReviewItem = typeof PortabilityEndpointReviewItem.Type;

export const PortabilityVaultReviewItem = Schema.Struct({
  secretProvider: SecretProviderId,
  referencePath: SecretReferencePath,
  targetField: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  availableOnDestination: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  requiresExplicitBinding: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(true))),
  approved: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
});
export type PortabilityVaultReviewItem = typeof PortabilityVaultReviewItem.Type;

export const PortabilityReviewBinding = Schema.Struct({
  sessionId: AuthSessionId,
  destinationEnvironmentId: EnvironmentId,
  archiveDigest: ArchiveDigest,
  instanceRevisions: Schema.Record(ProviderInstanceId, NonNegativeInt),
  destinationSettingsRevision: Schema.optionalKey(NonNegativeInt),
});
export type PortabilityReviewBinding = typeof PortabilityReviewBinding.Type;

export const PortabilityReviewEntry = Schema.Struct({
  archiveLocalId: PortabilityArchiveLocalId,
  driver: ProviderDriverKind,
  displayName: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  sourceInstanceIdHint: Schema.optionalKey(ProviderInstanceId),
  authMethodId: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  disposition: PortabilityDisposition,
  compatibility: PortabilityEntryCompatibilityStatus,
  conflictStatus: PortabilityConflictStatus,
  defaultResolution: PortabilityDuplicateResolution.pipe(
    Schema.withDecodingDefault(Effect.succeed("skip" as const)),
  ),
  allowedResolutions: Schema.Array(PortabilityDuplicateResolution).pipe(
    Schema.withDecodingDefault(Effect.sync(() => ["skip" as const])),
  ),
  suggestedTargetInstanceId: Schema.optionalKey(ProviderInstanceId),
  suggestedNewInstanceId: Schema.optionalKey(ProviderInstanceId),
  suggestedDisplayName: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  identityHint: Schema.optionalKey(PortabilityIdentityHint),
  hasCredential: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  hasFullSessionBundle: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  fullSessionFileCount: NonNegativeInt.pipe(Schema.withDecodingDefault(Effect.succeed(0))),
  hasAmbientEnvVars: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  hasResolvedVaultSecrets: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  hasRotatingSession: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  hasWarmUpPreference: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  linkedAccountHint: Schema.optionalKey(PortabilityLinkedAccountHint),
  unavailableModels: Schema.Array(TrimmedNonEmptyString).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  endpointReviewItems: Schema.Array(PortabilityEndpointReviewItem).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  vaultReviewItems: Schema.Array(PortabilityVaultReviewItem).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  reasons: Schema.Array(PortabilityReasonDetail).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  fallbackAlternatives: Schema.Array(PortabilityFallbackAlternative).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type PortabilityReviewEntry = typeof PortabilityReviewEntry.Type;

export const PortabilityWarmUpReviewSummary = Schema.Struct({
  hasSharedPrompt: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  sharedPromptDiffersFromDestination: Schema.Boolean.pipe(
    Schema.withDecodingDefault(Effect.succeed(false)),
  ),
  entryCount: NonNegativeInt.pipe(Schema.withDecodingDefault(Effect.succeed(0))),
  replaceSharedPromptDefault: Schema.Boolean.pipe(
    Schema.withDecodingDefault(Effect.succeed(false)),
  ),
  enableAutomationDefault: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
});
export type PortabilityWarmUpReviewSummary = typeof PortabilityWarmUpReviewSummary.Type;

export const PortabilityReviewStatus = Schema.Literals([
  "active",
  "committed",
  "expired",
  "cancelled",
  "stale",
]);
export type PortabilityReviewStatus = typeof PortabilityReviewStatus.Type;

export const PortabilityInspectionReview = Schema.Struct({
  reviewId: PortabilityReviewId,
  formatVersion: PortabilityArchiveFormatVersion,
  binding: PortabilityReviewBinding,
  inspectedAt: IsoDateTime,
  expiresAt: IsoDateTime,
  sourceEnvironmentHint: Schema.optionalKey(PortabilityEnvironmentHint),
  entries: Schema.Array(PortabilityReviewEntry),
  warmUp: Schema.optionalKey(PortabilityWarmUpReviewSummary),
  status: PortabilityReviewStatus,
});
export type PortabilityInspectionReview = typeof PortabilityInspectionReview.Type;

/** Confidential inspection input; never persisted or logged. */
export const PortabilityInspectSecretInput = Schema.Struct({
  archiveBytesBase64: TrimmedNonEmptyString.check(
    Schema.isMaxLength(MAX_ARCHIVE_BASE64_CHARS),
    Schema.isPattern(BASE64_OR_URL_PATTERN),
  ),
  password: PortabilitySecretPassword,
});
export type PortabilityInspectSecretInput = typeof PortabilityInspectSecretInput.Type;

export const PortabilityCancelReviewInput = Schema.Struct({
  reviewId: PortabilityReviewId,
});
export type PortabilityCancelReviewInput = typeof PortabilityCancelReviewInput.Type;

// ── Commit, Outcome & Recovery Schemas ──

export const PortabilityCommitEntryDecision = Schema.Struct({
  archiveLocalId: PortabilityArchiveLocalId,
  resolution: PortabilityDuplicateResolution,
  targetInstanceId: Schema.optionalKey(ProviderInstanceId),
  displayName: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  allowDisabledConfigOnly: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  approvedEndpointOrigins: Schema.Array(TrimmedNonEmptyString).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  approvedVaultReferences: Schema.Array(SecretReference).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  includeWarmUpPreference: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
});
export type PortabilityCommitEntryDecision = typeof PortabilityCommitEntryDecision.Type;

export const PortabilityWarmUpCommitOptions = Schema.Struct({
  mapPreferences: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  enableAutomation: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  replaceSharedPrompt: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
});
export type PortabilityWarmUpCommitOptions = typeof PortabilityWarmUpCommitOptions.Type;

export const PortabilityCommitInput = Schema.Struct({
  operationId: PortabilityOperationId,
  reviewId: PortabilityReviewId,
  expectedBinding: PortabilityReviewBinding,
  decisions: Schema.NonEmptyArray(PortabilityCommitEntryDecision).check(
    Schema.isMaxLength(T3_ACCOUNTS_MAX_ENTRIES),
  ),
  warmUp: Schema.optionalKey(PortabilityWarmUpCommitOptions),
});
export type PortabilityCommitInput = typeof PortabilityCommitInput.Type;

export const PortabilityEntryOutcomeStatus = Schema.Literals([
  "imported",
  "replaced",
  "skipped",
  "disabled_config_only",
  "failed",
  "handoff_required",
  "expired",
  "unverified",
]);
export type PortabilityEntryOutcomeStatus = typeof PortabilityEntryOutcomeStatus.Type;

export const PortabilityRedactedError = Schema.Struct({
  code: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  message: TrimmedNonEmptyString.check(Schema.isMaxLength(512)),
  retryable: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  remediation: Schema.optionalKey(PortabilityFallbackAlternative),
});
export type PortabilityRedactedError = typeof PortabilityRedactedError.Type;

export const PortabilityEntryOutcome = Schema.Struct({
  archiveLocalId: PortabilityArchiveLocalId,
  driver: ProviderDriverKind,
  status: PortabilityEntryOutcomeStatus,
  resolution: PortabilityDuplicateResolution,
  committedInstanceId: Schema.optionalKey(ProviderInstanceId),
  displayName: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  verificationStatus: Schema.Literals(["verified", "unverified", "expired", "not_applicable"]).pipe(
    Schema.withDecodingDefault(Effect.succeed("not_applicable" as const)),
  ),
  recoveryState: Schema.Literals(["complete", "rolled_back_to_prior", "requires_user_action"]).pipe(
    Schema.withDecodingDefault(Effect.succeed("complete" as const)),
  ),
  error: Schema.optionalKey(PortabilityRedactedError),
  reasons: Schema.Array(PortabilityReasonDetail).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  fallbackAlternatives: Schema.Array(PortabilityFallbackAlternative).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type PortabilityEntryOutcome = typeof PortabilityEntryOutcome.Type;

export const PortabilityWarmUpMappedEntry = Schema.Struct({
  archiveLocalId: PortabilityArchiveLocalId,
  committedInstanceId: ProviderInstanceId,
  model: TrimmedNonEmptyString.check(Schema.isMaxLength(256)),
  selected: Schema.Boolean,
  warmOnStart: Schema.Boolean,
  warmEvery5h: Schema.Boolean,
});
export type PortabilityWarmUpMappedEntry = typeof PortabilityWarmUpMappedEntry.Type;

export const PortabilityWarmUpMappingSummary = Schema.Struct({
  mappedEntries: Schema.Array(PortabilityWarmUpMappedEntry).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  skippedCount: NonNegativeInt.pipe(Schema.withDecodingDefault(Effect.succeed(0))),
  sharedPromptUpdated: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  automationEnabled: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
});
export type PortabilityWarmUpMappingSummary = typeof PortabilityWarmUpMappingSummary.Type;

export const PortabilityCommitResult = Schema.Struct({
  operationId: PortabilityOperationId,
  reviewId: PortabilityReviewId,
  environmentId: EnvironmentId,
  replayedFromIdempotency: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  committedAt: IsoDateTime,
  outcomes: Schema.Array(PortabilityEntryOutcome),
  warmUpSummary: Schema.optionalKey(PortabilityWarmUpMappingSummary),
  errors: Schema.Array(PortabilityRedactedError).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type PortabilityCommitResult = typeof PortabilityCommitResult.Type;

// ── Linked Provider Accounts Schemas ──

export const LinkedAccountGrantStatus = Schema.Literals([
  "active",
  "pending",
  "revoked",
  "expired",
  "pending_host_revocation",
  "host_offline",
  "identity_changed",
]);
export type LinkedAccountGrantStatus = typeof LinkedAccountGrantStatus.Type;

export const LinkedAccountConsumerIdentity = Schema.Struct({
  environmentId: EnvironmentId,
  label: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  peerLinkSubject: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
});
export type LinkedAccountConsumerIdentity = typeof LinkedAccountConsumerIdentity.Type;

export const LinkedProviderAccountGrant = Schema.Struct({
  grantId: LinkedAccountGrantId,
  hostEnvironmentId: EnvironmentId,
  hostLabel: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  hostInstanceId: ProviderInstanceId,
  driver: ProviderDriverKind,
  accountHint: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
  consumer: LinkedAccountConsumerIdentity,
  bindingGeneration: PositiveInt,
  allowedExecutionModes: Schema.NonEmptyArray(LinkedExecutionMode),
  scopes: Schema.Array(AuthGrantScope),
  maxRuntimeMode: Schema.optionalKey(RuntimeMode),
  status: LinkedAccountGrantStatus,
  allowOnwardDelegation: Schema.Literal(false).pipe(
    Schema.withDecodingDefault(Effect.succeed(false as const)),
  ),
  grantedAt: IsoDateTime,
  expiresAt: Schema.NullOr(IsoDateTime),
  revokedAt: Schema.optionalKey(Schema.NullOr(IsoDateTime)),
  statusReason: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(512))),
});
export type LinkedProviderAccountGrant = typeof LinkedProviderAccountGrant.Type;

export const LinkedProviderAccountReference = Schema.Struct({
  grantId: LinkedAccountGrantId,
  hostEnvironmentId: EnvironmentId,
  hostLabel: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  hostInstanceId: ProviderInstanceId,
  consumerInstanceId: ProviderInstanceId,
  driver: ProviderDriverKind,
  displayName: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  accountHint: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(256))),
  bindingGeneration: PositiveInt,
  allowedExecutionModes: Schema.Array(LinkedExecutionMode).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  preferredExecutionMode: Schema.optionalKey(LinkedExecutionMode),
  status: LinkedAccountGrantStatus,
  lastVerifiedAt: Schema.optionalKey(Schema.NullOr(IsoDateTime)),
  lastError: Schema.optionalKey(PortabilityRedactedError),
});
export type LinkedProviderAccountReference = typeof LinkedProviderAccountReference.Type;

export const LinkedExecutionLocationDisclosure = Schema.Struct({
  grantId: LinkedAccountGrantId,
  selectedMode: LinkedExecutionMode,
  availableModes: Schema.Array(LinkedExecutionMode),
  hostEnvironmentId: EnvironmentId,
  hostLabel: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  executionEnvironmentId: EnvironmentId,
  executionEnvironmentLabel: Schema.optionalKey(
    TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  ),
  checkoutLocation: Schema.Literals(["host_workspace", "consumer_workspace"]),
  projectId: Schema.optionalKey(ProjectId),
  workspacePath: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(1024))),
  modelExchangeFlowDescription: TrimmedNonEmptyString.check(Schema.isMaxLength(512)),
  credentialsRemainOnHost: Schema.Literal(true).pipe(
    Schema.withDecodingDefault(Effect.succeed(true as const)),
  ),
  unavailableReason: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(512))),
  alternatives: Schema.Array(PortabilityFallbackAlternative).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type LinkedExecutionLocationDisclosure = typeof LinkedExecutionLocationDisclosure.Type;

/** Run-scoped authorization metadata for local execution; forbids credentials, arbitrary URLs, and header forwarding. */
export const LinkedLocalModelRunAuthorization = Schema.Struct({
  grantId: LinkedAccountGrantId,
  hostEnvironmentId: EnvironmentId,
  consumerEnvironmentId: EnvironmentId,
  hostInstanceId: ProviderInstanceId,
  bindingGeneration: PositiveInt,
  runId: RunId,
  threadId: ThreadId,
  turnId: Schema.optionalKey(TurnId),
  driver: ProviderDriverKind,
  authMethodId: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(128))),
  approvedModel: TrimmedNonEmptyString.check(Schema.isMaxLength(256)),
  executionMode: Schema.Literal("local_host_auth"),
  hostConfiguredEndpointOrigin: Schema.optionalKey(
    TrimmedNonEmptyString.check(Schema.isMaxLength(512), Schema.isPattern(ORIGIN_PATTERN)),
  ),
  maxStreamingBytes: PositiveInt,
  allowArbitraryUrls: Schema.Literal(false).pipe(
    Schema.withDecodingDefault(Effect.succeed(false as const)),
  ),
  allowHeaderForwarding: Schema.Literal(false).pipe(
    Schema.withDecodingDefault(Effect.succeed(false as const)),
  ),
  issuedAt: IsoDateTime,
  expiresAt: IsoDateTime,
  cancelled: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
});
export type LinkedLocalModelRunAuthorization = typeof LinkedLocalModelRunAuthorization.Type;

export const LinkedAccountGrantRequestInput = Schema.Struct({
  hostEnvironmentId: EnvironmentId,
  hostInstanceIds: Schema.NonEmptyArray(ProviderInstanceId).check(Schema.isMaxLength(32)),
  requestedExecutionModes: Schema.NonEmptyArray(LinkedExecutionMode),
  requestedScopes: Schema.Array(AuthGrantScope),
  maxRuntimeMode: Schema.optionalKey(RuntimeMode),
});
export type LinkedAccountGrantRequestInput = typeof LinkedAccountGrantRequestInput.Type;

export const LinkedAccountGrantDecisionInput = Schema.Struct({
  grantId: LinkedAccountGrantId,
  approved: Schema.Boolean,
  approvedExecutionModes: Schema.Array(LinkedExecutionMode).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  approvedScopes: Schema.Array(AuthGrantScope).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  maxRuntimeMode: Schema.optionalKey(RuntimeMode),
  expiresAt: Schema.optionalKey(Schema.NullOr(IsoDateTime)),
  reason: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(512))),
});
export type LinkedAccountGrantDecisionInput = typeof LinkedAccountGrantDecisionInput.Type;

export const LinkedAccountRevokeInput = Schema.Struct({
  grantId: LinkedAccountGrantId,
  reason: Schema.optionalKey(TrimmedNonEmptyString.check(Schema.isMaxLength(512))),
});
export type LinkedAccountRevokeInput = typeof LinkedAccountRevokeInput.Type;

export const LinkedAccountUnlinkInput = Schema.Struct({
  grantId: LinkedAccountGrantId,
  offline: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
});
export type LinkedAccountUnlinkInput = typeof LinkedAccountUnlinkInput.Type;

export const LinkedAccountUnlinkResult = Schema.Struct({
  grantId: LinkedAccountGrantId,
  unlinked: Schema.Boolean,
  status: LinkedAccountGrantStatus,
});
export type LinkedAccountUnlinkResult = typeof LinkedAccountUnlinkResult.Type;

export const LinkedAccountsListResult = Schema.Struct({
  environmentId: EnvironmentId,
  hostedGrants: Schema.Array(LinkedProviderAccountGrant).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
  linkedReferences: Schema.Array(LinkedProviderAccountReference).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type LinkedAccountsListResult = typeof LinkedAccountsListResult.Type;

// ── Single-Owner Transfer / Handoff Confirmation Schemas ──

export const PortabilitySourceImpactKind = Schema.Literals([
  "source_session_invalidated",
  "source_switched_to_unauthenticated",
  "source_unchanged_fresh_signin",
  "concurrent_use_prohibited",
]);
export type PortabilitySourceImpactKind = typeof PortabilitySourceImpactKind.Type;

export const PortabilitySourceImpactDisclosure = Schema.Struct({
  impactKind: PortabilitySourceImpactKind,
  summary: TrimmedNonEmptyString.check(Schema.isMaxLength(512)),
  sourceInstanceId: ProviderInstanceId,
  sourceEnvironmentId: EnvironmentId,
  requiresSourceReauthAfterTransfer: Schema.Boolean.pipe(
    Schema.withDecodingDefault(Effect.succeed(false)),
  ),
});
export type PortabilitySourceImpactDisclosure = typeof PortabilitySourceImpactDisclosure.Type;

export const PortabilityHandoffPrepareInput = Schema.Struct({
  sourceEnvironmentId: EnvironmentId,
  destinationEnvironmentId: EnvironmentId,
  sourceInstanceId: ProviderInstanceId,
  destinationInstanceId: Schema.optionalKey(ProviderInstanceId),
  authMethodId: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
});
export type PortabilityHandoffPrepareInput = typeof PortabilityHandoffPrepareInput.Type;

export const PortabilityHandoffReview = Schema.Struct({
  transferId: PortabilityTransferId,
  sourceEnvironmentId: EnvironmentId,
  destinationEnvironmentId: EnvironmentId,
  sourceInstanceId: ProviderInstanceId,
  destinationInstanceId: Schema.optionalKey(ProviderInstanceId),
  driver: ProviderDriverKind,
  authMethodId: TrimmedNonEmptyString.check(Schema.isMaxLength(128)),
  identityHint: Schema.optionalKey(PortabilityIdentityHint),
  sourceImpact: PortabilitySourceImpactDisclosure,
  confirmationDigest: ArchiveDigest,
  expiresAt: IsoDateTime,
  alternatives: Schema.Array(PortabilityFallbackAlternative).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type PortabilityHandoffReview = typeof PortabilityHandoffReview.Type;

export const PortabilityHandoffConfirmInput = Schema.Struct({
  transferId: PortabilityTransferId,
  confirmationDigest: ArchiveDigest,
  acceptedSourceImpact: Schema.Literal(true),
  decision: Schema.Literals(["confirm", "cancel"]),
});
export type PortabilityHandoffConfirmInput = typeof PortabilityHandoffConfirmInput.Type;

export const PortabilityHandoffOutcomeStatus = Schema.Literals([
  "transferred",
  "cancelled",
  "rejected_by_destination",
  "rejected_by_provider",
  "expired",
  "unavailable",
]);
export type PortabilityHandoffOutcomeStatus = typeof PortabilityHandoffOutcomeStatus.Type;

export const PortabilityHandoffOutcome = Schema.Struct({
  transferId: PortabilityTransferId,
  status: PortabilityHandoffOutcomeStatus,
  sourceInstanceId: ProviderInstanceId,
  destinationInstanceId: Schema.optionalKey(ProviderInstanceId),
  sourceImpactApplied: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  destinationVerified: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  completedAt: IsoDateTime,
  error: Schema.optionalKey(PortabilityRedactedError),
  fallbackAlternatives: Schema.Array(PortabilityFallbackAlternative).pipe(
    Schema.withDecodingDefault(Effect.sync(() => [])),
  ),
});
export type PortabilityHandoffOutcome = typeof PortabilityHandoffOutcome.Type;

// ── Errors & Proposed RPC Method Constants ──

export const PortabilityErrorReason = Schema.Literals([
  "invalid_archive",
  "unsupported_version",
  "wrong_password_or_tampered",
  "limit_exceeded",
  "stale_review",
  "review_expired",
  "review_cancelled",
  "unauthorized",
  "insecure_transport",
  "conflict_unresolvable",
  "target_busy",
  "grant_revoked",
  "grant_expired",
  "host_offline",
  "identity_changed",
  "unsupported_mode",
  "handoff_unavailable",
  "storage",
]);
export type PortabilityErrorReason = typeof PortabilityErrorReason.Type;

export class PortabilityError extends Schema.TaggedError<PortabilityError>()("PortabilityError", {
  reason: PortabilityErrorReason,
  message: TrimmedNonEmptyString.check(Schema.isMaxLength(512)),
  retryable: Schema.Boolean.pipe(Schema.withDecodingDefault(Effect.succeed(false))),
  cause: Schema.optionalKey(Schema.Defect()),
}) {}

export const PROVIDER_PORTABILITY_WS_METHODS = {
  listEligibility: "providerPortability.listEligibility",
  exportArchive: "providerPortability.exportArchive",
  inspectArchive: "providerPortability.inspectArchive",
  cancelReview: "providerPortability.cancelReview",
  commitImport: "providerPortability.commitImport",
  prepareHandoff: "providerPortability.prepareHandoff",
  confirmHandoff: "providerPortability.confirmHandoff",
  listLinkedAccounts: "linkedAccounts.list",
  requestLinkedGrant: "linkedAccounts.requestGrant",
  decideLinkedGrant: "linkedAccounts.decideGrant",
  revokeLinkedGrant: "linkedAccounts.revokeGrant",
  unlinkLinkedAccount: "linkedAccounts.unlink",
  discloseExecutionLocation: "linkedAccounts.discloseExecutionLocation",
  authorizeLocalModelRun: "linkedAccounts.authorizeLocalModelRun",
} as const;

// ── Secret-Redaction Invariant & Strict Public Decoder Guards ──

export const FORBIDDEN_PORTABILITY_SECRET_KEYS = [
  "password",
  "passphrase",
  "apiKey",
  "token",
  "secret",
  "refreshToken",
  "accessToken",
  "idToken",
  "clientSecret",
  "privateKey",
  "ciphertext",
  "archiveBytes",
  "archiveBytesBase64",
  "approvalHandle",
  "credentialValue",
  "rawCredential",
  "credentials",
] as const;

const FORBIDDEN_SECRET_KEY_LOOKUP = new Set(
  FORBIDDEN_PORTABILITY_SECRET_KEYS.map((key) => key.toLowerCase()),
);

export const PORTABILITY_STRICT_PARSE_OPTIONS = {
  onExcessProperty: "error",
} as const;

/** Recursively scans a payload for forbidden secret-bearing property names before/outside struct decoding. */
export function findForbiddenSecretKeyPath(value: unknown, path = "$"): string | undefined {
  if (value === null || typeof value !== "object") return undefined;
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      const match = findForbiddenSecretKeyPath(value[index], `${path}[${index}]`);
      if (match !== undefined) return match;
    }
    return undefined;
  }
  for (const [key, entry] of Object.entries(value)) {
    const nextPath = `${path}.${key}`;
    if (FORBIDDEN_SECRET_KEY_LOOKUP.has(key.toLowerCase())) {
      return nextPath;
    }
    const nested = findForbiddenSecretKeyPath(entry, nextPath);
    if (nested !== undefined) return nested;
  }
  return undefined;
}

export function assertNoForbiddenSecretFields(value: unknown): void {
  const path = findForbiddenSecretKeyPath(value);
  if (path !== undefined) {
    throw new Error(`Forbidden secret field in public portability payload at ${path}`);
  }
}

/**
 * Decodes a public/status/review/outcome/grant schema strictly: rejects forbidden secret keys
 * anywhere in the input tree and rejects any excess properties via `onExcessProperty: "error"`.
 */
export function decodePortabilityPublicStrict<
  S extends Schema.Top & { readonly DecodingServices: never },
>(schema: S): (input: unknown) => S["Type"] {
  const decode = Schema.decodeUnknownSync(schema);
  return (input: unknown) => {
    assertNoForbiddenSecretFields(input);
    return decode(input, PORTABILITY_STRICT_PARSE_OPTIONS);
  };
}
