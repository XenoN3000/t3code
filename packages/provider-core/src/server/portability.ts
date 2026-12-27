import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { ProviderOptionSelection } from "@t3tools/contracts/model";
import {
  type ProviderDriverKind,
  type ProviderInstanceEnvironment,
  type ProviderInstanceId,
  type ProviderUsageAccess,
} from "@t3tools/contracts/providerInstance";
import {
  FORBIDDEN_PORTABILITY_SECRET_KEYS,
  PortabilityAccountEligibility,
  PortabilityEndpointDescriptor,
  PortabilitySafeSettings,
  type LinkedExecutionMode,
  type LinkedLocalModelRunAuthorization,
  type PortabilityCredentialOwner,
  type PortabilityDisposition,
  type PortabilityError,
  type PortabilityExportedCredential,
  type PortabilityExportedSecretReference,
  type PortabilityFallbackAlternative,
  type PortabilityIdentityHint,
  type PortabilityMethodEligibility,
  type PortabilityPortableOptionValue,
  type PortabilityReasonDetail,
  type PortabilitySourceImpactDisclosure,
} from "@t3tools/contracts/providerPortability";
import type { ProviderSetupError } from "@t3tools/contracts/providerSetup";
import { isSecretReference } from "@t3tools/contracts/settingsSecretValue";
import type * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as SchemaAST from "effect/SchemaAST";
import type * as Stream from "effect/Stream";

export type ProviderPortabilityCredentialOwner = PortabilityCredentialOwner | "external";

export type PortabilityConfigKey<Config> = unknown extends Config
  ? string
  : Extract<keyof Config, string>;

export type ProviderPortabilityValidationStatus =
  | "valid"
  | "expired"
  | "unverified"
  | "missing"
  | "invalid";

export interface ProviderPortabilityValidationResult {
  readonly status: ProviderPortabilityValidationStatus;
  readonly identityHint?: PortabilityIdentityHint;
  readonly reasons?: ReadonlyArray<PortabilityReasonDetail>;
  readonly expiresAt?: string | null;
}

export interface ProviderAuthPortabilityInspection {
  readonly methodId?: string;
  readonly credentialOwner?: ProviderPortabilityCredentialOwner;
  readonly validation: ProviderPortabilityValidationResult;
  readonly credentialExportable?: boolean;
  readonly singleOwnerTransferSupported?: boolean;
  readonly reasons?: ReadonlyArray<PortabilityReasonDetail>;
  readonly fallbackAlternatives?: ReadonlyArray<PortabilityFallbackAlternative>;
}

export interface ProviderPortabilityHookInput<Config = unknown> {
  readonly instanceId: ProviderInstanceId;
  readonly driverKind: ProviderDriverKind;
  readonly methodId: string;
  readonly config: Config;
  readonly environment?: ProviderInstanceEnvironment;
}

export interface ProviderPortabilityApplyCredentialInput<Config = unknown> {
  readonly instanceId: ProviderInstanceId;
  readonly driverKind: ProviderDriverKind;
  readonly methodId: string;
  readonly config: Config;
  readonly credential: PortabilityExportedCredential;
  readonly targetBindingId?: string;
}

export interface ProviderPortabilityApplyCredentialResult<Config = unknown> {
  readonly config?: Partial<Config>;
  readonly environment?: ProviderInstanceEnvironment;
  readonly bindingGeneration?: number;
  readonly identityHint?: PortabilityIdentityHint;
}

export interface ProviderPortabilityTransferInput<Config = unknown> {
  readonly sourceEnvironmentId: EnvironmentId;
  readonly destinationEnvironmentId: EnvironmentId;
  readonly sourceInstanceId: ProviderInstanceId;
  readonly destinationInstanceId?: ProviderInstanceId;
  readonly methodId: string;
  readonly config: Config;
}

export interface ProviderPortabilityLocalHostAuthInput<Config = unknown> {
  readonly authorization: LinkedLocalModelRunAuthorization;
  readonly config: Config;
  readonly payload: unknown;
  readonly abortSignal?: AbortSignal;
}

export interface ProviderPortabilityLocalHostAuthResult {
  readonly accepted: boolean;
  readonly stream?: Stream.Stream<unknown, PortabilityError>;
  readonly output?: unknown;
}

export type ProviderPortabilityEndpointProjection<Config = unknown> =
  | ReadonlyArray<PortabilityEndpointDescriptor>
  | ((input: {
      readonly config: Config;
      readonly environment?: ProviderInstanceEnvironment;
    }) => ReadonlyArray<PortabilityEndpointDescriptor>);

export interface ProviderPortabilityHooks<Config = unknown, R = never> {
  readonly validatePassive?: (
    input: ProviderPortabilityHookInput<Config>,
  ) => Effect.Effect<ProviderPortabilityValidationResult, PortabilityError | ProviderSetupError, R>;
  readonly readEligibleCredential?: (
    input: ProviderPortabilityHookInput<Config>,
  ) => Effect.Effect<
    PortabilityExportedCredential | null,
    PortabilityError | ProviderSetupError,
    R
  >;
  readonly applyRestoredCredential?: (
    input: ProviderPortabilityApplyCredentialInput<Config>,
  ) => Effect.Effect<
    ProviderPortabilityApplyCredentialResult<Config>,
    PortabilityError | ProviderSetupError,
    R
  >;
  readonly prepareSingleOwnerTransfer?: (
    input: ProviderPortabilityTransferInput<Config>,
  ) => Effect.Effect<PortabilitySourceImpactDisclosure, PortabilityError | ProviderSetupError, R>;
  readonly executeLocalHostAuth?: (
    input: ProviderPortabilityLocalHostAuthInput<Config>,
  ) => Effect.Effect<
    ProviderPortabilityLocalHostAuthResult,
    PortabilityError | ProviderSetupError,
    R
  >;
}

export interface ProviderPortabilityMethodDeclaration<
  Config = unknown,
  R = never,
> extends ProviderPortabilityHooks<Config, R> {
  readonly methodId: string;
  readonly label: string;
  readonly credentialOwner: ProviderPortabilityCredentialOwner;
  readonly credentialExportable?: boolean;
  readonly singleOwnerTransferSupported?: boolean;
  readonly executionModes?: ReadonlyArray<LinkedExecutionMode>;
  readonly disposition?: PortabilityDisposition;
  readonly reasons?: ReadonlyArray<PortabilityReasonDetail>;
  readonly fallbackAlternatives?: ReadonlyArray<PortabilityFallbackAlternative>;
  readonly allowedConfigKeys?: ReadonlyArray<PortabilityConfigKey<Config>>;
  readonly allowedOptionKeys?: ReadonlyArray<string>;
  readonly declaredEndpoints?: ProviderPortabilityEndpointProjection<Config>;
  readonly allowedExportEnvVarNames?: ReadonlyArray<string>;
}

export interface ProviderDriverPortability<Config = unknown, R = never> {
  readonly disposition?: PortabilityDisposition;
  readonly allowedConfigKeys?: ReadonlyArray<PortabilityConfigKey<Config>>;
  readonly allowedOptionKeys?: ReadonlyArray<string>;
  readonly declaredEndpoints?: ProviderPortabilityEndpointProjection<Config>;
  readonly allowedExportEnvVarNames?: ReadonlyArray<string>;
  readonly reasons?: ReadonlyArray<PortabilityReasonDetail>;
  readonly fallbackAlternatives?: ReadonlyArray<PortabilityFallbackAlternative>;
  readonly validatePassive?: ProviderPortabilityHooks<Config, R>["validatePassive"];
  readonly methods?: ReadonlyArray<ProviderPortabilityMethodDeclaration<Config, R>>;
}

export interface ResolvedProviderPortabilityMethod<Config = unknown, R = never> {
  readonly declared: boolean;
  readonly methodId: string;
  readonly label: string;
  readonly credentialOwner: ProviderPortabilityCredentialOwner;
  readonly contractCredentialOwner: PortabilityCredentialOwner;
  readonly credentialExportable: boolean;
  readonly singleOwnerTransferSupported: boolean;
  readonly executionModes: ReadonlyArray<LinkedExecutionMode>;
  readonly disposition: PortabilityDisposition;
  readonly reasons: ReadonlyArray<PortabilityReasonDetail>;
  readonly fallbackAlternatives: ReadonlyArray<PortabilityFallbackAlternative>;
  readonly allowedConfigKeys: ReadonlyArray<string>;
  readonly allowedOptionKeys: ReadonlyArray<string>;
  readonly declaredEndpoints?: ProviderPortabilityEndpointProjection<Config>;
  readonly allowedExportEnvVarNames: ReadonlyArray<string>;
  readonly hooks: ProviderPortabilityHooks<Config, R>;
}

export interface ResolvedProviderDriverPortability<Config = unknown, R = never> {
  readonly declared: boolean;
  readonly disposition: PortabilityDisposition;
  readonly credentialOwner: ProviderPortabilityCredentialOwner;
  readonly credentialExportable: false;
  readonly singleOwnerTransferSupported: false;
  readonly executionModes: ReadonlyArray<LinkedExecutionMode>;
  readonly allowedConfigKeys: ReadonlyArray<string>;
  readonly allowedOptionKeys: ReadonlyArray<string>;
  readonly declaredEndpoints?: ProviderPortabilityEndpointProjection<Config>;
  readonly allowedExportEnvVarNames: ReadonlyArray<string>;
  readonly reasons: ReadonlyArray<PortabilityReasonDetail>;
  readonly fallbackAlternatives: ReadonlyArray<PortabilityFallbackAlternative>;
  readonly validatePassive?: ProviderPortabilityHooks<Config, R>["validatePassive"];
  readonly methods: ReadonlyArray<ResolvedProviderPortabilityMethod<Config, R>>;
}

export interface PortabilityDriverDescriptor<Config = unknown, R = never> {
  readonly driverKind: ProviderDriverKind;
  readonly metadata: {
    readonly displayName: string;
  };
  readonly configSchema?: Schema.Codec<Config, unknown>;
  readonly portability?: ProviderDriverPortability<Config, R>;
}

export interface PortabilityProjectableInstance {
  readonly displayName?: string | undefined;
  readonly accentColor?: string | undefined;
  readonly environment?: ProviderInstanceEnvironment | undefined;
  readonly enabled?: boolean | undefined;
  readonly usageAccess?: ProviderUsageAccess | undefined;
  readonly config?: unknown;
}

export interface ProjectSafeInstanceSettingsOptions {
  readonly methodId?: string | undefined;
  readonly defaultModel?: string | undefined;
  readonly modelOptions?: ReadonlyArray<ProviderOptionSelection> | undefined;
  readonly includeEndpoint?: boolean | undefined;
}

export interface ProjectedSafeInstanceSettings {
  readonly settings: PortabilitySafeSettings;
  readonly externalReferenceNames: ReadonlyArray<string>;
  readonly externalReferences: ReadonlyArray<PortabilityExportedSecretReference>;
  readonly declaredEndpoints: ReadonlyArray<PortabilityEndpointDescriptor>;
  readonly allowedEnvironmentVariables: Readonly<Record<string, string>>;
  readonly droppedConfigKeys: ReadonlyArray<string>;
  readonly droppedEnvironmentVariables: ReadonlyArray<string>;
}

export interface BuildAccountEligibilityInput {
  readonly instanceId: ProviderInstanceId;
  readonly instance: PortabilityProjectableInstance;
  readonly authMethodId?: string | undefined;
  readonly knownMethodIds?: ReadonlyArray<string> | undefined;
  readonly validation?: ProviderPortabilityValidationResult | undefined;
  readonly inspection?: ProviderAuthPortabilityInspection | undefined;
  readonly defaultModel?: string | undefined;
  readonly modelOptions?: ReadonlyArray<ProviderOptionSelection> | undefined;
  readonly supportsWarmUp?: boolean | undefined;
  readonly installed?: boolean | undefined;
}

const DEFAULT_UNDECLARED_REASONS: ReadonlyArray<PortabilityReasonDetail> = [
  {
    code: "undeclared_driver_default",
    message:
      "Provider driver does not declare credential portability; only safe configuration can be exported.",
    severity: "info",
  },
];

const DEFAULT_UNDECLARED_FALLBACKS: ReadonlyArray<PortabilityFallbackAlternative> = [
  {
    kind: "config_only_import",
    label: "Export safe configuration only",
  },
  {
    kind: "sign_in",
    label: "Sign in on destination",
  },
];

export const DEFAULT_DRIVER_PORTABILITY: ResolvedProviderDriverPortability<never, never> = {
  declared: false,
  disposition: "config_only",
  credentialOwner: "none",
  credentialExportable: false,
  singleOwnerTransferSupported: false,
  executionModes: ["host"],
  allowedConfigKeys: [],
  allowedOptionKeys: [],
  allowedExportEnvVarNames: [],
  reasons: DEFAULT_UNDECLARED_REASONS,
  fallbackAlternatives: DEFAULT_UNDECLARED_FALLBACKS,
  methods: [],
};

// Host paths, commands, and runtime permission settings must never be copied across hosts.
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
]);

const FORBIDDEN_SECRET_KEY_LOWER = new Set(
  FORBIDDEN_PORTABILITY_SECRET_KEYS.map((key) => key.toLowerCase()),
);

const SECRET_LIKE_NAME_PATTERN =
  /(?:^|_|-)(?:secret|token|password|passphrase|apikey|api_key|privatekey|private_key|credential|credentials|auth_token)$/i;

const LAUNCH_ARG_UNSAFE_PATTERN =
  /(?:^|\s)(?:~\/|\/|[A-Za-z]:\\)|\$\(|`|;|&&|\|\||--?(?:api[-_]?key|token|password|passphrase|secret|auth)\b/i;

const decodeEndpointDescriptorOption = Schema.decodeUnknownOption(PortabilityEndpointDescriptor);
const decodeOptionSelectionOption = Schema.decodeUnknownOption(ProviderOptionSelection);

function normalizeUniqueStrings(values: ReadonlyArray<string> | undefined): ReadonlyArray<string> {
  if (!values || values.length === 0) return [];
  const seen = new Set<string>();
  const out: Array<string> = [];
  for (const raw of values) {
    const trimmed = raw.trim();
    if (trimmed.length === 0 || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isForbiddenOrSecretKey(key: string, schemaSecretFields: ReadonlySet<string>): boolean {
  if (HOST_ONLY_CONFIG_KEYS.has(key)) return true;
  if (schemaSecretFields.has(key)) return true;
  if (FORBIDDEN_SECRET_KEY_LOWER.has(key.toLowerCase())) return true;
  return SECRET_LIKE_NAME_PATTERN.test(key);
}

function filterAllowedConfigKeys(
  keys: ReadonlyArray<string> | undefined,
  schemaSecretFields: ReadonlySet<string>,
): ReadonlyArray<string> {
  return normalizeUniqueStrings(keys).filter(
    (key) => !isForbiddenOrSecretKey(key, schemaSecretFields),
  );
}

function filterAllowedEnvVarNames(names: ReadonlyArray<string> | undefined): ReadonlyArray<string> {
  return normalizeUniqueStrings(names).filter(
    (name) =>
      !FORBIDDEN_SECRET_KEY_LOWER.has(name.toLowerCase()) && !SECRET_LIKE_NAME_PATTERN.test(name),
  );
}

function extractSchemaSecretFields(
  schema: Schema.Codec<unknown, unknown> | undefined,
): Set<string> {
  const fields = new Set<string>();
  if (!schema) return fields;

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

function normalizeContractCredentialOwner(
  owner: ProviderPortabilityCredentialOwner,
): PortabilityCredentialOwner {
  return owner === "external" ? "provider" : owner;
}

function normalizeExecutionModes(
  modes: ReadonlyArray<LinkedExecutionMode> | undefined,
): ReadonlyArray<LinkedExecutionMode> {
  if (!modes || modes.length === 0) return ["host"];
  const valid: Array<LinkedExecutionMode> = [];
  for (const mode of modes) {
    if ((mode === "host" || mode === "local_host_auth") && !valid.includes(mode)) {
      valid.push(mode);
    }
  }
  return valid.length > 0 ? valid : ["host"];
}

function inferMethodDisposition(input: {
  readonly credentialOwner: ProviderPortabilityCredentialOwner;
  readonly credentialExportable: boolean;
  readonly singleOwnerTransferSupported: boolean;
}): PortabilityDisposition {
  if (input.credentialExportable) return "independent_reusable";
  if (input.singleOwnerTransferSupported) return "single_owner_handoff";
  if (input.credentialOwner === "provider" || input.credentialOwner === "external") {
    return "external_sign_in_required";
  }
  return "config_only";
}

function resolveDeclaredMethod<Config, R>(
  driverAllowedConfigKeys: ReadonlyArray<string>,
  driverAllowedOptionKeys: ReadonlyArray<string>,
  driverAllowedEnvVars: ReadonlyArray<string>,
  driverValidatePassive: ProviderPortabilityHooks<Config, R>["validatePassive"] | undefined,
  schemaSecretFields: ReadonlySet<string>,
  method: ProviderPortabilityMethodDeclaration<Config, R>,
): ResolvedProviderPortabilityMethod<Config, R> {
  const credentialExportable = method.credentialExportable === true;
  const singleOwnerTransferSupported = method.singleOwnerTransferSupported === true;
  const executionModes = normalizeExecutionModes(method.executionModes);
  const disposition =
    method.disposition ??
    inferMethodDisposition({
      credentialOwner: method.credentialOwner,
      credentialExportable,
      singleOwnerTransferSupported,
    });

  const validatePassive = method.validatePassive ?? driverValidatePassive;
  const readEligibleCredential = credentialExportable ? method.readEligibleCredential : undefined;
  const applyRestoredCredential = credentialExportable ? method.applyRestoredCredential : undefined;
  const prepareSingleOwnerTransfer = singleOwnerTransferSupported
    ? method.prepareSingleOwnerTransfer
    : undefined;
  const executeLocalHostAuth = executionModes.includes("local_host_auth")
    ? method.executeLocalHostAuth
    : undefined;

  const hooks: ProviderPortabilityHooks<Config, R> = {
    ...(validatePassive !== undefined ? { validatePassive } : {}),
    ...(readEligibleCredential !== undefined ? { readEligibleCredential } : {}),
    ...(applyRestoredCredential !== undefined ? { applyRestoredCredential } : {}),
    ...(prepareSingleOwnerTransfer !== undefined ? { prepareSingleOwnerTransfer } : {}),
    ...(executeLocalHostAuth !== undefined ? { executeLocalHostAuth } : {}),
  };

  return {
    declared: true,
    methodId: method.methodId.trim(),
    label: method.label.trim() || method.methodId.trim(),
    credentialOwner: method.credentialOwner,
    contractCredentialOwner: normalizeContractCredentialOwner(method.credentialOwner),
    credentialExportable,
    singleOwnerTransferSupported,
    executionModes,
    disposition,
    reasons: method.reasons ? [...method.reasons] : [],
    fallbackAlternatives: method.fallbackAlternatives ? [...method.fallbackAlternatives] : [],
    allowedConfigKeys: normalizeUniqueStrings([
      ...driverAllowedConfigKeys,
      ...filterAllowedConfigKeys(method.allowedConfigKeys, schemaSecretFields),
    ]),
    allowedOptionKeys: normalizeUniqueStrings([
      ...driverAllowedOptionKeys,
      ...(method.allowedOptionKeys ?? []),
    ]),
    ...(method.declaredEndpoints !== undefined
      ? { declaredEndpoints: method.declaredEndpoints }
      : {}),
    allowedExportEnvVarNames: normalizeUniqueStrings([
      ...driverAllowedEnvVars,
      ...filterAllowedEnvVarNames(method.allowedExportEnvVarNames),
    ]),
    hooks,
  };
}

/** Resolves a driver's portability declaration with conservative config-only defaults when omitted. */
export function resolveDriverPortability<Config = unknown, R = never>(
  driver: PortabilityDriverDescriptor<Config, R>,
): ResolvedProviderDriverPortability<Config, R> {
  const declaration = driver.portability;
  if (!declaration) {
    return {
      declared: false,
      disposition: "config_only",
      credentialOwner: "none",
      credentialExportable: false,
      singleOwnerTransferSupported: false,
      executionModes: ["host"],
      allowedConfigKeys: [],
      allowedOptionKeys: [],
      allowedExportEnvVarNames: [],
      reasons: DEFAULT_UNDECLARED_REASONS,
      fallbackAlternatives: DEFAULT_UNDECLARED_FALLBACKS,
      methods: [],
    };
  }

  const schemaSecretFields = extractSchemaSecretFields(
    driver.configSchema as Schema.Codec<unknown, unknown> | undefined,
  );
  const allowedConfigKeys = filterAllowedConfigKeys(
    declaration.allowedConfigKeys,
    schemaSecretFields,
  );
  const allowedOptionKeys = normalizeUniqueStrings(declaration.allowedOptionKeys);
  const allowedExportEnvVarNames = filterAllowedEnvVarNames(declaration.allowedExportEnvVarNames);

  const methods = (declaration.methods ?? []).map((method) =>
    resolveDeclaredMethod(
      allowedConfigKeys,
      allowedOptionKeys,
      allowedExportEnvVarNames,
      declaration.validatePassive,
      schemaSecretFields,
      method,
    ),
  );

  return {
    declared: true,
    disposition: declaration.disposition ?? "config_only",
    credentialOwner: "none",
    credentialExportable: false,
    singleOwnerTransferSupported: false,
    executionModes: ["host"],
    allowedConfigKeys,
    allowedOptionKeys,
    ...(declaration.declaredEndpoints !== undefined
      ? { declaredEndpoints: declaration.declaredEndpoints }
      : {}),
    allowedExportEnvVarNames,
    reasons: declaration.reasons ? [...declaration.reasons] : [],
    fallbackAlternatives: declaration.fallbackAlternatives
      ? [...declaration.fallbackAlternatives]
      : [],
    ...(declaration.validatePassive ? { validatePassive: declaration.validatePassive } : {}),
    methods,
  };
}

/**
 * Resolves portability for a specific sign-in method on a driver. Undeclared drivers and
 * undeclared methods always resolve to non-exportable, non-transferable, host-only defaults.
 */
export function resolveMethodPortability<Config = unknown, R = never>(
  driver: PortabilityDriverDescriptor<Config, R>,
  methodId: string,
): ResolvedProviderPortabilityMethod<Config, R> {
  const normalizedMethodId = methodId.trim();
  const resolvedDriver = resolveDriverPortability(driver);
  const declared = resolvedDriver.methods.find((method) => method.methodId === normalizedMethodId);
  if (declared) {
    return declared;
  }

  return {
    declared: false,
    methodId: normalizedMethodId,
    label: normalizedMethodId,
    credentialOwner: "none",
    contractCredentialOwner: "none",
    credentialExportable: false,
    singleOwnerTransferSupported: false,
    executionModes: ["host"],
    disposition: "config_only",
    reasons: DEFAULT_UNDECLARED_REASONS,
    fallbackAlternatives: DEFAULT_UNDECLARED_FALLBACKS,
    allowedConfigKeys: resolvedDriver.allowedConfigKeys,
    allowedOptionKeys: resolvedDriver.allowedOptionKeys,
    ...(resolvedDriver.declaredEndpoints !== undefined
      ? { declaredEndpoints: resolvedDriver.declaredEndpoints }
      : {}),
    allowedExportEnvVarNames: resolvedDriver.allowedExportEnvVarNames,
    hooks: resolvedDriver.validatePassive
      ? { validatePassive: resolvedDriver.validatePassive }
      : {},
  };
}

function normalizeEndpointDescriptors<Config>(
  projection: ProviderPortabilityEndpointProjection<Config> | undefined,
  config: Config,
  environment: ProviderInstanceEnvironment | undefined,
): ReadonlyArray<PortabilityEndpointDescriptor> {
  if (!projection) return [];
  const raw =
    typeof projection === "function"
      ? projection({ config, ...(environment !== undefined ? { environment } : {}) })
      : projection;
  const seen = new Set<string>();
  const out: Array<PortabilityEndpointDescriptor> = [];
  for (const candidate of raw) {
    let origin = candidate.origin.trim();
    try {
      const url = new URL(origin);
      if (
        (url.protocol === "http:" || url.protocol === "https:") &&
        !url.username &&
        !url.password
      ) {
        origin = url.origin;
      } else {
        continue;
      }
    } catch {
      continue;
    }
    const decoded = decodeEndpointDescriptorOption({ origin, kind: candidate.kind });
    if (Option.isNone(decoded)) continue;
    const dedupeKey = `${decoded.value.kind}:${decoded.value.origin}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    out.push(decoded.value);
  }
  return out;
}

function projectCustomModels(raw: unknown): ReadonlyArray<string> | undefined {
  if (!Array.isArray(raw)) return undefined;
  const seen = new Set<string>();
  const out: Array<string> = [];
  for (const entry of raw) {
    const slug =
      typeof entry === "string"
        ? entry.trim()
        : isPlainRecord(entry) && typeof entry.slug === "string"
          ? entry.slug.trim()
          : "";
    if (slug.length === 0 || slug.length > 256 || seen.has(slug)) continue;
    seen.add(slug);
    out.push(slug);
    if (out.length >= 128) break;
  }
  return out.length > 0 ? out : undefined;
}

function isSafeLaunchArgs(value: unknown): boolean {
  if (typeof value === "string") {
    return !LAUNCH_ARG_UNSAFE_PATTERN.test(value);
  }
  if (Array.isArray(value)) {
    return value.every((item) => typeof item === "string" && !LAUNCH_ARG_UNSAFE_PATTERN.test(item));
  }
  return false;
}

function toPortableOptionValue(value: unknown): PortabilityPortableOptionValue | undefined {
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : undefined;
  if (typeof value === "string") {
    return value.length <= 1024 ? value : undefined;
  }
  return undefined;
}

function collectConfigSecretReferences(
  configRecord: Readonly<Record<string, unknown>>,
  externalReferenceNames: Set<string>,
  externalReferences: Array<PortabilityExportedSecretReference>,
): void {
  for (const [key, value] of Object.entries(configRecord)) {
    if (isSecretReference(value)) {
      externalReferenceNames.add(key);
      if (externalReferences.length < 16) {
        externalReferences.push({ reference: value, targetField: key.slice(0, 128) });
      }
      continue;
    }
    if (isPlainRecord(value)) {
      for (const [subKey, subValue] of Object.entries(value)) {
        if (!isSecretReference(subValue)) continue;
        externalReferenceNames.add(key);
        if (externalReferences.length < 16) {
          externalReferences.push({
            reference: subValue,
            targetField: `${key}.${subKey}`.slice(0, 128),
          });
        }
      }
    }
  }
}

/**
 * Projects a provider instance's configuration into a portable `PortabilitySafeSettings` payload
 * using only explicitly declared allowlists, stripping host paths, commands, secrets, and
 * arbitrary environment variables while reporting external references and endpoints separately.
 */
export function projectSafeInstanceSettings<Config = unknown, R = never>(
  driver: PortabilityDriverDescriptor<Config, R>,
  instance: PortabilityProjectableInstance,
  options?: ProjectSafeInstanceSettingsOptions,
): ProjectedSafeInstanceSettings {
  const schemaSecretFields = extractSchemaSecretFields(
    driver.configSchema as Schema.Codec<unknown, unknown> | undefined,
  );
  const resolvedDriver = resolveDriverPortability(driver);
  const resolvedMethod =
    options?.methodId !== undefined
      ? resolveMethodPortability(driver, options.methodId)
      : undefined;

  const allowedConfigKeys = new Set(
    resolvedMethod ? resolvedMethod.allowedConfigKeys : resolvedDriver.allowedConfigKeys,
  );
  const allowedOptionKeys = new Set(
    resolvedMethod ? resolvedMethod.allowedOptionKeys : resolvedDriver.allowedOptionKeys,
  );
  const allowedEnvVarNames = new Set(
    resolvedMethod
      ? resolvedMethod.allowedExportEnvVarNames
      : resolvedDriver.allowedExportEnvVarNames,
  );

  const rawConfig = isPlainRecord(instance.config) ? instance.config : {};
  const externalReferenceNamesSet = new Set<string>();
  const externalReferences: Array<PortabilityExportedSecretReference> = [];
  collectConfigSecretReferences(rawConfig, externalReferenceNamesSet, externalReferences);

  const droppedConfigKeys: Array<string> = [];
  const portableOptions: Record<string, PortabilityPortableOptionValue> = {};
  let customModels: ReadonlyArray<string> | undefined;

  for (const [key, value] of Object.entries(rawConfig)) {
    if (key === "enabled") continue;
    if (isSecretReference(value)) {
      droppedConfigKeys.push(key);
      continue;
    }
    if (isPlainRecord(value) && Object.values(value).some(isSecretReference)) {
      droppedConfigKeys.push(key);
      continue;
    }
    if (isForbiddenOrSecretKey(key, schemaSecretFields) || !allowedConfigKeys.has(key)) {
      droppedConfigKeys.push(key);
      continue;
    }
    if (key === "customModels") {
      customModels = projectCustomModels(value);
      continue;
    }
    if ((key === "launchArgs" || key === "commandArgs") && !isSafeLaunchArgs(value)) {
      droppedConfigKeys.push(key);
      continue;
    }
    const portableValue = toPortableOptionValue(value);
    if (portableValue === undefined || key.length === 0 || key.length > 64) {
      droppedConfigKeys.push(key);
      continue;
    }
    if (Object.keys(portableOptions).length < 32) {
      portableOptions[key] = portableValue;
    }
  }

  const allowedEnvironmentVariables: Record<string, string> = {};
  const droppedEnvironmentVariables: Array<string> = [];

  for (const variable of instance.environment ?? []) {
    if (isSecretReference(variable.value)) {
      externalReferenceNamesSet.add(variable.name);
      if (externalReferences.length < 16) {
        externalReferences.push({
          reference: variable.value,
          envVarName: variable.name,
        });
      }
      continue;
    }
    if (
      variable.sensitive ||
      !allowedEnvVarNames.has(variable.name) ||
      FORBIDDEN_SECRET_KEY_LOWER.has(variable.name.toLowerCase()) ||
      SECRET_LIKE_NAME_PATTERN.test(variable.name)
    ) {
      droppedEnvironmentVariables.push(variable.name);
      continue;
    }
    allowedEnvironmentVariables[variable.name] = variable.value;
  }

  const endpointProjection = resolvedMethod?.declaredEndpoints ?? resolvedDriver.declaredEndpoints;
  const declaredEndpoints = normalizeEndpointDescriptors(
    endpointProjection,
    instance.config as Config,
    instance.environment,
  );

  const displayName = instance.displayName?.trim();
  const accentColor = instance.accentColor?.trim();
  const defaultModel = options?.defaultModel?.trim();

  const modelOptions = (options?.modelOptions ?? [])
    .filter((selection) => allowedOptionKeys.has(selection.id))
    .flatMap((selection) => {
      const decoded = decodeOptionSelectionOption(selection);
      return Option.isSome(decoded) ? [decoded.value] : [];
    })
    .slice(0, 64);

  const enabled =
    typeof instance.enabled === "boolean"
      ? instance.enabled
      : typeof rawConfig.enabled === "boolean"
        ? rawConfig.enabled
        : true;

  const settings: PortabilitySafeSettings = {
    ...(displayName && displayName.length <= 128 ? { displayName } : {}),
    ...(accentColor && accentColor.length <= 64 ? { accentColor } : {}),
    enabled,
    ...(instance.usageAccess === "allowed" || instance.usageAccess === "denied"
      ? { usageAccess: instance.usageAccess }
      : {}),
    ...(defaultModel && defaultModel.length <= 256 ? { defaultModel } : {}),
    ...(modelOptions.length > 0 ? { modelOptions } : {}),
    ...(customModels !== undefined ? { customModels } : {}),
    ...(options?.includeEndpoint !== false && declaredEndpoints[0] !== undefined
      ? { endpoint: declaredEndpoints[0] }
      : {}),
    ...(Object.keys(portableOptions).length > 0 ? { portableOptions } : {}),
  };

  return {
    settings,
    externalReferenceNames: [...externalReferenceNamesSet],
    externalReferences,
    declaredEndpoints,
    allowedEnvironmentVariables,
    droppedConfigKeys,
    droppedEnvironmentVariables,
  };
}

function toContractMethodEligibility<Config, R>(
  method: ResolvedProviderPortabilityMethod<Config, R>,
  hasVaultReference: boolean,
): PortabilityMethodEligibility {
  return {
    methodId: method.methodId,
    methodName: method.label,
    credentialOwner: method.contractCredentialOwner,
    disposition: method.disposition,
    canExportConfig: true,
    canExportCredential: method.credentialExportable,
    canExportSecretReference: hasVaultReference || method.credentialOwner === "vault",
    requiresSingleOwnerHandoff: method.singleOwnerTransferSupported && !method.credentialExportable,
    supportedExecutionModes: [...method.executionModes],
    reasons: [...method.reasons],
    fallbackAlternatives: [...method.fallbackAlternatives],
  };
}

function hasIdentityHintContent(
  hint: PortabilityIdentityHint | undefined,
): hint is PortabilityIdentityHint {
  if (!hint) return false;
  return Boolean(hint.accountEmail || hint.subject || hint.workspaceId || hint.profileId);
}

/** Builds a contract-aligned `PortabilityAccountEligibility` record for an account instance. */
export function buildAccountEligibility<Config = unknown, R = never>(
  driver: PortabilityDriverDescriptor<Config, R>,
  input: BuildAccountEligibilityInput,
): PortabilityAccountEligibility {
  const resolvedDriver = resolveDriverPortability(driver);
  const authMethodId = (input.authMethodId ?? input.inspection?.methodId)?.trim() || undefined;

  const projection = projectSafeInstanceSettings(driver, input.instance, {
    methodId: authMethodId,
    defaultModel: input.defaultModel,
    modelOptions: input.modelOptions,
  });

  const hasEndpointReviewItem = projection.declaredEndpoints.length > 0;
  const hasVaultReference = projection.externalReferenceNames.length > 0;

  const methodIds = normalizeUniqueStrings([
    ...resolvedDriver.methods.map((method) => method.methodId),
    ...(authMethodId ? [authMethodId] : []),
    ...(input.knownMethodIds ?? []),
  ]);

  const resolvedMethods = methodIds.map((id) => resolveMethodPortability(driver, id));
  const activeMethod = authMethodId ? resolveMethodPortability(driver, authMethodId) : undefined;

  const validation = input.validation ?? input.inspection?.validation;
  let disposition: PortabilityDisposition = activeMethod
    ? activeMethod.disposition
    : resolvedDriver.disposition;
  let canExportCredential = activeMethod ? activeMethod.credentialExportable : false;

  const reasons: Array<PortabilityReasonDetail> = [
    ...(activeMethod ? activeMethod.reasons : resolvedDriver.reasons),
    ...(input.inspection?.reasons ?? []),
    ...(validation?.reasons ?? []),
  ];
  const fallbackAlternatives: Array<PortabilityFallbackAlternative> = [
    ...(activeMethod ? activeMethod.fallbackAlternatives : resolvedDriver.fallbackAlternatives),
    ...(input.inspection?.fallbackAlternatives ?? []),
  ];

  if (input.installed === false) {
    disposition = "uninstalled_driver";
    canExportCredential = false;
    reasons.push({
      code: "driver_not_installed",
      message: "Provider runtime is not installed on this host.",
      severity: "warning",
    });
    fallbackAlternatives.push({
      kind: "install_driver",
      label: "Install provider runtime",
    });
  } else if (validation?.status === "expired") {
    disposition = "expired";
    canExportCredential = false;
    reasons.push({
      code: "credential_expired",
      message: "Stored credentials have expired and must be refreshed or re-authenticated.",
      severity: "warning",
    });
    fallbackAlternatives.push({
      kind: "sign_in",
      label: "Sign in again",
    });
  } else if (
    validation?.status === "invalid" ||
    validation?.status === "missing" ||
    validation?.status === "unverified"
  ) {
    canExportCredential = false;
    reasons.push({
      code: "credential_unverified",
      message: "Credentials could not be passively verified for independent export.",
      severity: "warning",
    });
  } else if (input.inspection?.credentialExportable === false) {
    // Inspection can restrict capability further, never widen beyond method declaration.
    canExportCredential = false;
  }

  if (hasEndpointReviewItem) {
    reasons.push({
      code: "endpoint_review_required",
      message: "Custom endpoint metadata requires destination review before use.",
      severity: "info",
    });
  }

  if (hasVaultReference) {
    reasons.push({
      code: "vault_reference_unresolved",
      message: "External secret references are preserved as descriptors without resolving values.",
      severity: "info",
    });
  }

  const displayName = (
    input.instance.displayName?.trim() ||
    driver.metadata.displayName.trim() ||
    driver.driverKind
  ).slice(0, 128);

  const identityHint = validation?.identityHint;

  return {
    instanceId: input.instanceId,
    driver: driver.driverKind,
    displayName,
    ...(authMethodId ? { authMethodId } : {}),
    disposition,
    canExportConfig: true,
    canExportCredential,
    canExportSecretReference: hasVaultReference || activeMethod?.credentialOwner === "vault",
    canIncludeWarmUp: Boolean(input.supportsWarmUp) && input.installed !== false,
    supportedExecutionModes: activeMethod
      ? [...activeMethod.executionModes]
      : [...resolvedDriver.executionModes],
    reasons,
    fallbackAlternatives,
    methods: resolvedMethods.map((method) =>
      toContractMethodEligibility(method, hasVaultReference),
    ),
    ...(hasIdentityHintContent(identityHint) ? { identityHint } : {}),
    hasEndpointReviewItem,
    hasVaultReference,
  };
}
