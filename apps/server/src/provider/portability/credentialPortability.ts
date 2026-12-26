import * as Context from "effect/Context";
import * as Digest from "effect/crypto/Digest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";

import type { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PortabilityError,
  PortabilityExportedCredential,
  PortabilityExportedSecretReference,
  type PortabilityErrorReason,
} from "@t3tools/contracts/providerPortability";
import { isSecretReference } from "@t3tools/contracts/settingsSecretValue";
import {
  projectSafeInstanceSettings,
  resolveMethodPortability,
  type PortabilityDriverDescriptor,
  type PortabilityProjectableInstance,
  type ProviderPortabilityApplyCredentialResult,
} from "@t3tools/provider-core/server/portability";

import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import * as ProviderCredentialStore from "../ProviderCredentialStore.ts";

const MAX_CREDENTIAL_FIELDS = 16;
const MAX_CREDENTIAL_FIELD_KEY_LENGTH = 64;
const MAX_CREDENTIAL_FIELD_VALUE_LENGTH = 16_384;
const MAX_SECRET_REFERENCES = 16;
const MAX_ERROR_MESSAGE_LENGTH = 512;
const REDACTED_MARKER = "[REDACTED]";
const T3_CREDENTIAL_FIELD_KEY = "t3Credential";
const decodeExportedCredential = Schema.decodeEffect(PortabilityExportedCredential);

const BEARER_SECRET_PATTERN = /\bBearer\s+\S+/gi;
const PREFIXED_TOKEN_PATTERN =
  /\b(?:sk|pk|rk|ghp|gho|github_pat|xoxb|xoxp|AKIA)[-_A-Za-z0-9]{4,}\b/g;
const KEY_VALUE_SECRET_PATTERN =
  /\b(?:api[_-]?key|token|secret|password|passphrase|credential|authorization)\s*[:=]\s*["']?[^\s"',;]+["']?/gi;

export interface ExtractInstanceCredentialsInput<Config = unknown, R = never> {
  readonly driver: PortabilityDriverDescriptor<Config, R>;
  readonly instanceId: ProviderInstanceId;
  readonly instance: PortabilityProjectableInstance;
  readonly methodId: string;
  readonly includeCredential?: boolean;
  readonly includeSecretReferences?: boolean;
}

export interface ExtractedInstanceCredentials {
  readonly credential?: PortabilityExportedCredential;
  readonly secretReferences: ReadonlyArray<PortabilityExportedSecretReference>;
}

export interface ApplyInstanceCredentialInput<Config = unknown, R = never> {
  readonly driver: PortabilityDriverDescriptor<Config, R>;
  readonly instanceId: ProviderInstanceId;
  readonly instance: PortabilityProjectableInstance;
  readonly methodId: string;
  readonly credential: PortabilityExportedCredential;
  readonly targetBindingId?: string;
}

export interface InstanceCredentialBinding {
  readonly driver: ProviderDriverKind;
  readonly instanceId: ProviderInstanceId;
  readonly scope: "active" | "staged";
  readonly bindingId: string;
  readonly binding: { readonly owner: "t3"; readonly key: string };
  readonly get: Effect.Effect<Option.Option<Uint8Array>, PortabilityError>;
  readonly set: (credentials: Uint8Array) => Effect.Effect<void, PortabilityError>;
  readonly remove: Effect.Effect<void, PortabilityError>;
}

export interface RedactPortabilityErrorOptions {
  readonly fallbackReason?: PortabilityErrorReason;
  readonly fallbackMessage?: string;
  readonly redactValues?: ReadonlyArray<string>;
}

function defaultMessageForReason(reason: PortabilityErrorReason): string {
  switch (reason) {
    case "unsupported_mode":
      return "Credential portability operation is not supported for this provider method.";
    case "unauthorized":
      return "Credential portability operation is not authorized.";
    case "storage":
      return "Failed to access instance credential store.";
    default:
      return "Credential portability operation failed.";
  }
}

export function sanitizePortabilityErrorMessage(
  rawMessage: string,
  redactValues: ReadonlyArray<string> = [],
  fallbackMessage = "Credential portability operation failed.",
): string {
  let sanitized = rawMessage;
  if (sanitized.includes(SECRET_REDACTED)) {
    sanitized = sanitized.replaceAll(SECRET_REDACTED, REDACTED_MARKER);
  }
  for (const secret of redactValues) {
    const trimmed = secret.trim();
    if (trimmed.length >= 3 && sanitized.includes(trimmed)) {
      sanitized = sanitized.replaceAll(trimmed, REDACTED_MARKER);
    }
  }
  sanitized = sanitized
    .replace(BEARER_SECRET_PATTERN, `Bearer ${REDACTED_MARKER}`)
    .replace(PREFIXED_TOKEN_PATTERN, REDACTED_MARKER)
    .replace(KEY_VALUE_SECRET_PATTERN, REDACTED_MARKER)
    .trim();

  if (sanitized.length === 0) {
    return fallbackMessage.slice(0, MAX_ERROR_MESSAGE_LENGTH);
  }
  return sanitized.slice(0, MAX_ERROR_MESSAGE_LENGTH);
}

/**
 * Normalizes any error into a `PortabilityError` without `cause` or raw secret markers.
 * Non-`PortabilityError` failures always use a fixed fallback message so store paths,
 * keys, and thrown secret payloads cannot leak.
 */
export function redactPortabilityError(
  error: unknown,
  options?: RedactPortabilityErrorOptions,
): PortabilityError {
  if (Predicate.isTagged(error, "PortabilityError")) {
    const portabilityError = error as PortabilityError;
    const fallback = options?.fallbackMessage ?? defaultMessageForReason(portabilityError.reason);
    return new PortabilityError({
      reason: portabilityError.reason,
      message: sanitizePortabilityErrorMessage(
        portabilityError.message,
        options?.redactValues,
        fallback,
      ),
      retryable: portabilityError.retryable,
    });
  }

  const reason = options?.fallbackReason ?? "storage";
  const message = sanitizePortabilityErrorMessage(
    options?.fallbackMessage ?? defaultMessageForReason(reason),
    options?.redactValues,
    defaultMessageForReason(reason),
  );
  return new PortabilityError({
    reason,
    message,
    retryable: false,
  });
}

function collectInstanceRedactValues(instance: PortabilityProjectableInstance): Array<string> {
  const values: Array<string> = [];
  for (const variable of instance.environment ?? []) {
    if (
      typeof variable.value === "string" &&
      variable.value !== SECRET_REDACTED &&
      variable.value.trim().length >= 3
    ) {
      values.push(variable.value);
    }
  }
  if (
    instance.config !== null &&
    typeof instance.config === "object" &&
    !Array.isArray(instance.config)
  ) {
    for (const value of Object.values(instance.config)) {
      if (typeof value === "string" && value !== SECRET_REDACTED && value.trim().length >= 3) {
        values.push(value);
      }
    }
  }
  return values;
}

function isUsableLiteralSecret(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (value === SECRET_REDACTED || value.includes(SECRET_REDACTED)) return false;
  const trimmed = value.trim();
  return trimmed.length > 0 && trimmed.length <= MAX_CREDENTIAL_FIELD_VALUE_LENGTH;
}

function setCredentialField(fields: Record<string, string>, key: string, value: unknown): void {
  if (Object.keys(fields).length >= MAX_CREDENTIAL_FIELDS) return;
  const trimmedKey = key.trim();
  if (trimmedKey.length === 0 || trimmedKey.length > MAX_CREDENTIAL_FIELD_KEY_LENGTH) return;
  if (!isUsableLiteralSecret(value)) return;
  fields[trimmedKey] = value.trim();
}

function decodeUtf8Secret(bytes: Uint8Array): string | undefined {
  if (bytes.byteLength === 0) return undefined;
  try {
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return isUsableLiteralSecret(decoded) ? decoded.trim() : undefined;
  } catch {
    return undefined;
  }
}

function collectAllowedCredentialEnvVarNames<Config, R>(
  driver: PortabilityDriverDescriptor<Config, R>,
  methodId: string,
  resolvedAllowed: ReadonlyArray<string>,
): Set<string> {
  const names = new Set<string>(resolvedAllowed);
  for (const name of driver.portability?.allowedExportEnvVarNames ?? []) {
    const trimmed = name.trim();
    if (trimmed.length > 0) names.add(trimmed);
  }
  const declaredMethod = driver.portability?.methods?.find(
    (method) => method.methodId.trim() === methodId,
  );
  for (const name of declaredMethod?.allowedExportEnvVarNames ?? []) {
    const trimmed = name.trim();
    if (trimmed.length > 0) names.add(trimmed);
  }
  return names;
}

function buildScopedBindingId(instanceId: ProviderInstanceId, stagingId?: string): string {
  if (stagingId === undefined) {
    return instanceId;
  }
  return `${instanceId}:staged:${stagingId}`;
}

export class CredentialPortability extends Context.Service<
  CredentialPortability,
  {
    readonly openInstanceBinding: (
      driver: ProviderDriverKind,
      instanceId: ProviderInstanceId,
    ) => Effect.Effect<InstanceCredentialBinding, PortabilityError>;
    readonly openStagedBinding: (
      driver: ProviderDriverKind,
      instanceId: ProviderInstanceId,
      stagingId: string,
    ) => Effect.Effect<InstanceCredentialBinding, PortabilityError>;
    readonly extractInstanceCredentials: <Config = unknown, R = never>(
      input: ExtractInstanceCredentialsInput<Config, R>,
    ) => Effect.Effect<ExtractedInstanceCredentials, PortabilityError, R>;
    readonly applyRestoredCredential: <Config = unknown, R = never>(
      input: ApplyInstanceCredentialInput<Config, R>,
    ) => Effect.Effect<ProviderPortabilityApplyCredentialResult<Config>, PortabilityError, R>;
  }
>()("t3/provider/portability/credentialPortability") {}

export const makeCredentialPortability = Effect.fn("CredentialPortability.make")(function* () {
  const serverSecretStore = yield* ServerSecretStore.ServerSecretStore;
  const digest = yield* Digest.Digest;

  const provideStoreDeps = <A, E>(
    effect: Effect.Effect<A, E, ServerSecretStore.ServerSecretStore | Digest.Digest>,
  ): Effect.Effect<A, E> =>
    effect.pipe(
      Effect.provideService(ServerSecretStore.ServerSecretStore, serverSecretStore),
      Effect.provideService(Digest.Digest, digest),
    );

  const openScopedBinding = Effect.fn("CredentialPortability.openScopedBinding")(function* (
    driver: ProviderDriverKind,
    instanceId: ProviderInstanceId,
    scope: "active" | "staged",
    stagingId?: string,
  ) {
    if (scope === "staged") {
      const trimmedStagingId = stagingId?.trim() ?? "";
      if (trimmedStagingId.length === 0 || /[/\\\0]/.test(trimmedStagingId)) {
        return yield* new PortabilityError({
          reason: "storage",
          message: "Invalid staged credential binding identifier.",
          retryable: false,
        });
      }
    }

    const bindingId = buildScopedBindingId(
      instanceId,
      scope === "staged" ? stagingId?.trim() : undefined,
    );
    const store = yield* provideStoreDeps(ProviderCredentialStore.make(driver, bindingId));

    return {
      driver,
      instanceId,
      scope,
      bindingId,
      binding: store.binding,
      get: store.get.pipe(
        Effect.mapError((err) =>
          redactPortabilityError(err, {
            fallbackReason: "storage",
            fallbackMessage: "Failed to read instance credential binding.",
          }),
        ),
      ),
      set: (credentials: Uint8Array) =>
        store.set(credentials).pipe(
          Effect.mapError((err) =>
            redactPortabilityError(err, {
              fallbackReason: "storage",
              fallbackMessage: "Failed to write instance credential binding.",
            }),
          ),
        ),
      remove: store.remove.pipe(
        Effect.mapError((err) =>
          redactPortabilityError(err, {
            fallbackReason: "storage",
            fallbackMessage: "Failed to remove instance credential binding.",
          }),
        ),
      ),
    } satisfies InstanceCredentialBinding;
  });

  const openInstanceBinding = (driver: ProviderDriverKind, instanceId: ProviderInstanceId) =>
    openScopedBinding(driver, instanceId, "active");

  const openStagedBinding = (
    driver: ProviderDriverKind,
    instanceId: ProviderInstanceId,
    stagingId: string,
  ) => openScopedBinding(driver, instanceId, "staged", stagingId);

  const extractInstanceCredentials = Effect.fn("CredentialPortability.extractInstanceCredentials")(
    function* <Config = unknown, R = never>(
      input: ExtractInstanceCredentialsInput<Config, R>,
    ): Effect.fn.Return<ExtractedInstanceCredentials, PortabilityError, R> {
      const resolvedMethod = resolveMethodPortability(input.driver, input.methodId);
      const redactValues = collectInstanceRedactValues(input.instance);
      const includeCredential = input.includeCredential === true;
      const includeSecretReferences = input.includeSecretReferences === true;

      if (includeCredential && (!resolvedMethod.declared || !resolvedMethod.credentialExportable)) {
        return yield* new PortabilityError({
          reason: "unsupported_mode",
          message: "Credential export is not supported for this provider method.",
          retryable: false,
        });
      }

      const secretReferences: Array<PortabilityExportedSecretReference> = [];
      if (includeSecretReferences) {
        const projection = projectSafeInstanceSettings(input.driver, input.instance, {
          methodId: resolvedMethod.methodId,
        });
        for (const ref of projection.externalReferences) {
          if (secretReferences.length >= MAX_SECRET_REFERENCES) break;
          secretReferences.push(ref);
        }
      }

      if (!includeCredential) {
        return { secretReferences };
      }

      const fields: Record<string, string> = {};

      // 1. Driver hook for T3-owned instance-scoped secret settings.
      if (resolvedMethod.hooks.readEligibleCredential) {
        const hookCredential = yield* resolvedMethod.hooks
          .readEligibleCredential({
            instanceId: input.instanceId,
            driverKind: input.driver.driverKind,
            methodId: resolvedMethod.methodId,
            config: input.instance.config as Config,
            ...(input.instance.environment !== undefined
              ? { environment: input.instance.environment }
              : {}),
          })
          .pipe(
            Effect.mapError((err) =>
              redactPortabilityError(err, {
                fallbackReason: "storage",
                fallbackMessage: "Failed to read eligible instance credential.",
                redactValues,
              }),
            ),
          );

        if (hookCredential?.kind === "reusable_secret") {
          for (const [key, value] of Object.entries(hookCredential.fields)) {
            setCredentialField(fields, key, value);
          }
        }
      }

      // 2. Allowlisted instance-scoped environment variables with literal values (never process.env).
      const allowedEnvNames = collectAllowedCredentialEnvVarNames(
        input.driver,
        resolvedMethod.methodId,
        resolvedMethod.allowedExportEnvVarNames,
      );
      for (const variable of input.instance.environment ?? []) {
        if (!allowedEnvNames.has(variable.name)) continue;
        if (isSecretReference(variable.value)) continue;
        if (variable.valueRedacted === true) continue;
        setCredentialField(fields, variable.name, variable.value);
      }

      // 3. T3-owned instance-scoped secret in ServerSecretStore via ProviderCredentialStore.
      if (Object.keys(fields).length === 0) {
        const binding = yield* openInstanceBinding(input.driver.driverKind, input.instanceId);
        const storedBytes = yield* binding.get;
        if (Option.isSome(storedBytes)) {
          const decoded = decodeUtf8Secret(storedBytes.value);
          if (decoded !== undefined) {
            setCredentialField(fields, T3_CREDENTIAL_FIELD_KEY, decoded);
          }
        }
      }

      if (Object.keys(fields).length === 0) {
        return { secretReferences };
      }

      const credential = yield* decodeExportedCredential({
        kind: "reusable_secret",
        fields,
      }).pipe(
        Effect.mapError((err) =>
          redactPortabilityError(err, {
            fallbackReason: "storage",
            fallbackMessage: "Extracted credential failed schema validation.",
            redactValues: [...redactValues, ...Object.values(fields)],
          }),
        ),
      );

      return {
        credential,
        secretReferences,
      };
    },
  );

  const applyRestoredCredential = Effect.fn("CredentialPortability.applyRestoredCredential")(
    function* <Config = unknown, R = never>(
      input: ApplyInstanceCredentialInput<Config, R>,
    ): Effect.fn.Return<ProviderPortabilityApplyCredentialResult<Config>, PortabilityError, R> {
      const resolvedMethod = resolveMethodPortability(input.driver, input.methodId);
      const redactValues = [
        ...collectInstanceRedactValues(input.instance),
        ...(input.credential.kind === "reusable_secret"
          ? Object.values(input.credential.fields)
          : []),
      ];

      if (
        input.credential.kind === "reusable_secret" &&
        (!resolvedMethod.declared || !resolvedMethod.credentialExportable)
      ) {
        return yield* new PortabilityError({
          reason: "unsupported_mode",
          message: "Credential import is not supported for this provider method.",
          retryable: false,
        });
      }

      if (input.credential.kind === "reusable_secret") {
        const hasRedactedPlaceholder = Object.values(input.credential.fields).some(
          (value) => !isUsableLiteralSecret(value),
        );
        if (hasRedactedPlaceholder) {
          return yield* new PortabilityError({
            reason: "invalid_archive",
            message: "Cannot apply unresolved or redacted credential placeholder.",
            retryable: false,
          });
        }
      }

      if (resolvedMethod.hooks.applyRestoredCredential) {
        return yield* resolvedMethod.hooks
          .applyRestoredCredential({
            instanceId: input.instanceId,
            driverKind: input.driver.driverKind,
            methodId: resolvedMethod.methodId,
            config: input.instance.config as Config,
            credential: input.credential,
            ...(input.targetBindingId !== undefined
              ? { targetBindingId: input.targetBindingId }
              : {}),
          })
          .pipe(
            Effect.mapError((err) =>
              redactPortabilityError(err, {
                fallbackReason: "storage",
                fallbackMessage: "Failed to apply restored instance credential.",
                redactValues,
              }),
            ),
          );
      }

      if (input.credential.kind === "reusable_secret") {
        const t3Value = input.credential.fields[T3_CREDENTIAL_FIELD_KEY];
        if (isUsableLiteralSecret(t3Value)) {
          const binding =
            input.targetBindingId !== undefined
              ? yield* openStagedBinding(
                  input.driver.driverKind,
                  input.instanceId,
                  input.targetBindingId,
                )
              : yield* openInstanceBinding(input.driver.driverKind, input.instanceId);
          yield* binding.set(new TextEncoder().encode(t3Value.trim()));
        }
      }

      return {};
    },
  );

  return {
    openInstanceBinding,
    openStagedBinding,
    extractInstanceCredentials,
    applyRestoredCredential,
  };
});

export const layer = Layer.effect(CredentialPortability, makeCredentialPortability());
