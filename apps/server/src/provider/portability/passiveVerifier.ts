import type {
  ProviderInstanceEnvironment,
  ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import {
  PortabilityArchiveLocalId,
  PortabilityDuplicateResolution,
  PortabilityEntryOutcome,
  PortabilityError,
  PortabilityFallbackAlternative,
  PortabilityReasonDetail,
  PortabilityRedactedError,
  decodePortabilityPublicStrict,
  type PortabilityFallbackAlternativeKind,
  type PortabilityReasonCode,
} from "@t3tools/contracts/providerPortability";
import {
  resolveDriverPortability,
  resolveMethodPortability,
  type PortabilityDriverDescriptor,
  type ProviderPortabilityValidationResult,
  type ResolvedProviderPortabilityMethod,
} from "@t3tools/provider-core/server/portability";
import * as Cause from "effect/Cause";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";

import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import {
  redactPortabilityError,
  sanitizePortabilityErrorMessage,
} from "./credentialPortability.ts";

const DEFAULT_PASSIVE_TIMEOUT = Duration.seconds(5);
const MAX_DISPLAY_NAME_LENGTH = 128;
const MAX_ERROR_CODE_LENGTH = 128;
const MAX_LABEL_LENGTH = 128;
const MAX_MESSAGE_LENGTH = 512;

const SECRET_CONFIG_KEY_PATTERN =
  /(?:secret|token|password|passphrase|apikey|api_key|privatekey|private_key|credential|credentials|auth)/i;

const decodeOutcomeStrict = decodePortabilityPublicStrict(PortabilityEntryOutcome);

export interface PortabilityPassiveVerifierOptions {
  readonly defaultTimeout?: Duration.Input | undefined;
}

export interface VerifyRestoredAccountInput<Config = unknown, R = never> {
  readonly archiveLocalId: PortabilityArchiveLocalId;
  readonly driver: PortabilityDriverDescriptor<Config, R>;
  readonly instanceId: ProviderInstanceId;
  readonly resolution: PortabilityDuplicateResolution;
  readonly methodId?: string | undefined;
  readonly displayName?: string | undefined;
  readonly config: Config;
  readonly environment?: ProviderInstanceEnvironment | undefined;
  readonly driverInstalled?: boolean | undefined;
  readonly allowDisabledConfigOnly?: boolean | undefined;
  readonly hasExternalSecretReference?: boolean | undefined;
  readonly isExternalAccount?: boolean | undefined;
  readonly isLinkedHintOnly?: boolean | undefined;
  readonly priorCredentialPreserved?: boolean | undefined;
  readonly redactValues?: ReadonlyArray<string> | undefined;
  readonly timeout?: Duration.Input | undefined;
}

function clipText(value: string, maxLength: number): string {
  const trimmed = value.trim();
  return trimmed.length <= maxLength ? trimmed : trimmed.slice(0, maxLength);
}

function normalizeDisplayName(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed.slice(0, MAX_DISPLAY_NAME_LENGTH) : undefined;
}

function normalizeTimeout(timeout: Duration.Input | undefined): Duration.Duration {
  if (timeout === undefined) return DEFAULT_PASSIVE_TIMEOUT;
  const resolved = Duration.fromInputUnsafe(timeout);
  return Duration.isGreaterThan(resolved, Duration.zero) ? resolved : DEFAULT_PASSIVE_TIMEOUT;
}

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function collectConfigStringValues(
  value: unknown,
  out: Array<string>,
  secretOnly: boolean,
  depth = 0,
  parentKey = "",
): void {
  if (depth > 3 || value === null || value === undefined) return;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (
      trimmed.length >= 3 &&
      trimmed !== SECRET_REDACTED &&
      (!secretOnly || SECRET_CONFIG_KEY_PATTERN.test(parentKey))
    ) {
      out.push(trimmed);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectConfigStringValues(item, out, secretOnly, depth + 1, parentKey);
    }
    return;
  }
  if (isPlainRecord(value)) {
    for (const [key, entry] of Object.entries(value)) {
      collectConfigStringValues(entry, out, secretOnly, depth + 1, key);
    }
  }
}

function collectRedactLists<Config, R>(
  input: VerifyRestoredAccountInput<Config, R>,
): {
  readonly secretRedactValues: ReadonlyArray<string>;
  readonly errorRedactValues: ReadonlyArray<string>;
} {
  const secretValues: Array<string> = [];
  const allValues: Array<string> = [];

  for (const explicit of input.redactValues ?? []) {
    const trimmed = explicit.trim();
    if (trimmed.length >= 3) {
      secretValues.push(trimmed);
      allValues.push(trimmed);
    }
  }

  for (const variable of input.environment ?? []) {
    if (typeof variable.value !== "string") continue;
    const trimmed = variable.value.trim();
    if (trimmed.length < 3 || trimmed === SECRET_REDACTED) continue;
    allValues.push(trimmed);
    if (variable.sensitive || SECRET_CONFIG_KEY_PATTERN.test(variable.name)) {
      secretValues.push(trimmed);
    }
  }

  collectConfigStringValues(input.config, secretValues, true);
  collectConfigStringValues(input.config, allValues, false);

  return {
    secretRedactValues: secretValues,
    errorRedactValues: allValues,
  };
}

function sanitizeReasons(
  reasons: ReadonlyArray<PortabilityReasonDetail> | undefined,
  redactValues: ReadonlyArray<string>,
): Array<PortabilityReasonDetail> {
  if (!reasons || reasons.length === 0) return [];
  const out: Array<PortabilityReasonDetail> = [];
  const seen = new Set<string>();
  for (const reason of reasons) {
    const message = sanitizePortabilityErrorMessage(
      reason.message,
      redactValues,
      "Passive verification reported an issue.",
    );
    const key = `${reason.code}:${reason.severity}:${message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      code: reason.code,
      message,
      severity: reason.severity,
    });
  }
  return out;
}

function ensureReason(
  reasons: Array<PortabilityReasonDetail>,
  candidate: PortabilityReasonDetail,
): void {
  if (!reasons.some((existing) => existing.code === candidate.code)) {
    reasons.push(candidate);
  }
}

function defaultFallbackLabel(kind: PortabilityFallbackAlternativeKind): string {
  switch (kind) {
    case "sign_in":
      return "Sign in on this environment";
    case "single_owner_handoff":
      return "Transfer via single-owner handoff";
    case "link_account":
      return "Link host account";
    case "config_only_import":
      return "Import safe configuration only";
    case "install_driver":
      return "Install provider driver";
    case "bind_secret_reference":
      return "Bind secret reference on this environment";
    case "retry":
      return "Retry passive verification";
  }
}

function appendFallback(
  fallbacks: Array<PortabilityFallbackAlternative>,
  seen: Set<PortabilityFallbackAlternativeKind>,
  candidate: PortabilityFallbackAlternative,
  redactValues: ReadonlyArray<string>,
): void {
  if (seen.has(candidate.kind)) return;
  seen.add(candidate.kind);
  const label = clipText(
    sanitizePortabilityErrorMessage(
      candidate.label,
      redactValues,
      defaultFallbackLabel(candidate.kind),
    ),
    MAX_LABEL_LENGTH,
  );
  const description =
    candidate.description !== undefined
      ? clipText(
          sanitizePortabilityErrorMessage(
            candidate.description,
            redactValues,
            defaultFallbackLabel(candidate.kind),
          ),
          MAX_MESSAGE_LENGTH,
        )
      : undefined;
  fallbacks.push({
    kind: candidate.kind,
    label,
    ...(description !== undefined && description.length > 0 ? { description } : {}),
    ...(candidate.supportedExecutionModes !== undefined
      ? { supportedExecutionModes: [...candidate.supportedExecutionModes] }
      : {}),
  });
}

function buildMissingFallbacks(input: {
  readonly methodFallbacks: ReadonlyArray<PortabilityFallbackAlternative>;
  readonly resolvedMethod: ResolvedProviderPortabilityMethod | undefined;
  readonly driverInstalled: boolean;
  readonly hasExternalSecretReference: boolean;
  readonly isExternalAccount: boolean;
  readonly allowDisabledConfigOnly: boolean;
  readonly redactValues: ReadonlyArray<string>;
}): Array<PortabilityFallbackAlternative> {
  const fallbacks: Array<PortabilityFallbackAlternative> = [];
  const seen = new Set<PortabilityFallbackAlternativeKind>();

  if (!input.driverInstalled) {
    appendFallback(
      fallbacks,
      seen,
      { kind: "install_driver", label: defaultFallbackLabel("install_driver") },
      input.redactValues,
    );
  }
  appendFallback(
    fallbacks,
    seen,
    { kind: "sign_in", label: defaultFallbackLabel("sign_in") },
    input.redactValues,
  );
  if (
    input.hasExternalSecretReference ||
    input.resolvedMethod?.credentialOwner === "vault" ||
    input.resolvedMethod?.credentialExportable ||
    input.methodFallbacks.some((item) => item.kind === "bind_secret_reference")
  ) {
    appendFallback(
      fallbacks,
      seen,
      { kind: "bind_secret_reference", label: defaultFallbackLabel("bind_secret_reference") },
      input.redactValues,
    );
  }
  if (
    input.isExternalAccount ||
    input.methodFallbacks.some((item) => item.kind === "link_account")
  ) {
    appendFallback(
      fallbacks,
      seen,
      { kind: "link_account", label: defaultFallbackLabel("link_account") },
      input.redactValues,
    );
  }
  for (const methodFallback of input.methodFallbacks) {
    if (input.allowDisabledConfigOnly && methodFallback.kind === "config_only_import") continue;
    appendFallback(fallbacks, seen, methodFallback, input.redactValues);
  }
  if (!input.allowDisabledConfigOnly) {
    appendFallback(
      fallbacks,
      seen,
      { kind: "config_only_import", label: defaultFallbackLabel("config_only_import") },
      input.redactValues,
    );
  }
  return fallbacks;
}

function buildUnverifiedFallbacks(input: {
  readonly methodFallbacks: ReadonlyArray<PortabilityFallbackAlternative>;
  readonly hasExternalSecretReference: boolean;
  readonly includeRetry: boolean;
  readonly allowDisabledConfigOnly: boolean;
  readonly redactValues: ReadonlyArray<string>;
}): Array<PortabilityFallbackAlternative> {
  const fallbacks: Array<PortabilityFallbackAlternative> = [];
  const seen = new Set<PortabilityFallbackAlternativeKind>();

  if (input.includeRetry) {
    appendFallback(
      fallbacks,
      seen,
      { kind: "retry", label: defaultFallbackLabel("retry") },
      input.redactValues,
    );
  }
  appendFallback(
    fallbacks,
    seen,
    { kind: "sign_in", label: defaultFallbackLabel("sign_in") },
    input.redactValues,
  );
  appendFallback(
    fallbacks,
    seen,
    { kind: "link_account", label: defaultFallbackLabel("link_account") },
    input.redactValues,
  );
  if (input.hasExternalSecretReference) {
    appendFallback(
      fallbacks,
      seen,
      { kind: "bind_secret_reference", label: defaultFallbackLabel("bind_secret_reference") },
      input.redactValues,
    );
  }
  for (const methodFallback of input.methodFallbacks) {
    if (input.allowDisabledConfigOnly && methodFallback.kind === "config_only_import") continue;
    appendFallback(fallbacks, seen, methodFallback, input.redactValues);
  }
  if (!input.allowDisabledConfigOnly) {
    appendFallback(
      fallbacks,
      seen,
      { kind: "config_only_import", label: defaultFallbackLabel("config_only_import") },
      input.redactValues,
    );
  }
  return fallbacks;
}

function resolvePassiveTarget<Config, R>(
  driver: PortabilityDriverDescriptor<Config, R>,
  methodId: string | undefined,
) {
  const resolvedDriver = resolveDriverPortability(driver);
  const trimmedMethodId = methodId?.trim();
  if (!trimmedMethodId) {
    return {
      resolvedDriver,
      resolvedMethod: undefined,
      effectiveMethodId: "",
      validatePassive: resolvedDriver.validatePassive,
    };
  }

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

  return {
    resolvedDriver,
    resolvedMethod,
    effectiveMethodId: resolvedMethod.methodId,
    validatePassive: resolvedMethod.hooks.validatePassive ?? resolvedDriver.validatePassive,
  };
}

function buildStrictOutcome(candidate: PortabilityEntryOutcome): PortabilityEntryOutcome {
  try {
    return decodeOutcomeStrict(candidate);
  } catch {
    return decodeOutcomeStrict({
      archiveLocalId: candidate.archiveLocalId,
      driver: candidate.driver,
      status: "unverified",
      resolution: candidate.resolution,
      ...(candidate.committedInstanceId !== undefined
        ? { committedInstanceId: candidate.committedInstanceId }
        : {}),
      verificationStatus: "unverified",
      recoveryState: "requires_user_action",
      reasons: [
        {
          code: "credential_unverified",
          message: "Passive verification outcome required sanitization.",
          severity: "warning",
        },
      ],
      fallbackAlternatives: [
        { kind: "sign_in", label: defaultFallbackLabel("sign_in") },
        { kind: "link_account", label: defaultFallbackLabel("link_account") },
      ],
    });
  }
}

function buildDisabledConfigOnlyReason(
  hasExternalAccount: boolean,
  hasExternalSecretReference: boolean,
): PortabilityReasonDetail {
  if (hasExternalSecretReference) {
    return {
      code: "vault_reference_unresolved",
      message:
        "Configuration imported in disabled state with unresolved secret reference; bind secret on this environment before enabling.",
      severity: "info",
    };
  }
  if (hasExternalAccount) {
    return {
      code: "provider_external_login",
      message:
        "Configuration imported in disabled state without overwriting credentials or falling back to another account; sign in on this environment to enable.",
      severity: "info",
    };
  }
  return {
    code: "credential_unverified",
    message:
      "Configuration imported in disabled state without activating credentials or falling back to another account.",
    severity: "info",
  };
}

function mapPassiveErrorCode(error: unknown): string {
  if (Predicate.isTagged(error, "PortabilityError")) {
    const portabilityError = error as PortabilityError;
    if (portabilityError.reason === "host_offline") {
      return "passive_validation_offline";
    }
    return clipText(`passive_validation_${portabilityError.reason}`, MAX_ERROR_CODE_LENGTH);
  }
  return "passive_validation_error";
}

function buildRedactedError(input: {
  readonly code: string;
  readonly message: string;
  readonly retryable: boolean;
  readonly remediation: PortabilityFallbackAlternative;
}): PortabilityRedactedError {
  return {
    code: clipText(input.code, MAX_ERROR_CODE_LENGTH),
    message: clipText(input.message, MAX_MESSAGE_LENGTH),
    retryable: input.retryable,
    remediation: input.remediation,
  };
}

function mapValidationResult<Config, R>(
  input: VerifyRestoredAccountInput<Config, R>,
  resolvedMethod: ResolvedProviderPortabilityMethod<Config, R> | undefined,
  validation: ProviderPortabilityValidationResult,
  secretRedactValues: ReadonlyArray<string>,
  displayName: string | undefined,
): PortabilityEntryOutcome {
  const allowDisabledConfigOnly = input.allowDisabledConfigOnly === true;
  const driverInstalled = input.driverInstalled !== false;
  const hasExternalSecretReference = input.hasExternalSecretReference === true;
  const isExternalAccount =
    input.isExternalAccount === true ||
    resolvedMethod?.credentialOwner === "provider" ||
    resolvedMethod?.credentialOwner === "external";
  const methodFallbacks = resolvedMethod?.fallbackAlternatives ?? [];
  const reasons = sanitizeReasons(validation.reasons, secretRedactValues);
  const statusString = validation.status as string;

  switch (statusString) {
    case "valid": {
      if (allowDisabledConfigOnly) {
        ensureReason(
          reasons,
          buildDisabledConfigOnlyReason(isExternalAccount, hasExternalSecretReference),
        );
        return buildStrictOutcome({
          archiveLocalId: input.archiveLocalId,
          driver: input.driver.driverKind,
          status: "disabled_config_only",
          resolution: input.resolution,
          committedInstanceId: input.instanceId,
          ...(displayName !== undefined ? { displayName } : {}),
          verificationStatus: "not_applicable",
          recoveryState: "requires_user_action",
          reasons,
          fallbackAlternatives: buildUnverifiedFallbacks({
            methodFallbacks,
            hasExternalSecretReference,
            includeRetry: false,
            allowDisabledConfigOnly: true,
            redactValues: secretRedactValues,
          }),
        });
      }
      return buildStrictOutcome({
        archiveLocalId: input.archiveLocalId,
        driver: input.driver.driverKind,
        status: input.resolution === "replace" ? "replaced" : "imported",
        resolution: input.resolution,
        committedInstanceId: input.instanceId,
        ...(displayName !== undefined ? { displayName } : {}),
        verificationStatus: "verified",
        recoveryState: "complete",
        reasons,
        fallbackAlternatives: [],
      });
    }

    case "expired": {
      ensureReason(reasons, {
        code: "credential_expired",
        message: "Restored credential has expired and requires re-authentication.",
        severity: "warning",
      });
      const fallbacks = buildUnverifiedFallbacks({
        methodFallbacks,
        hasExternalSecretReference,
        includeRetry: false,
        allowDisabledConfigOnly,
        redactValues: secretRedactValues,
      });
      return buildStrictOutcome({
        archiveLocalId: input.archiveLocalId,
        driver: input.driver.driverKind,
        status: allowDisabledConfigOnly ? "disabled_config_only" : "expired",
        resolution: input.resolution,
        committedInstanceId: input.instanceId,
        ...(displayName !== undefined ? { displayName } : {}),
        verificationStatus: allowDisabledConfigOnly ? "unverified" : "expired",
        recoveryState: "requires_user_action",
        reasons,
        fallbackAlternatives: fallbacks,
      });
    }

    case "missing": {
      const missingCode: PortabilityReasonCode = hasExternalSecretReference
        ? "vault_reference_unresolved"
        : "credential_unverified";
      ensureReason(reasons, {
        code: missingCode,
        message: hasExternalSecretReference
          ? "External secret reference is missing a destination binding on this environment."
          : "No usable credential was found for this restored account; passive verification will not fall back to ambient or sibling credentials.",
        severity: "warning",
      });
      if (allowDisabledConfigOnly) {
        ensureReason(
          reasons,
          buildDisabledConfigOnlyReason(isExternalAccount, hasExternalSecretReference),
        );
      }
      return buildStrictOutcome({
        archiveLocalId: input.archiveLocalId,
        driver: input.driver.driverKind,
        status: allowDisabledConfigOnly ? "disabled_config_only" : "unverified",
        resolution: input.resolution,
        committedInstanceId: input.instanceId,
        ...(displayName !== undefined ? { displayName } : {}),
        verificationStatus: "unverified",
        recoveryState: "requires_user_action",
        reasons,
        fallbackAlternatives: buildMissingFallbacks({
          methodFallbacks,
          resolvedMethod: resolvedMethod as ResolvedProviderPortabilityMethod | undefined,
          driverInstalled,
          hasExternalSecretReference,
          isExternalAccount,
          allowDisabledConfigOnly,
          redactValues: secretRedactValues,
        }),
      });
    }

    case "offline":
    case "unreachable": {
      ensureReason(reasons, {
        code: "credential_unverified",
        message:
          "Provider verification target is offline or unreachable; retry or sign in on this environment.",
        severity: "warning",
      });
      const firstMessage =
        reasons[0]?.message ??
        "Provider verification target is offline or unreachable; retry or sign in on this environment.";
      return buildStrictOutcome({
        archiveLocalId: input.archiveLocalId,
        driver: input.driver.driverKind,
        status: allowDisabledConfigOnly ? "disabled_config_only" : "unverified",
        resolution: input.resolution,
        committedInstanceId: input.instanceId,
        ...(displayName !== undefined ? { displayName } : {}),
        verificationStatus: "unverified",
        recoveryState: "requires_user_action",
        error: buildRedactedError({
          code: "passive_validation_offline",
          message: firstMessage,
          retryable: true,
          remediation: { kind: "retry", label: defaultFallbackLabel("retry") },
        }),
        reasons,
        fallbackAlternatives: buildUnverifiedFallbacks({
          methodFallbacks,
          hasExternalSecretReference,
          includeRetry: true,
          allowDisabledConfigOnly,
          redactValues: secretRedactValues,
        }),
      });
    }

    case "invalid": {
      ensureReason(reasons, {
        code: "policy_restricted",
        message: "Restored credentials failed passive validation and cannot be activated.",
        severity: "blocking",
      });
      const errorMessage =
        reasons.find((reason) => reason.severity === "blocking")?.message ??
        reasons[0]?.message ??
        "Restored credentials failed passive validation and cannot be activated.";
      const fallbacks: Array<PortabilityFallbackAlternative> = [];
      const seen = new Set<PortabilityFallbackAlternativeKind>();
      appendFallback(
        fallbacks,
        seen,
        { kind: "sign_in", label: defaultFallbackLabel("sign_in") },
        secretRedactValues,
      );
      if (hasExternalSecretReference) {
        appendFallback(
          fallbacks,
          seen,
          { kind: "bind_secret_reference", label: defaultFallbackLabel("bind_secret_reference") },
          secretRedactValues,
        );
      }
      appendFallback(
        fallbacks,
        seen,
        { kind: "config_only_import", label: defaultFallbackLabel("config_only_import") },
        secretRedactValues,
      );
      return buildStrictOutcome({
        archiveLocalId: input.archiveLocalId,
        driver: input.driver.driverKind,
        status: "failed",
        resolution: input.resolution,
        ...(displayName !== undefined ? { displayName } : {}),
        verificationStatus: "unverified",
        recoveryState: input.priorCredentialPreserved
          ? "rolled_back_to_prior"
          : "requires_user_action",
        error: buildRedactedError({
          code: "passive_validation_invalid",
          message: errorMessage,
          retryable: false,
          remediation: { kind: "sign_in", label: defaultFallbackLabel("sign_in") },
        }),
        reasons,
        fallbackAlternatives: fallbacks,
      });
    }

    case "unverified":
    default: {
      ensureReason(reasons, {
        code: isExternalAccount ? "provider_external_login" : "credential_unverified",
        message: isExternalAccount
          ? "Provider account uses host-managed or external credentials that cannot be verified passively; sign in or link a host account."
          : "Account credentials could not be passively verified on this environment.",
        severity: "warning",
      });
      if (allowDisabledConfigOnly) {
        ensureReason(
          reasons,
          buildDisabledConfigOnlyReason(isExternalAccount, hasExternalSecretReference),
        );
      }
      return buildStrictOutcome({
        archiveLocalId: input.archiveLocalId,
        driver: input.driver.driverKind,
        status: allowDisabledConfigOnly ? "disabled_config_only" : "unverified",
        resolution: input.resolution,
        committedInstanceId: input.instanceId,
        ...(displayName !== undefined ? { displayName } : {}),
        verificationStatus: "unverified",
        recoveryState: "requires_user_action",
        reasons,
        fallbackAlternatives: buildUnverifiedFallbacks({
          methodFallbacks,
          hasExternalSecretReference,
          includeRetry: false,
          allowDisabledConfigOnly,
          redactValues: secretRedactValues,
        }),
      });
    }
  }
}

const runVerifyRestoredAccount = Effect.fnUntraced(function* <Config = unknown, R = never>(
  input: VerifyRestoredAccountInput<Config, R>,
): Effect.fn.Return<PortabilityEntryOutcome, never, R> {
  const { secretRedactValues, errorRedactValues } = collectRedactLists(input);
  const displayName = normalizeDisplayName(
    input.displayName
      ? sanitizePortabilityErrorMessage(
          input.displayName,
          secretRedactValues,
          input.driver.metadata.displayName,
        )
      : undefined,
  );

  if (input.resolution === "skip") {
    return buildStrictOutcome({
      archiveLocalId: input.archiveLocalId,
      driver: input.driver.driverKind,
      status: "skipped",
      resolution: "skip",
      ...(displayName !== undefined ? { displayName } : {}),
      verificationStatus: "not_applicable",
      recoveryState: "complete",
      reasons: [],
      fallbackAlternatives: [],
    });
  }

  const { resolvedMethod, effectiveMethodId, validatePassive } = resolvePassiveTarget(
    input.driver,
    input.methodId,
  );
  const allowDisabledConfigOnly = input.allowDisabledConfigOnly === true;
  const hasExternalSecretReference = input.hasExternalSecretReference === true;
  const isExternalAccount =
    input.isExternalAccount === true ||
    resolvedMethod?.credentialOwner === "provider" ||
    resolvedMethod?.credentialOwner === "external";
  const methodFallbacks = resolvedMethod?.fallbackAlternatives ?? [];

  if (input.driverInstalled === false) {
    return buildStrictOutcome({
      archiveLocalId: input.archiveLocalId,
      driver: input.driver.driverKind,
      status: allowDisabledConfigOnly ? "disabled_config_only" : "unverified",
      resolution: input.resolution,
      committedInstanceId: input.instanceId,
      ...(displayName !== undefined ? { displayName } : {}),
      verificationStatus: allowDisabledConfigOnly ? "not_applicable" : "unverified",
      recoveryState: "requires_user_action",
      reasons: [
        {
          code: "driver_not_installed",
          message: "Provider driver runtime is not installed on this environment.",
          severity: "warning",
        },
      ],
      fallbackAlternatives: buildMissingFallbacks({
        methodFallbacks,
        resolvedMethod: resolvedMethod as ResolvedProviderPortabilityMethod | undefined,
        driverInstalled: false,
        hasExternalSecretReference,
        isExternalAccount,
        allowDisabledConfigOnly,
        redactValues: secretRedactValues,
      }),
    });
  }

  if (input.isLinkedHintOnly === true) {
    return buildStrictOutcome({
      archiveLocalId: input.archiveLocalId,
      driver: input.driver.driverKind,
      status: allowDisabledConfigOnly ? "disabled_config_only" : "unverified",
      resolution: input.resolution,
      committedInstanceId: input.instanceId,
      ...(displayName !== undefined ? { displayName } : {}),
      verificationStatus: allowDisabledConfigOnly ? "not_applicable" : "unverified",
      recoveryState: "requires_user_action",
      reasons: [
        {
          code: "local_execution_unsupported",
          message:
            "Linked account hint grants no local authority; request a linked host grant or sign in directly.",
          severity: "info",
        },
      ],
      fallbackAlternatives: buildUnverifiedFallbacks({
        methodFallbacks,
        hasExternalSecretReference,
        includeRetry: false,
        allowDisabledConfigOnly,
        redactValues: secretRedactValues,
      }),
    });
  }

  if (!validatePassive) {
    const reasons: Array<PortabilityReasonDetail> = [
      allowDisabledConfigOnly
        ? buildDisabledConfigOnlyReason(isExternalAccount, hasExternalSecretReference)
        : {
            code: "credential_unverified",
            message:
              "Driver does not declare passive credential verification; account cannot be marked verified automatically.",
            severity: "warning",
          },
    ];
    return buildStrictOutcome({
      archiveLocalId: input.archiveLocalId,
      driver: input.driver.driverKind,
      status: allowDisabledConfigOnly ? "disabled_config_only" : "unverified",
      resolution: input.resolution,
      committedInstanceId: input.instanceId,
      ...(displayName !== undefined ? { displayName } : {}),
      verificationStatus: allowDisabledConfigOnly ? "not_applicable" : "unverified",
      recoveryState: "requires_user_action",
      reasons,
      fallbackAlternatives: buildUnverifiedFallbacks({
        methodFallbacks,
        hasExternalSecretReference,
        includeRetry: false,
        allowDisabledConfigOnly,
        redactValues: secretRedactValues,
      }),
    });
  }

  const timeoutDuration = normalizeTimeout(input.timeout);

  type PassiveCallOutcome =
    | { readonly kind: "result"; readonly result: ProviderPortabilityValidationResult }
    | { readonly kind: "timeout" }
    | { readonly kind: "error"; readonly cause: Cause.Cause<unknown> };

  const passiveCall = yield* Effect.suspend(() =>
    validatePassive({
      instanceId: input.instanceId,
      driverKind: input.driver.driverKind,
      methodId: effectiveMethodId,
      config: input.config,
      ...(input.environment !== undefined ? { environment: input.environment } : {}),
    }),
  ).pipe(
    Effect.timeoutOption(timeoutDuration),
    Effect.map((maybeResult): PassiveCallOutcome =>
      Option.isSome(maybeResult)
        ? { kind: "result", result: maybeResult.value }
        : { kind: "timeout" },
    ),
    Effect.catchCause((cause) =>
      Cause.hasInterruptsOnly(cause)
        ? Effect.interrupt
        : Effect.succeed<PassiveCallOutcome>({ kind: "error", cause }),
    ),
  );

  if (passiveCall.kind === "timeout") {
    const timeoutMessage =
      "Passive credential verification timed out; retry or sign in on this environment.";
    return buildStrictOutcome({
      archiveLocalId: input.archiveLocalId,
      driver: input.driver.driverKind,
      status: allowDisabledConfigOnly ? "disabled_config_only" : "unverified",
      resolution: input.resolution,
      committedInstanceId: input.instanceId,
      ...(displayName !== undefined ? { displayName } : {}),
      verificationStatus: "unverified",
      recoveryState: "requires_user_action",
      error: buildRedactedError({
        code: "passive_validation_timeout",
        message: timeoutMessage,
        retryable: true,
        remediation: { kind: "retry", label: defaultFallbackLabel("retry") },
      }),
      reasons: [
        {
          code: "credential_unverified",
          message: timeoutMessage,
          severity: "warning",
        },
      ],
      fallbackAlternatives: buildUnverifiedFallbacks({
        methodFallbacks,
        hasExternalSecretReference,
        includeRetry: true,
        allowDisabledConfigOnly,
        redactValues: secretRedactValues,
      }),
    });
  }

  if (passiveCall.kind === "error") {
    const rawError = Cause.squash(passiveCall.cause);
    const redacted = redactPortabilityError(rawError, {
      fallbackReason: "host_offline",
      fallbackMessage: "Passive credential verification failed or target is unreachable.",
      redactValues: errorRedactValues,
    });
    return buildStrictOutcome({
      archiveLocalId: input.archiveLocalId,
      driver: input.driver.driverKind,
      status: allowDisabledConfigOnly ? "disabled_config_only" : "unverified",
      resolution: input.resolution,
      committedInstanceId: input.instanceId,
      ...(displayName !== undefined ? { displayName } : {}),
      verificationStatus: "unverified",
      recoveryState: "requires_user_action",
      error: buildRedactedError({
        code: mapPassiveErrorCode(rawError),
        message: redacted.message,
        retryable: true,
        remediation: { kind: "retry", label: defaultFallbackLabel("retry") },
      }),
      reasons: [
        {
          code: "credential_unverified",
          message: redacted.message,
          severity: "warning",
        },
      ],
      fallbackAlternatives: buildUnverifiedFallbacks({
        methodFallbacks,
        hasExternalSecretReference,
        includeRetry: true,
        allowDisabledConfigOnly,
        redactValues: secretRedactValues,
      }),
    });
  }

  return mapValidationResult(
    input,
    resolvedMethod,
    passiveCall.result,
    secretRedactValues,
    displayName,
  );
});

/**
 * Runs passive-only post-restore validation through the resolved driver/method `validatePassive`
 * hook with bounded timeout and strict redaction. Never spawns subprocesses, makes outbound
 * network calls, reads ambient `process.env`, or falls back to sibling accounts.
 */
export const verifyRestoredAccount = Effect.fn("PortabilityPassiveVerifier.verifyRestoredAccount")(
  function* <Config = unknown, R = never>(
    input: VerifyRestoredAccountInput<Config, R>,
  ): Effect.fn.Return<PortabilityEntryOutcome, never, R> {
    return yield* runVerifyRestoredAccount(input);
  },
);

export class PortabilityPassiveVerifier extends Context.Service<
  PortabilityPassiveVerifier,
  {
    readonly verifyRestoredAccount: <Config = unknown, R = never>(
      input: VerifyRestoredAccountInput<Config, R>,
    ) => Effect.Effect<PortabilityEntryOutcome, never, R>;
  }
>()("t3/provider/portability/passiveVerifier/PortabilityPassiveVerifier") {}

export function makePortabilityPassiveVerifier(
  options?: PortabilityPassiveVerifierOptions,
): PortabilityPassiveVerifier["Service"] {
  const defaultTimeout = normalizeTimeout(options?.defaultTimeout);
  return PortabilityPassiveVerifier.of({
    verifyRestoredAccount: Effect.fn("PortabilityPassiveVerifier.verifyRestoredAccount")(function* <
      Config = unknown,
      R = never,
    >(
      input: VerifyRestoredAccountInput<Config, R>,
    ): Effect.fn.Return<PortabilityEntryOutcome, never, R> {
      return yield* runVerifyRestoredAccount({
        ...input,
        timeout: input.timeout ?? defaultTimeout,
      });
    }),
  });
}

export const layer = Layer.sync(PortabilityPassiveVerifier, () => makePortabilityPassiveVerifier());
