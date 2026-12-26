import {
  ProviderInstanceEnvironmentVariableName,
  type ProviderInstanceEnvironment,
  type ProviderInstanceEnvironmentVariable,
} from "@t3tools/contracts/providerInstance";
import type {
  PortabilityExportedCredential,
  PortabilityReasonDetail,
} from "@t3tools/contracts/providerPortability";
import type { ServerProvider } from "@t3tools/contracts/server";
import { isSecretReference } from "@t3tools/contracts/settingsSecretValue";
import type {
  ProviderPortabilityApplyCredentialInput,
  ProviderPortabilityApplyCredentialResult,
  ProviderPortabilityHookInput,
  ProviderPortabilityValidationResult,
} from "@t3tools/provider-core/server/portability";
import {
  defaultProviderContinuationIdentity,
  type ProviderDriver,
  type ProviderInstance,
} from "@t3tools/provider-core/server/driver";
import { ProviderDriverError } from "@t3tools/provider-core/server/errors";
import {
  makeLazyProviderAdapter,
  makeLazyProviderTextGeneration,
} from "@t3tools/provider-core/server/lazyAdapter";
import {
  makeCachedProviderMaintenanceResolution,
  resolveProviderMaintenanceCapabilitiesEffect,
} from "@t3tools/provider-core/server/maintenanceResolver";
import { makeManagedServerProvider } from "@t3tools/provider-core/server/managedProvider";
import { expandHomePath } from "@t3tools/provider-core/server/pathExpansion";
import * as ProviderHost from "@t3tools/provider-core/server/ProviderHost";
import * as ProviderLatestVersions from "@t3tools/provider-core/server/ProviderLatestVersions";
import { turnScopedSelectionTransition } from "@t3tools/provider-core/server/selectionTransition";
import type { ServerProviderDraft } from "@t3tools/provider-core/server/snapshotProbe";
import {
  haveProviderSnapshotSettingsChanged,
  makeProviderSnapshotSettingsSource,
  type ProviderSnapshotSettings,
} from "@t3tools/provider-core/server/snapshotSettings";
import { AgentScope } from "@t3tools/shared/AgentScope";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Effect from "effect/Effect";
import type * as SecureRandom from "effect/crypto/SecureRandom";
import * as Equal from "effect/Equal";
import * as FileSystem from "effect/FileSystem";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import * as HttpClient from "effect/http/HttpClient";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import { CopilotSettings } from "../settings.ts";
import type { CopilotAdapterDriverEnv } from "./adapter.ts";
import { makeCopilotAuth } from "./auth.ts";
import { CopilotProviderCapabilities } from "./capabilities.ts";
import { CopilotMaintenanceResolver } from "./maintenance.ts";
import { withCopilotAgents } from "./models.ts";
import {
  COPILOT_PROVIDER,
  copilotInstanceEnvironment,
  hasGitHubToken,
  type CopilotModel,
} from "./sdk.ts";
import {
  checkCopilotProvider,
  discoverCopilotWorkspace,
  enrichCopilotSnapshot,
  makePendingCopilotProvider,
} from "./status.ts";
import { copilotUsageReader } from "./usage.ts";

const decodeSettings = Schema.decodeSync(CopilotSettings);

const COPILOT_INSTANCE_TOKEN_ENV_NAMES = [
  "COPILOT_GITHUB_TOKEN",
  "GITHUB_TOKEN",
  "GH_TOKEN",
] as const;
const COPILOT_TOKEN_ENV_PATTERN = /^(?:COPILOT_GITHUB_TOKEN|GH_TOKEN|GITHUB_TOKEN)$/iu;
const COPILOT_DEFAULT_TOKEN_ENV_NAME =
  ProviderInstanceEnvironmentVariableName.make("COPILOT_GITHUB_TOKEN");
// Matches SECRET_REDACTED placeholder from server settings redaction without importing apps/server.
const REDACTED_SECRET_PLACEHOLDER = "\u2022\u2022\u2022\u2022\u2022\u2022";

const COPILOT_REPO_AUTH_SEPARATE_REASON: PortabilityReasonDetail = {
  code: "ambient_credential_excluded",
  message:
    "Host environment tokens, shared gh CLI logins, and repository git credentials are never exported and stay separate and unchanged.",
  severity: "info",
};

function isUsableCopilotTokenLiteral(value: unknown): value is string {
  if (
    typeof value !== "string" ||
    value === REDACTED_SECRET_PLACEHOLDER ||
    value.includes(REDACTED_SECRET_PLACEHOLDER)
  ) {
    return false;
  }
  return value.trim().length > 0;
}

function inspectExplicitCopilotTokens(environment: ProviderInstanceEnvironment | undefined): {
  readonly fields: Record<string, string>;
  readonly hasSecretReference: boolean;
} {
  const fields: Record<string, string> = {};
  let hasSecretReference = false;
  for (const variable of environment ?? []) {
    if (!COPILOT_TOKEN_ENV_PATTERN.test(variable.name)) continue;
    if (isSecretReference(variable.value)) {
      hasSecretReference = true;
      continue;
    }
    if (variable.valueRedacted !== true && isUsableCopilotTokenLiteral(variable.value)) {
      fields[variable.name] = variable.value.trim();
    }
  }
  return { fields, hasSecretReference };
}

function validateCopilotInstanceToken(
  input: ProviderPortabilityHookInput<CopilotSettings>,
): Effect.Effect<ProviderPortabilityValidationResult> {
  const { fields, hasSecretReference } = inspectExplicitCopilotTokens(input.environment);
  if (Object.keys(fields).length > 0) {
    return Effect.succeed({ status: "valid" });
  }
  if (hasSecretReference) {
    return Effect.succeed({
      status: "unverified",
      reasons: [
        {
          code: "vault_reference_unresolved",
          message:
            "Instance GitHub token uses an external secret reference that is preserved as a descriptor without resolving its value.",
          severity: "info",
        },
      ],
    });
  }
  return Effect.succeed({
    status: "missing",
    reasons: [
      {
        code: "ambient_credential_excluded",
        message:
          "No explicit instance GitHub token is configured; ambient host tokens and shared gh CLI logins are never exported.",
        severity: "warning",
      },
    ],
  });
}

function readCopilotInstanceToken(
  input: ProviderPortabilityHookInput<CopilotSettings>,
): Effect.Effect<PortabilityExportedCredential | null> {
  const { fields } = inspectExplicitCopilotTokens(input.environment);
  return Effect.succeed(
    Object.keys(fields).length > 0 ? { kind: "reusable_secret", fields } : null,
  );
}

function applyCopilotRestoredToken(
  input: ProviderPortabilityApplyCredentialInput<CopilotSettings>,
): Effect.Effect<ProviderPortabilityApplyCredentialResult<CopilotSettings>> {
  if (input.credential.kind === "external_reference") {
    const name =
      input.credential.envVarName && COPILOT_TOKEN_ENV_PATTERN.test(input.credential.envVarName)
        ? input.credential.envVarName
        : COPILOT_DEFAULT_TOKEN_ENV_NAME;
    return Effect.succeed({
      environment: [{ name, value: input.credential.reference, sensitive: true }],
    });
  }
  if (input.credential.kind !== "reusable_secret") {
    return Effect.succeed({});
  }
  const restored: Array<ProviderInstanceEnvironmentVariable> = [];
  const seen = new Set<string>();
  for (const [key, value] of Object.entries(input.credential.fields)) {
    if (!isUsableCopilotTokenLiteral(value)) continue;
    const targetName = COPILOT_TOKEN_ENV_PATTERN.test(key)
      ? ProviderInstanceEnvironmentVariableName.make(key)
      : key === "t3Credential" || key === "token"
        ? COPILOT_DEFAULT_TOKEN_ENV_NAME
        : undefined;
    if (!targetName || seen.has(targetName)) continue;
    seen.add(targetName);
    restored.push({ name: targetName, value: value.trim(), sensitive: true });
  }
  return Effect.succeed(restored.length > 0 ? { environment: restored } : {});
}

export type CopilotDriverEnv =
  | CopilotAdapterDriverEnv
  | ChildProcessSpawner.ChildProcessSpawner
  | HttpClient.HttpClient
  | ProviderLatestVersions.ProviderLatestVersions
  | SecureRandom.SecureRandom;

export const CopilotDriver = {
  usage: copilotUsageReader,
  driverKind: COPILOT_PROVIDER,
  metadata: {
    displayName: "GitHub Copilot",
    supportsMultipleInstances: true,
  },
  configSchema: CopilotSettings,
  defaultConfig: () => decodeSettings({}),
  portability: {
    disposition: "external_sign_in_required",
    allowedConfigKeys: ["customModels"],
    allowedOptionKeys: ["reasoningEffort", "contextWindow", "autoTier", "agent"],
    reasons: [
      {
        code: "provider_external_login",
        message:
          "GitHub Copilot logins and shared gh CLI sessions belong to the host; repository git and gh credentials stay separate and unchanged.",
        severity: "info",
      },
      COPILOT_REPO_AUTH_SEPARATE_REASON,
    ],
    fallbackAlternatives: [
      { kind: "sign_in", label: "Sign in with GitHub Copilot on destination" },
      { kind: "link_account", label: "Link host GitHub Copilot account" },
      { kind: "config_only_import", label: "Export safe configuration only" },
    ],
    methods: [
      {
        methodId: "instance-token",
        label: "Instance GitHub token",
        credentialOwner: "t3",
        credentialExportable: true,
        singleOwnerTransferSupported: false,
        executionModes: ["host"],
        disposition: "independent_reusable",
        allowedExportEnvVarNames: COPILOT_INSTANCE_TOKEN_ENV_NAMES,
        reasons: [
          {
            code: "reusable_credential_supported",
            message:
              "An explicit instance-scoped GitHub token can be exported into an encrypted archive and restored on another host without touching git or gh CLI authentication.",
            severity: "info",
          },
          COPILOT_REPO_AUTH_SEPARATE_REASON,
        ],
        fallbackAlternatives: [
          { kind: "bind_secret_reference", label: "Bind secret reference on destination" },
          { kind: "sign_in", label: "Sign in with GitHub Copilot on destination" },
          { kind: "config_only_import", label: "Export safe configuration only" },
        ],
        validatePassive: validateCopilotInstanceToken,
        readEligibleCredential: readCopilotInstanceToken,
        applyRestoredCredential: applyCopilotRestoredToken,
      },
      {
        methodId: "github",
        label: "GitHub.com",
        credentialOwner: "provider",
        credentialExportable: false,
        singleOwnerTransferSupported: false,
        executionModes: ["host"],
        disposition: "external_sign_in_required",
        reasons: [
          {
            code: "provider_external_login",
            message:
              "GitHub.com Copilot login is managed externally by the Copilot CLI and host keychain; repository authentication (gh / git credentials) stays separate and unchanged.",
            severity: "info",
          },
          COPILOT_REPO_AUTH_SEPARATE_REASON,
        ],
        fallbackAlternatives: [
          { kind: "sign_in", label: "Sign in with GitHub.com on destination" },
          { kind: "link_account", label: "Link host GitHub Copilot account" },
          { kind: "config_only_import", label: "Export safe configuration only" },
        ],
        validatePassive: () =>
          Effect.succeed({
            status: "unverified",
            reasons: [
              {
                code: "provider_external_login",
                message:
                  "GitHub.com Copilot login is stored externally by the Copilot CLI; repository git and gh credentials stay separate and unchanged.",
                severity: "info",
              },
            ],
          }),
      },
      {
        methodId: "enterprise",
        label: "GitHub Enterprise Cloud (ghe.com)",
        credentialOwner: "provider",
        credentialExportable: false,
        singleOwnerTransferSupported: false,
        executionModes: ["host"],
        disposition: "external_sign_in_required",
        reasons: [
          {
            code: "provider_external_login",
            message:
              "GitHub Enterprise Cloud Copilot login is managed externally by the Copilot CLI; repository authentication (gh / git credentials) stays separate and unchanged.",
            severity: "info",
          },
          COPILOT_REPO_AUTH_SEPARATE_REASON,
        ],
        fallbackAlternatives: [
          { kind: "sign_in", label: "Sign in with GitHub Enterprise Cloud on destination" },
          { kind: "link_account", label: "Link host GitHub Copilot Enterprise account" },
          { kind: "config_only_import", label: "Export safe configuration only" },
        ],
        validatePassive: () =>
          Effect.succeed({
            status: "unverified",
            reasons: [
              {
                code: "provider_external_login",
                message:
                  "GitHub Enterprise Cloud Copilot login is stored externally by the Copilot CLI; repository git and gh credentials stay separate and unchanged.",
                severity: "info",
              },
            ],
          }),
      },
      {
        methodId: "gh-cli",
        label: "GitHub CLI (gh) login",
        credentialOwner: "provider",
        credentialExportable: false,
        singleOwnerTransferSupported: false,
        executionModes: ["host"],
        disposition: "external_sign_in_required",
        reasons: [
          {
            code: "provider_external_login",
            message:
              "Shared GitHub CLI (gh) authentication belongs to the host environment and cannot be exported; repository authentication (gh / git credentials) stays separate and unchanged.",
            severity: "info",
          },
          COPILOT_REPO_AUTH_SEPARATE_REASON,
        ],
        fallbackAlternatives: [
          { kind: "sign_in", label: "Sign in with GitHub Copilot or gh CLI on destination" },
          { kind: "link_account", label: "Link host GitHub Copilot account" },
          { kind: "config_only_import", label: "Export safe configuration only" },
        ],
        validatePassive: () =>
          Effect.succeed({
            status: "unverified",
            reasons: [
              {
                code: "ambient_credential_excluded",
                message:
                  "Shared gh CLI authentication is host-managed and excluded from export; repository authentication stays unchanged.",
                severity: "info",
              },
            ],
          }),
      },
    ],
  },
  create: Effect.fn("CopilotDriver.create")(function* ({
    instanceId,
    displayName,
    accentColor,
    environment,
    enabled,
    config,
  }) {
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;
    const fileSystem = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const httpClient = yield* HttpClient.HttpClient;
    const latestVersions = yield* ProviderLatestVersions.ProviderLatestVersions;
    const host = yield* ProviderHost.ProviderHost;
    const agentScope = yield* AgentScope;
    // Copilot scans its directory for skills; the server's own is $HOME on packaged desktop.
    const probeCwd = path.join(host.paths.providerStatusCacheDir, "copilot-status-probe");
    const processEnv = yield* copilotInstanceEnvironment(environment);
    const usesOwnToken = hasGitHubToken(processEnv);
    const continuationIdentity = defaultProviderContinuationIdentity({
      driverKind: COPILOT_PROVIDER,
      instanceId,
    });
    const stampIdentity = (snapshot: ServerProviderDraft): ServerProvider => ({
      ...snapshot,
      instanceId,
      driver: COPILOT_PROVIDER,
      ...(displayName ? { displayName } : {}),
      ...(accentColor ? { accentColor } : {}),
      setup: { canAuthenticate: !usesOwnToken, canInstall: false },
      continuation: { groupKey: continuationIdentity.continuationKey },
    });
    const settings = {
      ...config,
      enabled,
      binaryPath: expandHomePath(config.binaryPath, yield* HostProcess.HomeDirectory),
    } satisfies CopilotSettings;
    const resolveMaintenance = yield* makeCachedProviderMaintenanceResolution(
      resolveProviderMaintenanceCapabilitiesEffect(CopilotMaintenanceResolver, {
        binaryPath: settings.binaryPath,
        env: processEnv,
        npmCacheDir: path.join(host.paths.providerStatusCacheDir, "npm"),
      }).pipe(
        Effect.provideService(ChildProcessSpawner.ChildProcessSpawner, spawner),
        Effect.provideService(FileSystem.FileSystem, fileSystem),
        Effect.provideService(Path.Path, path),
      ),
    );

    let models: ReadonlyArray<CopilotModel> = [];
    const orchestrationAdapter: ProviderInstance["orchestrationAdapter"] =
      yield* makeLazyProviderAdapter({
        instanceId,
        driver: COPILOT_PROVIDER,
        getCapabilities: () => Effect.succeed(CopilotProviderCapabilities),
        planSelectionTransition: () => Effect.succeed(turnScopedSelectionTransition()),
        loadModule: () => import("./adapter.ts"),
        create: ({ makeCopilotAdapter }) =>
          makeCopilotAdapter({
            instanceId,
            binaryPath: settings.binaryPath,
            environment: processEnv,
            getModels: () => models,
            onUsageLimits: (update) => snapshot.applyUsageLimits(update),
          }),
      });
    const textGeneration = yield* makeLazyProviderTextGeneration({
      driver: COPILOT_PROVIDER,
      load: Effect.promise(() => import("./textGeneration.ts")).pipe(
        Effect.flatMap(({ makeCopilotTextGeneration }) =>
          makeCopilotTextGeneration(settings, processEnv),
        ),
      ),
    });

    const checkProvider = fileSystem.makeDirectory(probeCwd, { recursive: true }).pipe(
      Effect.ignore,
      Effect.andThen(checkCopilotProvider(settings, processEnv, probeCwd, host.compatibility)),
      Effect.map((result) => {
        // An empty answer must not cut the context window of threads already running.
        if (result.models?.length) models = result.models;
        return stampIdentity(result.provider);
      }),
      Effect.provideService(AgentScope, agentScope),
      Effect.provideService(ChildProcessSpawner.ChildProcessSpawner, spawner),
      Effect.provideService(FileSystem.FileSystem, fileSystem),
      Effect.provideService(Path.Path, path),
    );

    const snapshotSettings = yield* makeProviderSnapshotSettingsSource(settings);
    const snapshot = yield* makeManagedServerProvider<ProviderSnapshotSettings<CopilotSettings>>({
      resolveMaintenance,
      getSettings: snapshotSettings.getSettings,
      streamSettings: snapshotSettings.streamSettings,
      haveSettingsChanged: haveProviderSnapshotSettingsChanged,
      initialSnapshot: (current) =>
        makePendingCopilotProvider(current.provider).pipe(Effect.map(stampIdentity)),
      checkProvider,
      awaitEnrichmentOnRefresh: true,
      enrichSnapshot: ({ settings: current, snapshot: provider, publishSnapshot }) =>
        resolveMaintenance().pipe(
          Effect.flatMap((maintenanceCapabilities) =>
            enrichCopilotSnapshot({
              snapshot: provider,
              maintenanceCapabilities,
              enableProviderUpdateChecks: current.enableProviderUpdateChecks,
              publishSnapshot,
            }),
          ),
          Effect.provideService(HttpClient.HttpClient, httpClient),
          Effect.provideService(ProviderLatestVersions.ProviderLatestVersions, latestVersions),
        ),
    }).pipe(
      Effect.mapError(
        (cause) =>
          new ProviderDriverError({
            driver: COPILOT_PROVIDER,
            instanceId,
            detail: "Failed to build GitHub Copilot snapshot.",
            cause,
          }),
      ),
    );

    const auth = yield* makeCopilotAuth({
      instanceId,
      usesOwnToken,
      binaryPath: settings.binaryPath,
      environment: processEnv,
      cwd: probeCwd,
      onChanged: snapshot.refresh.pipe(Effect.ignore),
    });

    return {
      instanceId,
      driverKind: COPILOT_PROVIDER,
      continuationIdentity,
      displayName,
      accentColor,
      enabled,
      snapshot,
      snapshotForCwd: (cwd) =>
        settings.enabled
          ? Effect.all({
              provider: snapshot.getSnapshot,
              workspace: discoverCopilotWorkspace(settings, processEnv, cwd).pipe(
                Effect.timeout("20 seconds"),
                Effect.provideService(AgentScope, agentScope),
                Effect.provideService(ChildProcessSpawner.ChildProcessSpawner, spawner),
                Effect.provideService(FileSystem.FileSystem, fileSystem),
                Effect.provideService(Path.Path, path),
                Effect.mapError(
                  (cause) =>
                    new ProviderDriverError({
                      driver: COPILOT_PROVIDER,
                      instanceId,
                      detail: "Failed to read GitHub Copilot skills and agents.",
                      cause,
                    }),
                ),
              ),
            }).pipe(
              Effect.map(({ provider, workspace: { skills, agents } }) => {
                if (agents === undefined) {
                  return { ...provider, skills, workspaceModelsPending: true };
                }
                const workspaceModels = withCopilotAgents(provider.models, agents);
                return {
                  ...provider,
                  skills,
                  slashCommandsPending: false,
                  ...(Equal.equals(workspaceModels, provider.models) ? {} : { workspaceModels }),
                };
              }),
            )
          : snapshot.getSnapshot,
      listsWorkspaceModels: true,
      orchestrationAdapter,
      textGeneration,
      auth,
    } satisfies ProviderInstance;
  }),
} satisfies ProviderDriver<CopilotSettings, CopilotDriverEnv, Path.Path>;
