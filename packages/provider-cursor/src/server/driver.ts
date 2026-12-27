import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  type ProviderInstanceEnvironment,
} from "@t3tools/contracts/providerInstance";
import type { PortabilityFallbackAlternative } from "@t3tools/contracts/providerPortability";
import { ProviderSetupError } from "@t3tools/contracts/providerSetup";
import type { ServerProviderModel } from "@t3tools/contracts/server";
import { CursorSettings } from "../settings.ts";
import type { SDKModel } from "@cursor/sdk";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as FileSystem from "effect/FileSystem";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import * as HttpClient from "effect/http/HttpClient";
import { cursorRateModel } from "./accountUsage.ts";
import { readCursorUsageLimits } from "./usageLimits.ts";

import {
  makeLazyProviderAdapter,
  makeLazyProviderTextGeneration,
} from "@t3tools/provider-core/server/lazyAdapter";
import { turnScopedSelectionTransition } from "@t3tools/provider-core/server/selectionTransition";
import * as ProviderHost from "@t3tools/provider-core/server/ProviderHost";
import type { CursorAdapterDriverEnv } from "./adapter.ts";
import { CursorProviderCapabilities } from "./capabilities.ts";
import { ProviderDriverError } from "@t3tools/provider-core/server/errors";
import { buildInitialCursorProviderSnapshot, checkCursorProviderStatus } from "./status.ts";
import * as CursorSdkCatalog from "./CursorSdkCatalog.ts";
import { makeManagedServerProvider } from "@t3tools/provider-core/server/managedProvider";
import {
  defaultProviderContinuationIdentity,
  type ProviderDriver,
  type ProviderInstance,
} from "@t3tools/provider-core/server/driver";
import type { ProviderDriverPortability } from "@t3tools/provider-core/server/portability";
import { withInstanceIdentity } from "@t3tools/provider-core/server/instanceIdentity";
import { mergeProviderInstanceEnvironment } from "@t3tools/provider-core/server/instanceEnvironment";
import { makeManualOnlyProviderMaintenanceCapabilities } from "@t3tools/provider-core/server/maintenanceResolver";
import {
  haveProviderSnapshotSettingsChanged,
  makeProviderSnapshotSettingsSource,
  type ProviderSnapshotSettings,
} from "@t3tools/provider-core/server/snapshotSettings";
import { DEFAULT_CURSOR_API_ENDPOINT } from "./apiKey.ts";
import { readCursorEnabledPlugins } from "./enabledPlugins.ts";
import { probeCursorSkills } from "./skills.ts";
import { makeCursorAuth } from "./auth.ts";
import * as CursorCredentialStore from "./credentialStore.ts";
import * as CursorAgentSdk from "./CursorAgentSdk.ts";
import * as CursorSdk from "./CursorSdk.ts";
import * as CursorUsageAccounts from "./CursorUsageAccounts.ts";

const decodeCursorSettings = Schema.decodeSync(CursorSettings);
const isSdkRunnerError = Schema.is(CursorAgentSdk.CursorAgentSdkRunnerError);

const DRIVER_KIND = ProviderDriverKind.make("cursor");
const CURSOR_REDACTED_SENTINEL = "\u2022\u2022\u2022\u2022\u2022\u2022";

const CURSOR_EXTERNAL_LOGIN_FALLBACKS: ReadonlyArray<PortabilityFallbackAlternative> = [
  { kind: "sign_in", label: "Sign in with Grok Build on destination" },
  { kind: "link_account", label: "Link this host account" },
  { kind: "config_only_import", label: "Export safe configuration only" },
];

function projectCursorEndpoints(
  config: CursorSettings,
  environment: ProviderInstanceEnvironment | undefined,
): ReadonlyArray<{ readonly origin: string; readonly kind: "custom_base_url" }> {
  const envEndpoint = environment?.find(
    (variable) => variable.name === "CURSOR_API_ENDPOINT",
  )?.value;
  const raw =
    config.apiEndpoint?.trim() || (typeof envEndpoint === "string" ? envEndpoint.trim() : "");
  if (!raw) return [];
  const parsed = URL.parse(raw);
  if (
    parsed === null ||
    (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
    parsed.origin === DEFAULT_CURSOR_API_ENDPOINT
  ) {
    return [];
  }
  return [{ origin: parsed.origin, kind: "custom_base_url" }];
}

function readCursorExplicitApiKey(
  environment: ProviderInstanceEnvironment | undefined,
): string | undefined {
  const entry = environment?.find((variable) => variable.name === "CURSOR_API_KEY");
  if (!entry || entry.valueRedacted === true || typeof entry.value !== "string") {
    return undefined;
  }
  const trimmed = entry.value.trim();
  if (
    trimmed.length === 0 ||
    trimmed === CURSOR_REDACTED_SENTINEL ||
    trimmed.includes(CURSOR_REDACTED_SENTINEL)
  ) {
    return undefined;
  }
  return trimmed;
}

const cursorPortability: ProviderDriverPortability<CursorSettings> = {
  disposition: "external_sign_in_required",
  allowedConfigKeys: ["customModels"],
  allowedOptionKeys: [
    "effort",
    "reasoning",
    "reasoning_effort",
    "contextWindow",
    "fastMode",
    "thinking",
  ],
  declaredEndpoints: ({ config, environment }) => projectCursorEndpoints(config, environment),
  reasons: [
    {
      code: "provider_external_login",
      message:
        "Grok Build browser sign-in is bound to this host session and cannot be exported; explicit instance-scoped CURSOR_API_KEY values can be exported separately.",
      severity: "info",
    },
  ],
  fallbackAlternatives: CURSOR_EXTERNAL_LOGIN_FALLBACKS,
  methods: [
    {
      methodId: "api-key",
      label: "Grok Build API key",
      credentialOwner: "t3",
      credentialExportable: true,
      singleOwnerTransferSupported: false,
      executionModes: ["host"],
      disposition: "independent_reusable",
      allowedExportEnvVarNames: ["CURSOR_API_KEY"],
      reasons: [
        {
          code: "reusable_credential_supported",
          message:
            "Explicit instance-scoped CURSOR_API_KEY values can be exported in an encrypted archive; ambient environment variables and vendor CLI keychains are never exported.",
          severity: "info",
        },
      ],
      readEligibleCredential: ({ environment }) =>
        Effect.sync(() => {
          const apiKey = readCursorExplicitApiKey(environment);
          return apiKey !== undefined
            ? { kind: "reusable_secret" as const, fields: { CURSOR_API_KEY: apiKey } }
            : null;
        }),
      applyRestoredCredential: ({ credential }) =>
        Effect.sync(() => {
          if (credential.kind !== "reusable_secret") return {};
          const value =
            credential.fields.CURSOR_API_KEY?.trim() || credential.fields.apiKey?.trim();
          if (!value) return {};
          return {
            environment: [
              {
                name: ProviderInstanceEnvironmentVariableName.make("CURSOR_API_KEY"),
                value,
                sensitive: true,
              },
            ],
          };
        }),
    },
    {
      methodId: "browser",
      label: "Sign in with Grok Build",
      credentialOwner: "t3",
      credentialExportable: false,
      singleOwnerTransferSupported: false,
      executionModes: ["host"],
      disposition: "external_sign_in_required",
      reasons: [
        {
          code: "provider_external_login",
          message:
            "Grok Build browser sign-in creates a host-bound session credential and cannot be exported in a reusable archive.",
          severity: "info",
        },
      ],
      fallbackAlternatives: CURSOR_EXTERNAL_LOGIN_FALLBACKS,
    },
  ],
};
const MAINTENANCE_CAPABILITIES = makeManualOnlyProviderMaintenanceCapabilities({
  provider: DRIVER_KIND,
  packageName: null,
});

export type CursorDriverEnv =
  | CursorAdapterDriverEnv
  | SecureRandom.SecureRandom
  | FileSystem.FileSystem
  | Path.Path
  | HttpClient.HttpClient
  | CursorSdk.CursorSdk
  | ProviderHost.ProviderHost;

export const CursorDriver = {
  driverKind: DRIVER_KIND,
  metadata: {
    displayName: "Grok Build",
    supportsMultipleInstances: true,
  },
  configSchema: CursorSettings,
  defaultConfig: (): CursorSettings => decodeCursorSettings({}),
  portability: cursorPortability,
  usage: {
    kind: "scan",
    provider: "cursor",
    rateModel: cursorRateModel,
    scan: ({ instances, windowStartMs, retentionCutoffMs, awaitRefresh }) =>
      CursorUsageAccounts.CursorUsageAccounts.pipe(
        Effect.flatMap((accounts) =>
          accounts.scan({
            instances,
            windowStartMs,
            retentionCutoffMs,
            awaitRefresh,
          }),
        ),
      ),
  },
  create: Effect.fn("CursorDriver.create")(function* ({
    instanceId,
    displayName,
    accentColor,
    environment,
    enabled,
    config,
  }) {
    const host = yield* ProviderHost.ProviderHost;
    const fileSystem = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const httpClient = yield* HttpClient.HttpClient;
    const sdkRunner = yield* CursorAgentSdk.CursorAgentSdkRunner;
    const processEnv = yield* mergeProviderInstanceEnvironment(environment);
    const continuationIdentity = defaultProviderContinuationIdentity({
      driverKind: DRIVER_KIND,
      instanceId,
    });
    const stampIdentity = withInstanceIdentity({
      instanceId,
      driverKind: DRIVER_KIND,
      displayName: displayName ?? "Grok Build",
      accentColor,
      continuationGroupKey: continuationIdentity.continuationKey,
    });
    const effectiveConfig = { ...config, enabled } satisfies CursorSettings;
    const credentials = yield* CursorCredentialStore.makeCursorCredentialStore(
      instanceId,
      path.join(
        host.paths.stateDir,
        "provider-auth",
        encodeURIComponent(instanceId),
        "cursor.json",
      ),
    ).pipe(
      Effect.mapError(
        (cause) =>
          new ProviderDriverError({
            driver: DRIVER_KIND,
            instanceId,
            detail: "Could not open the Grok Build credential store.",
            cause,
          }),
      ),
    );
    const auth = yield* makeCursorAuth({
      instanceId,
      displayName: displayName ?? "Grok Build",
      enabled,
      ...(processEnv.CURSOR_API_KEY ? { apiKey: processEnv.CURSOR_API_KEY } : {}),
      store: credentials.store,
      credentialBinding: credentials.binding,
      onChanged: (signedIn): Effect.Effect<void, ProviderSetupError> =>
        invalidatePlugins.pipe(
          Effect.andThen(snapshot.refresh),
          Effect.flatMap((provider) =>
            !signedIn || provider.auth.status === "authenticated"
              ? Effect.void
              : Effect.fail(
                  new ProviderSetupError({
                    instanceId,
                    operation: "start",
                    detail:
                      provider.message ?? "Could not verify the Grok Build sign-in. Try again.",
                  }),
                ),
          ),
        ),
    });
    const endpoint = config.apiEndpoint?.trim() || processEnv.CURSOR_API_ENDPOINT?.trim();
    const [enabledPlugins, invalidatePlugins] = yield* Effect.cachedInvalidateWithTTL(
      endpoint && endpoint.replace(/\/$/, "") !== DEFAULT_CURSOR_API_ENDPOINT
        ? Effect.succeed([])
        : auth.requireApiKey.pipe(
            Effect.flatMap(readCursorEnabledPlugins),
            Effect.tapError((error) =>
              Effect.logDebug("Cursor plugin lookup unavailable", {
                instanceId,
                reason: error._tag,
              }),
            ),
            Effect.provideService(HttpClient.HttpClient, httpClient),
          ),
      (exit) => (Exit.isSuccess(exit) ? "30 seconds" : "3 seconds"),
    );
    const readEnabledPlugins = enabledPlugins.pipe(Effect.orElseSucceed(() => []));

    const stampSnapshot: typeof stampIdentity = (draft) =>
      stampIdentity({
        ...draft,
        setup: { canAuthenticate: !auth.usesApiKey, canInstall: false },
        auth: {
          ...draft.auth,
          canLogout: !auth.usesApiKey,
        },
      });

    let catalogModels: ReadonlyArray<ServerProviderModel> = [];
    let catalogSdkModels: ReadonlyArray<SDKModel> = [];
    // The status check needs api.cursor.com, so a failure Cursor did not answer with a 4xx
    // (a network outage, timeout or 5xx) is retried soon, not after a full interval.
    let catalogRejected = false;
    const orchestrationAdapter = yield* makeLazyProviderAdapter({
      instanceId,
      driver: DRIVER_KIND,
      getCapabilities: () => Effect.succeed(CursorProviderCapabilities),
      planSelectionTransition: () => Effect.succeed(turnScopedSelectionTransition()),
      loadModule: () => import("./adapter.ts"),
      create: ({ makeCursorAdapter }) =>
        makeCursorAdapter({
          instanceId,
          environment: processEnv,
          readEnabledPlugins,
          getModels: () => catalogModels,
          getSdkModels: () => catalogSdkModels,
        }).pipe(
          Effect.provideService(CursorAgentSdk.CursorAgentSdkRunner, {
            ...sdkRunner,
            open: (input) =>
              auth.requireApiKey.pipe(
                Effect.flatMap((apiKey) =>
                  Effect.acquireRelease(
                    sdkRunner
                      .open({ ...input, options: { ...input.options, apiKey } })
                      .pipe(
                        Effect.flatMap((session) =>
                          Effect.cached(session.close).pipe(
                            Effect.map((close) => ({ ...session, close })),
                          ),
                        ),
                      ),
                    (session) => session.close.pipe(Effect.ignore),
                  ),
                ),
                auth.withAccess,
                Effect.mapError((cause) =>
                  isSdkRunnerError(cause)
                    ? cause
                    : new CursorAgentSdk.CursorAgentSdkRunnerError({ method: "open", cause }),
                ),
              ),
          }),
        ),
    });
    const textGeneration = yield* makeLazyProviderTextGeneration({
      driver: DRIVER_KIND,
      load: Effect.promise(() => import("./textGeneration.ts")).pipe(
        Effect.flatMap(({ makeCursorTextGeneration }) =>
          makeCursorTextGeneration(
            effectiveConfig,
            processEnv,
            auth.requireApiKey,
            auth.withAccess,
            () => catalogModels,
            () => catalogSdkModels,
            sdkRunner,
          ),
        ),
      ),
    });

    const checkProvider = auth.readApiKey.pipe(
      Effect.orElseSucceed(() => undefined),
      Effect.flatMap((apiKey) =>
        checkCursorProviderStatus(
          effectiveConfig,
          {
            ...processEnv,
            CURSOR_API_KEY: apiKey,
          },
          auth.usesApiKey ? "api-key" : "browser",
        ).pipe(
          Effect.filterOrElse(
            (snapshot) =>
              !(
                effectiveConfig.enabled &&
                snapshot.installed &&
                snapshot.auth.status === "authenticated"
              ),
            (snapshot) =>
              readCursorUsageLimits(effectiveConfig, {
                ...processEnv,
                CURSOR_API_KEY: apiKey,
              }).pipe(Effect.map((usageLimits) => ({ ...snapshot, usageLimits }))),
          ),
        ),
      ),
      Effect.provideService(FileSystem.FileSystem, fileSystem),
      Effect.provideService(Path.Path, path),
      Effect.map(stampSnapshot),
      Effect.tap((provider) =>
        Effect.sync(() => {
          // A failed check lists only custom models, so keep the last loaded catalog.
          if (provider.models.some((model) => !model.isCustom)) {
            catalogModels = provider.models;
          }
        }),
      ),
      Effect.provideServiceEffect(
        CursorSdkCatalog.CursorSdkCatalog,
        Effect.map(CursorSdkCatalog.CursorSdkCatalog, (catalog) =>
          CursorSdkCatalog.CursorSdkCatalog.of({
            // Untraced: CursorSdkCatalog.read already spans this call.
            read: Effect.fnUntraced(function* (apiKey) {
              catalogRejected = false;
              const snapshot = yield* catalog.read(apiKey).pipe(
                Effect.tapError((error) =>
                  Effect.sync(() => {
                    catalogRejected = error.status !== undefined && error.status < 500;
                  }),
                ),
              );
              if (snapshot.models.length > 0) catalogSdkModels = snapshot.models;
              return snapshot;
            }),
          }),
        ),
      ),
      Effect.provide(CursorSdkCatalog.layer),
      Effect.provideService(HttpClient.HttpClient, httpClient),
    );

    const checkUsageLimits = auth.readApiKey.pipe(
      Effect.orElseSucceed(() => undefined),
      Effect.flatMap((apiKey) =>
        readCursorUsageLimits(effectiveConfig, {
          ...processEnv,
          CURSOR_API_KEY: apiKey,
        }),
      ),
      Effect.provideService(HttpClient.HttpClient, httpClient),
    );

    const snapshotSettings = yield* makeProviderSnapshotSettingsSource(effectiveConfig);
    const snapshot = yield* makeManagedServerProvider<ProviderSnapshotSettings<CursorSettings>>({
      resolveMaintenance: () => Effect.succeed(MAINTENANCE_CAPABILITIES),
      getSettings: snapshotSettings.getSettings,
      streamSettings: snapshotSettings.streamSettings,
      haveSettingsChanged: haveProviderSnapshotSettingsChanged,
      initialSnapshot: (settings) =>
        buildInitialCursorProviderSnapshot(settings.provider).pipe(Effect.map(stampSnapshot)),
      checkProvider,
      checkUsageLimits,
      retryCheckSoon: (provider) =>
        provider.enabled &&
        provider.status === "error" &&
        provider.auth.status !== "unauthenticated" &&
        !catalogRejected,
    }).pipe(
      Effect.mapError(
        (cause) =>
          new ProviderDriverError({
            driver: DRIVER_KIND,
            instanceId,
            detail: "Failed to build Grok Build snapshot.",
            cause,
          }),
      ),
    );

    return {
      instanceId,
      driverKind: DRIVER_KIND,
      continuationIdentity,
      displayName,
      accentColor,
      enabled,
      auth: auth.controller,
      snapshot,
      snapshotForCwd: (cwd) =>
        !effectiveConfig.enabled
          ? snapshot.getSnapshot
          : Effect.all([
              snapshot.getSnapshot,
              probeCursorSkills(cwd, processEnv, readEnabledPlugins).pipe(
                Effect.provideService(FileSystem.FileSystem, fileSystem),
                Effect.provideService(Path.Path, path),
                Effect.mapError(
                  (cause) =>
                    new ProviderDriverError({
                      driver: DRIVER_KIND,
                      instanceId,
                      detail: `Failed to discover Grok Build skills for '${cwd}'`,
                      cause,
                    }),
                ),
              ),
            ]).pipe(Effect.map(([machineSnapshot, skills]) => ({ ...machineSnapshot, skills }))),
      orchestrationAdapter,
      textGeneration,
    } satisfies ProviderInstance;
  }),
} satisfies ProviderDriver<
  CursorSettings,
  CursorDriverEnv,
  CursorUsageAccounts.CursorUsageAccounts
>;
