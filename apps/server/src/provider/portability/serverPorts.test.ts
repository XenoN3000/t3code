import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, it } from "@effect/vitest";
import { AuthAccessWriteScope, AuthProvidersManageScope } from "@t3tools/contracts/auth";
import { AuthSessionId, EnvironmentId, IsoDateTime } from "@t3tools/contracts/baseSchemas";
import {
  ProviderDriverKind,
  ProviderInstanceId,
  type ProviderInstanceConfig,
} from "@t3tools/contracts/providerInstance";
import {
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityArchiveLocalId,
  PortabilityArchivePayload,
  PortabilityCommitResult,
  PortabilityEligibilityListResult,
  PortabilityError,
  PortabilityInspectionReview,
  PortabilityOperationId,
  T3_ACCOUNTS_FORMAT_VERSION,
  T3_ACCOUNTS_KDF_KEY_BYTES,
  T3_ACCOUNTS_KDF_MIN_N,
  type PortabilityReviewEntry,
} from "@t3tools/contracts/providerPortability";
import type { ServerProvider } from "@t3tools/contracts/server";
import * as FeatureFlags from "@t3tools/shared/FeatureFlags";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as HttpServerRequest from "effect/http/HttpServerRequest";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";

import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import * as ServerConfig from "../../config.ts";
import * as ServerEnvironment from "../../environment/ServerEnvironment.ts";
import * as SqlitePersistence from "../../persistence/Sqlite.ts";
import * as ManagedPolicy from "../../policy/ManagedPolicy.ts";
import * as ProviderRegistry from "../ProviderRegistry.ts";
import { deriveProviderInstanceConfigMap } from "../ProviderInstanceRegistryHydration.ts";
import * as ServerSettings from "../../serverSettings.ts";
import * as ArchiveCodec from "./archiveCodec.ts";
import * as PortabilityRpcFacade from "./portabilityRpcFacade.ts";
import * as PortabilityServerPorts from "./serverPorts.ts";

const decodeEligibility = Schema.decodeUnknownEffect(PortabilityEligibilityListResult);
const decodeReview = Schema.decodeUnknownEffect(PortabilityInspectionReview);
const decodeCommitResult = Schema.decodeUnknownEffect(PortabilityCommitResult);
const decodeArchivePayload = Schema.decodeUnknownEffect(PortabilityArchivePayload);
const isPortabilityError = Schema.is(PortabilityError);

describe("PortabilityServerPorts", () => {
  it("derives fail-closed transport context for loopback, spoofed headers, and Tailscale Serve", () => {
    const makeRequest = (
      url: string,
      headers: Record<string, string>,
      remoteAddress: string,
      encrypted = false,
    ) => {
      const webRequest = new Request(url, { headers });
      Object.defineProperty(webRequest, "socket", {
        value: {
          remoteAddress,
          encrypted,
        },
      });
      return HttpServerRequest.fromWeb(webRequest);
    };

    const loopback = PortabilityServerPorts.derivePortabilityTransportContext(
      makeRequest("http://127.0.0.1:3773/ws", {}, "127.0.0.1"),
    );
    assert.strictEqual(loopback.isLoopback, true);
    assert.strictEqual(loopback.isTls, false);
    assert.strictEqual(loopback.trustedProxyVerified, false);

    const spoofedForwarding = PortabilityServerPorts.derivePortabilityTransportContext(
      makeRequest(
        "http://127.0.0.1:3773/ws",
        { "x-forwarded-for": "1.2.3.4", "x-forwarded-proto": "https" },
        "127.0.0.1",
      ),
    );
    assert.strictEqual(spoofedForwarding.isLoopback, false);
    assert.strictEqual(spoofedForwarding.isTls, false);
    assert.strictEqual(spoofedForwarding.trustedProxyVerified, false);

    const tailscaleServe = PortabilityServerPorts.derivePortabilityTransportContext(
      makeRequest(
        "https://host.ts.net/ws",
        { "x-forwarded-for": "100.64.0.12", "x-forwarded-proto": "https" },
        "127.0.0.1",
      ),
    );
    assert.strictEqual(tailscaleServe.isLoopback, false);
    assert.strictEqual(tailscaleServe.isTls, true);
    assert.strictEqual(tailscaleServe.peerVerified, true);
    assert.strictEqual(tailscaleServe.trustedProxyVerified, true);
    assert.strictEqual(tailscaleServe.verifiedPeerIdentity, "100.64.0.12");
  });

  const instanceId = ProviderInstanceId.make("codex-local-1");

  const makePortsLayer = (providerPortability: boolean) => {
    const envId = EnvironmentId.make("env-server-ports-test");
    const driver = ProviderDriverKind.make("codex");
    const baseSettings = ServerSettings.layerTest({
      providerInstances: {
        [instanceId]: {
          driver,
          displayName: "Codex Local",
          enabled: true,
        },
      },
    }).pipe(Layer.provide(ManagedPolicy.layerTest()));

    const baseDeps = Layer.mergeAll(
      baseSettings,
      FeatureFlags.layerTest({ providerPortability }),
      Layer.succeed(ServerEnvironment.ServerEnvironment, {
        getEnvironmentId: Effect.succeed(envId),
        getDescriptor: Effect.succeed({
          environmentId: envId,
          label: "Server Ports Test",
          platform: { os: "linux" as const, arch: "x64" as const },
          serverVersion: "1.0.0",
          capabilities: { repositoryIdentity: false },
        }),
      }),
      ProviderRegistry.layerEmpty,
      ServerSecretStore.layer.pipe(
        Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-server-ports-" })),
      ),
      Layer.succeed(HostProcess.Platform, "linux" as const),
    ).pipe(Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)));

    return PortabilityServerPorts.layer.pipe(Layer.provideMerge(baseDeps));
  };

  it.effect(
    "gates all 14 PortabilityRpcFacade methods on feature flag while keeping local settings runnable",
    () =>
      Effect.gen(function* () {
        const offResult = yield* Effect.gen(function* () {
          const facade = yield* PortabilityRpcFacade.PortabilityRpcFacade;
          const settings = yield* ServerSettings.ServerSettingsService;
          const isEnabled = yield* facade.isEnabled;
          const currentSettings = yield* settings.getSettings;
          const failures: Array<PortabilityError["reason"]> = [];
          for (const method of Object.values(PROVIDER_PORTABILITY_WS_METHODS)) {
            const dispatched = yield* Effect.result(
              facade.dispatch({
                method,
                input: {},
                caller: {
                  sessionId: AuthSessionId.make("sess-1"),
                  scopes: [AuthProvidersManageScope, AuthAccessWriteScope],
                  interactiveConfirmed: true,
                },
                transport: {
                  isLoopback: true,
                  isTls: false,
                  relayVerified: false,
                  peerVerified: false,
                },
              }),
            );
            assert.isTrue(Result.isFailure(dispatched));
            if (Result.isFailure(dispatched)) {
              assert.isTrue(isPortabilityError(dispatched.failure));
              failures.push(dispatched.failure.reason);
            }
          }
          return { isEnabled, currentSettings, failures };
        }).pipe(Effect.provide(makePortsLayer(false)));

        assert.strictEqual(offResult.isEnabled, false);
        assert.strictEqual(offResult.failures.length, 14);
        assert.isTrue(offResult.failures.every((reason) => reason === "unsupported_mode"));

        const derived = deriveProviderInstanceConfigMap(offResult.currentSettings);
        assert.isDefined(derived[instanceId]);
        const contaminated = {
          ...derived,
          [ProviderInstanceId.make("inert-ref-contaminant")]: {
            isInertBackupReference: true,
            grantId: "grant-1",
            hostEnvironmentId: "env-remote",
            hostInstanceId: "codex",
            consumerInstanceId: "inert-ref-contaminant",
          } as unknown as ProviderInstanceConfig,
        };
        const runnable = PortabilityRpcFacade.filterRunnableLocalProviderInstances(contaminated);
        assert.isDefined(runnable[instanceId]);
        assert.isUndefined(runnable[ProviderInstanceId.make("inert-ref-contaminant")]);

        const onResult = yield* Effect.gen(function* () {
          const facade = yield* PortabilityRpcFacade.PortabilityRpcFacade;
          const isEnabled = yield* facade.isEnabled;
          const raw = yield* facade.dispatch({
            method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
            input: {},
            caller: {
              sessionId: AuthSessionId.make("sess-1"),
              scopes: [AuthProvidersManageScope],
              interactiveConfirmed: true,
            },
            transport: {
              isLoopback: true,
              isTls: false,
              relayVerified: false,
              peerVerified: false,
            },
          });
          const decoded = yield* decodeEligibility(raw);
          return { isEnabled, decoded };
        }).pipe(Effect.provide(makePortsLayer(true)));

        assert.strictEqual(onResult.isEnabled, true);
        assert.isTrue(
          onResult.decoded.accounts.some((account) => account.instanceId === instanceId),
        );
      }),
  );

  const makeInstalledProviderSnapshots = (
    instances: ReadonlyArray<{
      readonly instanceId: ProviderInstanceId;
      readonly driver: ProviderDriverKind;
      readonly authType?: string;
    }>,
  ): ReadonlyArray<ServerProvider> =>
    instances.map((entry) => ({
      instanceId: entry.instanceId,
      driver: entry.driver,
      enabled: true,
      installed: true,
      version: "1.0.0",
      status: "ready",
      auth: {
        status: "authenticated",
        ...(entry.authType !== undefined ? { type: entry.authType } : {}),
      },
      checkedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
      models: [],
      slashCommands: [],
      skills: [],
    }));

  const makeInstalledRegistryLayer = (
    snapshots: ReadonlyArray<ServerProvider>,
  ): Layer.Layer<ProviderRegistry.ProviderRegistry> =>
    Layer.succeed(
      ProviderRegistry.ProviderRegistry,
      ProviderRegistry.ProviderRegistry.of({
        getProviders: Effect.succeed(snapshots),
        preloadAdapter: () => Effect.void,
        refresh: () => Effect.succeed(snapshots),
        refreshInstance: () => Effect.succeed(snapshots),
        reloadSecretsAndRefresh: () => Effect.succeed(snapshots),
        rebuildMissingAndRefresh: Effect.succeed(snapshots),
        applySecretAndRefresh: () => Effect.succeed(snapshots),
        prepareUpdate: () => Effect.void,
        refreshAfterUpdate: () => Effect.succeed(snapshots),
        refreshWorkspaceSnapshot: () => Effect.succeed(snapshots),
        rescanWorkspace: () => Effect.void,
        runtimeModeLimits: () => Effect.succeed([]),
        invalidateModelCaches: () => Effect.void,
        refreshModelCatalog: Effect.void,
        refreshUsageLimits: () => Effect.void,
        getProviderMaintenanceCapabilitiesForInstance: () =>
          Effect.die("maintenance capabilities unused in portability test"),
        setProviderMaintenanceActionState: () => Effect.succeed(snapshots),
        streamChanges: Stream.empty,
      }),
    );

  const makePersistentPortsLayer = (input: {
    readonly stateDir: string;
    readonly environmentId: EnvironmentId;
    readonly platform: NodeJS.Platform;
    readonly snapshots: ReadonlyArray<ServerProvider>;
  }) => {
    const serverConfigLayer = Layer.fresh(ServerConfig.layerTest(process.cwd(), input.stateDir));
    const secretStoreLayer = ServerSecretStore.layer.pipe(Layer.provideMerge(serverConfigLayer));
    const serverSettingsLayer = ServerSettings.layer.pipe(
      Layer.provideMerge(secretStoreLayer),
      Layer.provide(ManagedPolicy.layerTest()),
      Layer.provideMerge(Layer.fresh(SqlitePersistence.layerMemory)),
      Layer.provideMerge(serverConfigLayer),
    );
    const deps = Layer.mergeAll(
      serverSettingsLayer,
      FeatureFlags.layerTest({ providerPortability: true }),
      Layer.succeed(ServerEnvironment.ServerEnvironment, {
        getEnvironmentId: Effect.succeed(input.environmentId),
        getDescriptor: Effect.succeed({
          environmentId: input.environmentId,
          label: `Host ${input.environmentId}`,
          platform: {
            os:
              input.platform === "win32"
                ? ("windows" as const)
                : input.platform === "darwin"
                  ? ("darwin" as const)
                  : ("linux" as const),
            arch: "x64" as const,
          },
          serverVersion: "1.0.0",
          capabilities: { repositoryIdentity: false },
        }),
      }),
      makeInstalledRegistryLayer(input.snapshots),
      Layer.succeed(HostProcess.Platform, input.platform),
    ).pipe(Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)));

    return PortabilityServerPorts.layer.pipe(Layer.provideMerge(deps));
  };

  it.effect(
    "restores synthetic multi-account archive across Linux, macOS, and Windows with source offline, survives simulated server restart for login-free accounts, and supports simultaneous two-install use where allowed",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const baseTempDir = yield* fs.makeTempDirectoryScoped({
          prefix: "t3-portability-7-1-",
        });
        const stateDirA = `${baseTempDir}/install-a`;
        const stateDirB = `${baseTempDir}/install-b`;
        const stateDirDarwin = `${baseTempDir}/install-darwin`;
        const stateDirWindows = `${baseTempDir}/install-windows`;

        const driverCodex = ProviderDriverKind.make("codex");
        const driverClaude = ProviderDriverKind.make("claudeAgent");
        const driverAntigravity = ProviderDriverKind.make("antigravity");
        const driverCopilot = ProviderDriverKind.make("githubCopilot");
        const driverCursor = ProviderDriverKind.make("cursor");

        const secrets = {
          password: "SYNTHETIC_MULTI_ACCOUNT_PASSWORD_71",
          openai: "sk-openai-synthetic-71-abc",
          anthropic: "sk-ant-synthetic-71-def",
          gemini: "AIza-synthetic-gemini-71-ghi",
          copilot: "github_pat_synthetic_71_jkl",
          cursor: "cur-synthetic-71-mno",
        } as const;

        const payload = yield* decodeArchivePayload({
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
          sourceEnvironmentHint: {
            environmentId: EnvironmentId.make("env-offline-source"),
            label: "Offline Source Workstation",
            os: "linux",
          },
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("acct-codex-api"),
              driver: driverCodex,
              sourceInstanceIdHint: ProviderInstanceId.make("codex-work-api"),
              authMethodId: "apiKey",
              credentialOwner: "t3",
              settings: {
                displayName: "Codex API Restored",
                enabled: true,
                portableOptions: { setupMode: "existing" },
              },
              credential: {
                kind: "reusable_secret",
                fields: { OPENAI_API_KEY: secrets.openai },
              },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("acct-claude-api"),
              driver: driverClaude,
              sourceInstanceIdHint: ProviderInstanceId.make("claude-work-api"),
              authMethodId: "apiKey",
              credentialOwner: "env",
              settings: {
                displayName: "Claude API Restored",
                enabled: true,
              },
              credential: {
                kind: "reusable_secret",
                fields: { ANTHROPIC_API_KEY: secrets.anthropic },
              },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("acct-agy-gemini"),
              driver: driverAntigravity,
              sourceInstanceIdHint: ProviderInstanceId.make("agy-gemini-key"),
              authMethodId: "gemini-api-key",
              credentialOwner: "t3",
              settings: {
                displayName: "Antigravity Gemini Restored",
                enabled: true,
                portableOptions: { authMethod: "gemini-api-key" },
              },
              credential: {
                kind: "reusable_secret",
                fields: { apiKey: secrets.gemini },
              },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("acct-copilot-token"),
              driver: driverCopilot,
              sourceInstanceIdHint: ProviderInstanceId.make("copilot-token-work"),
              authMethodId: "instance-token",
              credentialOwner: "t3",
              settings: {
                displayName: "Copilot Token Restored",
                enabled: true,
              },
              credential: {
                kind: "reusable_secret",
                fields: { COPILOT_GITHUB_TOKEN: secrets.copilot },
              },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("acct-cursor-api"),
              driver: driverCursor,
              sourceInstanceIdHint: ProviderInstanceId.make("cursor-work-api"),
              authMethodId: "api-key",
              credentialOwner: "t3",
              settings: {
                displayName: "Grok Build API Restored",
                enabled: true,
              },
              credential: {
                kind: "reusable_secret",
                fields: { CURSOR_API_KEY: secrets.cursor },
              },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("acct-codex-single-owner"),
              driver: driverCodex,
              sourceInstanceIdHint: ProviderInstanceId.make("codex-chatgpt-exclusive"),
              authMethodId: "chatgpt",
              credentialOwner: "t3",
              settings: {
                displayName: "Codex ChatGPT Exclusive",
                enabled: true,
                portableOptions: { setupMode: "managed" },
              },
              identityHint: { accountEmail: "exclusive@example.invalid" },
              credential: { kind: "config_only" },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("acct-claude-external"),
              driver: driverClaude,
              sourceInstanceIdHint: ProviderInstanceId.make("claude-sub-external"),
              authMethodId: "claudeai",
              credentialOwner: "provider",
              settings: {
                displayName: "Claude External Subscription",
                enabled: true,
              },
              credential: { kind: "config_only" },
            },
          ],
        });

        const encrypted = yield* Effect.gen(function* () {
          const codec = yield* ArchiveCodec.PortabilityArchiveCodec;
          return yield* codec.encrypt({
            payload,
            password: Redacted.make(secrets.password),
            options: {
              kdfProfile: {
                algorithm: "scrypt",
                costN: T3_ACCOUNTS_KDF_MIN_N,
                blockSizeR: 8,
                parallelizationP: 1,
                keyLengthBytes: T3_ACCOUNTS_KDF_KEY_BYTES,
              },
            },
          });
        }).pipe(Effect.provide(ArchiveCodec.layer));
        const archiveBase64 = Buffer.from(encrypted.archiveBytes).toString("base64");

        const installedSnapshots = makeInstalledProviderSnapshots([
          { instanceId: ProviderInstanceId.make("codex"), driver: driverCodex },
          { instanceId: ProviderInstanceId.make("claudeAgent"), driver: driverClaude },
          { instanceId: ProviderInstanceId.make("antigravity"), driver: driverAntigravity },
          { instanceId: ProviderInstanceId.make("githubCopilot"), driver: driverCopilot },
          { instanceId: ProviderInstanceId.make("cursor"), driver: driverCursor },
        ]);

        const buildCommitDecisions = (entries: ReadonlyArray<PortabilityReviewEntry>) =>
          entries.map((entry) => ({
            archiveLocalId: entry.archiveLocalId,
            resolution: "import_as_new" as const,
            allowDisabledConfigOnly: !entry.hasCredential,
          }));

        const restoreIntoInstallation = (input: {
          readonly stateDir: string;
          readonly environmentId: EnvironmentId;
          readonly platform: NodeJS.Platform;
          readonly expectedDestinationOs: "linux" | "darwin" | "windows";
          readonly operationId: PortabilityOperationId;
        }) =>
          Effect.gen(function* () {
            const facade = yield* PortabilityRpcFacade.PortabilityRpcFacade;
            const settings = yield* ServerSettings.ServerSettingsService;
            const caller = {
              sessionId: AuthSessionId.make(`sess-${input.environmentId}`),
              scopes: [AuthProvidersManageScope, AuthAccessWriteScope],
              interactiveConfirmed: true,
              environmentId: input.environmentId,
            };
            const transport = {
              isLoopback: true,
              isTls: false,
              relayVerified: false,
              peerVerified: false,
            };

            const review = yield* decodeReview(
              yield* facade.dispatch({
                method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
                input: {
                  archiveBytesBase64: archiveBase64,
                  password: Redacted.make(secrets.password),
                },
                caller,
                transport,
              }),
            );
            assert.strictEqual(review.sourceEnvironmentHint?.os, "linux");
            if (input.expectedDestinationOs !== "linux") {
              assert.strictEqual(review.entries[0]?.compatibility, "compatible_with_setup");
              assert.isTrue(
                review.entries[0]?.reasons.some(
                  (r) =>
                    r.code === "ambient_credential_excluded" &&
                    r.message.includes(input.expectedDestinationOs),
                ),
              );
            }

            const commitResult = yield* decodeCommitResult(
              yield* facade.dispatch({
                method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
                input: {
                  operationId: input.operationId,
                  reviewId: review.reviewId,
                  expectedBinding: review.binding,
                  decisions: buildCommitDecisions(review.entries),
                },
                caller,
                transport,
              }),
            );

            const byLocalId = new Map(
              commitResult.outcomes.map((outcome) => [outcome.archiveLocalId, outcome] as const),
            );
            for (const [reusableId, expectedVerification] of [
              ["acct-codex-api", "verified"],
              ["acct-claude-api", "unverified"],
              ["acct-agy-gemini", "verified"],
              ["acct-copilot-token", "verified"],
              ["acct-cursor-api", "unverified"],
            ] as const) {
              const outcome = byLocalId.get(PortabilityArchiveLocalId.make(reusableId));
              assert.isDefined(outcome, reusableId);
              assert.strictEqual(outcome?.status, "imported", reusableId);
              assert.strictEqual(outcome?.recoveryState, "complete", reusableId);
              assert.strictEqual(outcome?.verificationStatus, expectedVerification, reusableId);
            }

            // Single-owner and external sessions stay disabled config-only with zero copied credentials
            assert.strictEqual(
              byLocalId.get(PortabilityArchiveLocalId.make("acct-codex-single-owner"))?.status,
              "disabled_config_only",
            );
            assert.strictEqual(
              byLocalId.get(PortabilityArchiveLocalId.make("acct-claude-external"))?.status,
              "disabled_config_only",
            );

            const persistedSettings = yield* settings.getSettings;
            return { review, commitResult, persistedSettings };
          }).pipe(
            Effect.provide(
              makePersistentPortsLayer({
                stateDir: input.stateDir,
                environmentId: input.environmentId,
                platform: input.platform,
                snapshots: installedSnapshots,
              }),
            ),
            Effect.scoped,
          );

        const envA = EnvironmentId.make("env-install-a");
        const envB = EnvironmentId.make("env-install-b");

        // 1. Cross-OS synthetic inspection & restore across Linux, macOS (darwin), and Windows (win32)
        const installAResult = yield* restoreIntoInstallation({
          stateDir: stateDirA,
          environmentId: envA,
          platform: "linux",
          expectedDestinationOs: "linux",
          operationId: PortabilityOperationId.make("op-restore-linux-a"),
        });
        yield* restoreIntoInstallation({
          stateDir: stateDirDarwin,
          environmentId: EnvironmentId.make("env-install-darwin"),
          platform: "darwin",
          expectedDestinationOs: "darwin",
          operationId: PortabilityOperationId.make("op-restore-darwin"),
        });
        yield* restoreIntoInstallation({
          stateDir: stateDirWindows,
          environmentId: EnvironmentId.make("env-install-windows"),
          platform: "win32",
          expectedDestinationOs: "windows",
          operationId: PortabilityOperationId.make("op-restore-windows"),
        });

        // 2. Simultaneous restore onto independent Installation B while source remains offline
        const installBResult = yield* restoreIntoInstallation({
          stateDir: stateDirB,
          environmentId: envB,
          platform: "linux",
          expectedDestinationOs: "linux",
          operationId: PortabilityOperationId.make("op-restore-linux-b"),
        });

        // Both installations hold independent runnable credentials for all 5 login-free accounts
        const assertRestoredCredentials = (
          settings: ServerSettings.ServerSettingsService["Service"]["getSettings"] extends Effect.Effect<
            infer A,
            unknown
          >
            ? A
            : never,
        ) => {
          const codexApi = settings.providerInstances[ProviderInstanceId.make("codex-work-api")];
          assert.strictEqual(codexApi?.enabled, true);
          assert.strictEqual(
            codexApi?.environment?.find((v) => v.name === "OPENAI_API_KEY")?.value,
            secrets.openai,
          );

          const claudeApi = settings.providerInstances[ProviderInstanceId.make("claude-work-api")];
          assert.strictEqual(claudeApi?.enabled, true);
          assert.strictEqual(
            claudeApi?.environment?.find((v) => v.name === "ANTHROPIC_API_KEY")?.value,
            secrets.anthropic,
          );

          const agyGemini = settings.providerInstances[ProviderInstanceId.make("agy-gemini-key")];
          assert.strictEqual(agyGemini?.enabled, true);
          assert.strictEqual(
            (agyGemini?.config as { readonly apiKey?: string } | undefined)?.apiKey,
            secrets.gemini,
          );

          const copilotToken =
            settings.providerInstances[ProviderInstanceId.make("copilot-token-work")];
          assert.strictEqual(copilotToken?.enabled, true);
          assert.strictEqual(
            copilotToken?.environment?.find((v) => v.name === "COPILOT_GITHUB_TOKEN")?.value,
            secrets.copilot,
          );

          const cursorApi = settings.providerInstances[ProviderInstanceId.make("cursor-work-api")];
          assert.strictEqual(cursorApi?.enabled, true);
          assert.strictEqual(
            cursorApi?.environment?.find((v) => v.name === "CURSOR_API_KEY")?.value,
            secrets.cursor,
          );

          const singleOwner =
            settings.providerInstances[ProviderInstanceId.make("codex-chatgpt-exclusive")];
          assert.strictEqual(singleOwner?.enabled, false);
          assert.strictEqual(singleOwner?.environment, undefined);
        };

        assertRestoredCredentials(installAResult.persistedSettings);
        assertRestoredCredentials(installBResult.persistedSettings);

        // 3. Simulated server restart on Installation A (fresh PortabilityServerPorts + ServerSettings + SecretStore)
        const postRestartSnapshots = makeInstalledProviderSnapshots([
          {
            instanceId: ProviderInstanceId.make("codex-work-api"),
            driver: driverCodex,
            authType: "apiKey",
          },
          {
            instanceId: ProviderInstanceId.make("claude-work-api"),
            driver: driverClaude,
            authType: "apiKey",
          },
          {
            instanceId: ProviderInstanceId.make("agy-gemini-key"),
            driver: driverAntigravity,
            authType: "gemini-api-key",
          },
          {
            instanceId: ProviderInstanceId.make("copilot-token-work"),
            driver: driverCopilot,
            authType: "instance-token",
          },
          {
            instanceId: ProviderInstanceId.make("cursor-work-api"),
            driver: driverCursor,
            authType: "api-key",
          },
          {
            instanceId: ProviderInstanceId.make("codex-chatgpt-exclusive"),
            driver: driverCodex,
            authType: "chatgpt",
          },
        ]);

        yield* Effect.gen(function* () {
          const settings = yield* ServerSettings.ServerSettingsService;
          const facade = yield* PortabilityRpcFacade.PortabilityRpcFacade;

          // Restored settings + materialized secrets survive full layer restart via disk + ServerSecretStore
          const restartedSettings = yield* settings.getSettings;
          assertRestoredCredentials(restartedSettings);

          const eligibility = yield* decodeEligibility(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
              input: {},
              caller: {
                sessionId: AuthSessionId.make("sess-post-restart"),
                scopes: [AuthProvidersManageScope],
                interactiveConfirmed: true,
                environmentId: envA,
              },
              transport: {
                isLoopback: true,
                isTls: false,
                relayVerified: false,
                peerVerified: false,
              },
            }),
          );

          for (const id of [
            "codex-work-api",
            "claude-work-api",
            "agy-gemini-key",
            "copilot-token-work",
            "cursor-work-api",
          ] as const) {
            const found = eligibility.accounts.find((a) => a.instanceId === id);
            assert.isDefined(found, id);
            assert.isTrue(found?.canExportCredential, id);
            assert.strictEqual(found?.disposition, "independent_reusable", id);
          }

          const exclusiveAccount = eligibility.accounts.find(
            (a) => a.instanceId === "codex-chatgpt-exclusive",
          );
          assert.isDefined(exclusiveAccount);
          assert.isFalse(exclusiveAccount?.canExportCredential);

          // In-memory commit journal / review state does not persist across restart
          const replayAfterRestart = yield* Effect.result(
            facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
              input: {
                operationId: PortabilityOperationId.make("op-restore-linux-a"),
                reviewId: installAResult.review.reviewId,
                expectedBinding: installAResult.review.binding,
                decisions: buildCommitDecisions(installAResult.review.entries),
              },
              caller: {
                sessionId: AuthSessionId.make(`sess-${envA}`),
                scopes: [AuthProvidersManageScope, AuthAccessWriteScope],
                interactiveConfirmed: true,
                environmentId: envA,
              },
              transport: {
                isLoopback: true,
                isTls: false,
                relayVerified: false,
                peerVerified: false,
              },
            }),
          );
          assert.isTrue(Result.isFailure(replayAfterRestart));
          if (Result.isFailure(replayAfterRestart)) {
            assert.isTrue(isPortabilityError(replayAfterRestart.failure));
            assert.strictEqual(replayAfterRestart.failure.reason, "stale_review");
          }
        }).pipe(
          Effect.provide(
            makePersistentPortsLayer({
              stateDir: stateDirA,
              environmentId: envA,
              platform: "linux",
              snapshots: postRestartSnapshots,
            }),
          ),
          Effect.scoped,
        );
      }).pipe(Effect.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)), Effect.scoped),
  );
});
