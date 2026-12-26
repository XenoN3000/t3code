import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, expect, it, vi } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";

import { AuthAccessWriteScope, AuthProvidersManageScope } from "@t3tools/contracts/auth";
import { AuthSessionId, EnvironmentId, IsoDateTime } from "@t3tools/contracts/baseSchemas";
import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import {
  PortabilityEligibilityListResult,
  PortabilityError,
  PortabilityExportSecretRequest,
  PortabilityExportStatusResult,
  PortabilityOperationId,
  T3_ACCOUNTS_KDF_KEY_BYTES,
  T3_ACCOUNTS_KDF_MIN_N,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import { WarmUpEntryId, WarmUpPrompt, type WarmUpSnapshot } from "@t3tools/contracts/warmUp";

import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import * as ServerConfig from "../../config.ts";
import { CodexDriver } from "../Drivers/CodexDriver.ts";
import { AntigravityDriver } from "../Drivers/AntigravityDriver.ts";
import { CopilotDriver } from "@t3tools/provider-copilot/server";
import { CursorDriver } from "@t3tools/provider-cursor/server";
import {
  PortabilityArchiveCodec,
  layer as archiveCodecLayer,
  type PortabilityKdfProfile,
} from "./archiveCodec.ts";
import {
  CredentialPortability,
  layer as credentialPortabilityLayer,
} from "./credentialPortability.ts";
import {
  ProviderPortabilityExportService,
  layer as exportServiceLayer,
  type PortabilityAccountInstanceRecord,
  type PortabilityOperationAuthorizationContext,
} from "./exportService.ts";

const decodeEligibilityStrict = decodePortabilityPublicStrict(PortabilityEligibilityListResult);
const decodeExportStatusStrict = decodePortabilityPublicStrict(PortabilityExportStatusResult);

const FAST_TEST_KDF: PortabilityKdfProfile = {
  algorithm: "scrypt",
  costN: T3_ACCOUNTS_KDF_MIN_N,
  blockSizeR: 8,
  parallelizationP: 1,
  keyLengthBytes: T3_ACCOUNTS_KDF_KEY_BYTES,
};

const SOURCE_ENV_ID = EnvironmentId.make("env-export-source-1");
const SESSION_ID = AuthSessionId.make("session-export-user-1");
const SYNTHETIC_PASSWORD_TEXT = "SYNTHETIC_EXPORT_PW_991";
const TEST_PASSWORD = Redacted.make(SYNTHETIC_PASSWORD_TEXT);

const SYNTHETIC_SECRETS = {
  codexSelectedKey: "sk-codex-selected-synthetic-111",
  codexUnselectedKey: "sk-codex-unselected-should-never-appear-222",
  codexChatGptRefreshToken: "rt-codex-exclusive-chatgpt-session-333",
  cursorApiKey: "cur-synthetic-api-key-444",
  cursorBrowserSessionSecret: "cur-exclusive-browser-session-555",
  agyGeminiKey: "AIza-synthetic-gemini-key-666",
  copilotInstanceToken: "ghp_synthetic_copilot_instance_777",
  ambientOpenAiKey: "sk-ambient-process-env-openai-888",
  ambientCursorKey: "cur-ambient-process-env-cursor-889",
  ambientGeminiKey: "AIza-ambient-process-env-gemini-890",
  ambientGhToken: "ghp_ambient_process_env_gh_891",
  warmUpErrorMarker: "SENSITIVE_WARMUP_ERROR_STACK_892",
} as const;

const SYNTHETIC_HOST_ARTIFACTS = [
  "/Users/alice/.codex-shadow",
  "/usr/local/bin/codex",
  "/opt/bin/cursor-agent",
  "/Users/alice/.local/bin/agy",
  "/Users/alice/.config/gcloud/adc.json",
  "--api-key=sk-launch-arg-secret-999",
  "C:\\Users\\alice\\secrets",
] as const;

const baseInfraLayer = ServerSecretStore.layer.pipe(
  Layer.provideMerge(ServerConfig.layerTest(process.cwd(), { prefix: "t3-export-service-test-" })),
  Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
);

const portabilityDepsLayer = Layer.mergeAll(
  credentialPortabilityLayer.pipe(Layer.provideMerge(baseInfraLayer)),
  archiveCodecLayer,
);

const testLayer = exportServiceLayer.pipe(Layer.provideMerge(portabilityDepsLayer));

function makeInteractiveAuthorization(
  overrides?: Partial<{
    readonly isLoopback: boolean;
    readonly isTls: boolean;
    readonly peerVerified: boolean;
    readonly interactiveConfirmed: boolean;
    readonly scopes: ReadonlyArray<typeof AuthProvidersManageScope | typeof AuthAccessWriteScope>;
    readonly callerKind: "interactive_user" | "mcp_client";
  }>,
): PortabilityOperationAuthorizationContext {
  return {
    caller: {
      sessionId: SESSION_ID,
      subject: "user-1",
      callerKind: overrides?.callerKind ?? "interactive_user",
      scopes: overrides?.scopes ?? [AuthProvidersManageScope, AuthAccessWriteScope],
      interactiveConfirmed: overrides?.interactiveConfirmed ?? true,
      environmentId: SOURCE_ENV_ID,
    },
    transport: {
      isLoopback: overrides?.isLoopback ?? true,
      isTls: overrides?.isTls ?? false,
      relayVerified: false,
      peerVerified: overrides?.peerVerified ?? false,
    },
  };
}

function assertExitPortabilityReason(
  exit: Exit.Exit<unknown, PortabilityError>,
  expectedReason: PortabilityError["reason"],
): PortabilityError {
  assert.isTrue(Exit.isFailure(exit));
  if (Exit.isFailure(exit)) {
    const first = exit.cause.reasons[0];
    assert.isTrue(first !== undefined && first._tag === "Fail");
    if (first && first._tag === "Fail") {
      assert.strictEqual(first.error.reason, expectedReason);
      return first.error;
    }
  }
  throw new Error(`Expected PortabilityError(${expectedReason})`);
}

function buildSyntheticAccountPool(): {
  readonly accounts: ReadonlyArray<PortabilityAccountInstanceRecord>;
  readonly warmUpSnapshot: WarmUpSnapshot;
} {
  const vaultRef = {
    provider: SecretProviderId.make("onepassword"),
    reference: SecretReferencePath.make("op://Vault/Codex/BACKUP_OPENAI_KEY"),
  };

  const accounts: Array<PortabilityAccountInstanceRecord> = [
    {
      instanceId: ProviderInstanceId.make("codex-api-selected"),
      driver: CodexDriver.driverKind,
      displayName: "Codex API Selected",
      accentColor: "#0ea5e9",
      enabled: true,
      usageAccess: "allowed",
      authMethodId: "apiKey",
      defaultModel: "gpt-5.4",
      modelOptions: [
        { id: "reasoningEffort", value: "high" },
        { id: "unsafeSecretOption", value: "should-drop" },
      ],
      supportsWarmUp: true,
      installed: true,
      identityHint: { accountEmail: "codex-api@example.invalid" },
      environment: [
        {
          name: ProviderInstanceEnvironmentVariableName.make("OPENAI_API_KEY"),
          value: SYNTHETIC_SECRETS.codexSelectedKey,
          sensitive: true,
        },
        {
          name: ProviderInstanceEnvironmentVariableName.make("OPENAI_BACKUP_REF"),
          value: vaultRef,
          sensitive: true,
        },
        {
          name: ProviderInstanceEnvironmentVariableName.make("HOME"),
          value: "/Users/alice",
          sensitive: false,
        },
      ],
      config: {
        ...CodexDriver.defaultConfig(),
        setupMode: "existing",
        binaryPath: SYNTHETIC_HOST_ARTIFACTS[1],
        shadowHomePath: SYNTHETIC_HOST_ARTIFACTS[0],
        launchArgs: SYNTHETIC_HOST_ARTIFACTS[5],
        customModels: [{ slug: "gpt-5.4", displayName: "GPT-5.4" }],
      },
    },
    {
      instanceId: ProviderInstanceId.make("codex-api-unselected"),
      driver: CodexDriver.driverKind,
      displayName: "Codex API Unselected",
      enabled: true,
      authMethodId: "apiKey",
      installed: true,
      environment: [
        {
          name: ProviderInstanceEnvironmentVariableName.make("OPENAI_API_KEY"),
          value: SYNTHETIC_SECRETS.codexUnselectedKey,
          sensitive: true,
        },
      ],
      config: {
        ...CodexDriver.defaultConfig(),
        setupMode: "existing",
      },
    },
    {
      instanceId: ProviderInstanceId.make("codex-chatgpt-managed"),
      driver: CodexDriver.driverKind,
      displayName: "Codex Managed ChatGPT",
      enabled: true,
      installed: true,
      supportsWarmUp: true,
      snapshot: {
        installed: true,
        supportsTextGeneration: true,
        auth: {
          status: "authenticated",
          type: "chatgpt-profile:oaiapp_managed_123",
          email: "chatgpt-user@example.invalid",
          profileId: "oaiapp_managed_123",
        },
      },
      config: {
        ...CodexDriver.defaultConfig(),
        setupMode: "managed",
        customModels: [{ slug: "gpt-5.4", displayName: "GPT-5.4" }],
      },
    },
    {
      instanceId: ProviderInstanceId.make("codex-cli-stale-profile"),
      driver: CodexDriver.driverKind,
      displayName: "Codex CLI Existing",
      enabled: true,
      installed: true,
      snapshot: {
        installed: true,
        auth: {
          status: "authenticated",
          type: "chatgpt-profile:oaiapp_stale_cli_456",
        },
      },
      config: {
        ...CodexDriver.defaultConfig(),
        setupMode: "existing",
      },
    },
    {
      instanceId: ProviderInstanceId.make("cursor-browser-1"),
      driver: CursorDriver.driverKind,
      displayName: "Grok Build Browser",
      enabled: true,
      installed: true,
      snapshot: {
        installed: true,
        auth: {
          status: "authenticated",
          type: "browser",
          email: "cursor-browser@example.invalid",
        },
      },
      config: {
        ...CursorDriver.defaultConfig(),
        binaryPath: SYNTHETIC_HOST_ARTIFACTS[2],
      },
    },
    {
      instanceId: ProviderInstanceId.make("cursor-api-1"),
      driver: CursorDriver.driverKind,
      displayName: "Grok Build API",
      enabled: true,
      installed: true,
      authMethodId: "api-key",
      environment: [
        {
          name: ProviderInstanceEnvironmentVariableName.make("CURSOR_API_KEY"),
          value: SYNTHETIC_SECRETS.cursorApiKey,
          sensitive: true,
        },
      ],
      config: {
        ...CursorDriver.defaultConfig(),
        binaryPath: SYNTHETIC_HOST_ARTIFACTS[2],
        apiEndpoint: "https://cursor-proxy.example.invalid/v1?token=drop",
      },
    },
    {
      instanceId: ProviderInstanceId.make("agy-adc-only"),
      driver: AntigravityDriver.driverKind,
      displayName: "Antigravity Vertex ADC",
      enabled: true,
      installed: true,
      environment: [
        {
          name: ProviderInstanceEnvironmentVariableName.make("GOOGLE_APPLICATION_CREDENTIALS"),
          value: SYNTHETIC_HOST_ARTIFACTS[4],
          sensitive: false,
        },
      ],
      config: {
        ...AntigravityDriver.defaultConfig(),
        authMethod: "agent-platform",
        gcpProject: "acme-vertex-proj",
        gcpLocation: "us-central1",
        binaryPath: SYNTHETIC_HOST_ARTIFACTS[3],
      },
    },
    {
      instanceId: ProviderInstanceId.make("agy-gemini-key"),
      driver: AntigravityDriver.driverKind,
      displayName: "Antigravity Gemini Key",
      enabled: true,
      installed: true,
      config: {
        ...AntigravityDriver.defaultConfig(),
        authMethod: "gemini-api-key",
        apiKey: SYNTHETIC_SECRETS.agyGeminiKey,
        binaryPath: SYNTHETIC_HOST_ARTIFACTS[3],
      },
    },
    {
      instanceId: ProviderInstanceId.make("copilot-gh-cli"),
      driver: CopilotDriver.driverKind,
      displayName: "Copilot gh CLI",
      enabled: true,
      installed: true,
      authMethodId: "gh-cli",
      config: CopilotDriver.defaultConfig(),
    },
    {
      instanceId: ProviderInstanceId.make("copilot-instance-token"),
      driver: CopilotDriver.driverKind,
      displayName: "Copilot Instance Token",
      enabled: true,
      installed: true,
      authMethodId: "instance-token",
      environment: [
        {
          name: ProviderInstanceEnvironmentVariableName.make("COPILOT_GITHUB_TOKEN"),
          value: SYNTHETIC_SECRETS.copilotInstanceToken,
          sensitive: true,
        },
      ],
      config: CopilotDriver.defaultConfig(),
    },
  ];

  const warmUpSnapshot: WarmUpSnapshot = {
    config: {
      prompt: WarmUpPrompt.make("synthetic-warmup-ping"),
      updatedAt: IsoDateTime.make("2026-12-26T08:00:00.000Z"),
    },
    entries: [
      {
        entryId: WarmUpEntryId.make("warmup-codex-selected"),
        instanceId: ProviderInstanceId.make("codex-api-selected"),
        model: "gpt-5.4",
        selected: true,
        warmOnStart: true,
        warmEvery5h: true,
        sortOrder: 0,
        lastRunAt: IsoDateTime.make("2026-12-26T09:00:00.000Z"),
        lastSuccessAt: IsoDateTime.make("2026-12-26T09:00:01.000Z"),
        lastStatus: "failed",
        lastError: SYNTHETIC_SECRETS.warmUpErrorMarker,
        nextRunAt: IsoDateTime.make("2026-12-26T14:00:00.000Z"),
        consecutiveFailures: 2,
        createdAt: IsoDateTime.make("2026-12-25T08:00:00.000Z"),
        updatedAt: IsoDateTime.make("2026-12-26T09:00:01.000Z"),
      },
      {
        entryId: WarmUpEntryId.make("warmup-codex-unselected"),
        instanceId: ProviderInstanceId.make("codex-api-unselected"),
        model: "gpt-5.4-mini",
        selected: true,
        warmOnStart: false,
        warmEvery5h: true,
        sortOrder: 1,
        lastRunAt: null,
        lastSuccessAt: null,
        lastStatus: "idle",
        lastError: null,
        nextRunAt: null,
        consecutiveFailures: 0,
        createdAt: IsoDateTime.make("2026-12-25T08:00:00.000Z"),
        updatedAt: IsoDateTime.make("2026-12-25T08:00:00.000Z"),
      },
    ],
  };

  return { accounts, warmUpSnapshot };
}

describe("ProviderPortabilityExportService", () => {
  it.effect(
    "lists accurate per-account eligibility, normalizing Codex chatgpt-profile:* and flagging ADC-only Antigravity",
    () =>
      Effect.gen(function* () {
        const service = yield* ProviderPortabilityExportService;
        const { accounts } = buildSyntheticAccountPool();

        const extraAccounts: Array<PortabilityAccountInstanceRecord> = [
          ...accounts,
          {
            instanceId: ProviderInstanceId.make("cursor-unknown-method"),
            driver: CursorDriver.driverKind,
            displayName: "Cursor Unknown Auth",
            enabled: true,
            installed: true,
            config: CursorDriver.defaultConfig(),
          },
          {
            instanceId: ProviderInstanceId.make("uninstalled-custom"),
            driver: ProviderDriverKind.make("missing-custom-driver"),
            displayName: "Missing Driver Account",
            enabled: true,
          },
        ];

        const result = yield* service.listEligibility({
          environmentId: SOURCE_ENV_ID,
          instances: extraAccounts,
          authorization: makeInteractiveAuthorization({
            callerKind: "mcp_client",
            interactiveConfirmed: false,
            scopes: [AuthProvidersManageScope],
          }),
        });

        expect(decodeEligibilityStrict(result)).toEqual(result);
        const byId = new Map(result.accounts.map((entry) => [entry.instanceId, entry]));

        const codexApi = byId.get(ProviderInstanceId.make("codex-api-selected"))!;
        expect(codexApi.authMethodId).toBe("apiKey");
        expect(codexApi.canExportCredential).toBe(true);
        expect(codexApi.disposition).toBe("independent_reusable");
        expect(codexApi.hasVaultReference).toBe(true);
        expect(codexApi.canExportSecretReference).toBe(true);

        const codexManaged = byId.get(ProviderInstanceId.make("codex-chatgpt-managed"))!;
        expect(codexManaged.authMethodId).toBe("chatgpt");
        expect(codexManaged.canExportCredential).toBe(false);
        expect(codexManaged.disposition).toBe("single_owner_handoff");

        const codexCliStale = byId.get(ProviderInstanceId.make("codex-cli-stale-profile"))!;
        expect(codexCliStale.authMethodId).toBe("cli-login");
        expect(codexCliStale.canExportCredential).toBe(false);
        expect(codexCliStale.disposition).toBe("external_sign_in_required");

        const cursorBrowser = byId.get(ProviderInstanceId.make("cursor-browser-1"))!;
        expect(cursorBrowser.authMethodId).toBe("browser");
        expect(cursorBrowser.canExportCredential).toBe(false);
        expect(cursorBrowser.disposition).toBe("external_sign_in_required");

        const cursorUnknown = byId.get(ProviderInstanceId.make("cursor-unknown-method"))!;
        expect(cursorUnknown.authMethodId).toBeUndefined();
        expect(cursorUnknown.canExportCredential).toBe(false);

        const cursorApi = byId.get(ProviderInstanceId.make("cursor-api-1"))!;
        expect(cursorApi.authMethodId).toBe("api-key");
        expect(cursorApi.canExportCredential).toBe(true);
        expect(cursorApi.hasEndpointReviewItem).toBe(true);

        const agyAdc = byId.get(ProviderInstanceId.make("agy-adc-only"))!;
        expect(agyAdc.authMethodId).toBe("agent-platform");
        expect(agyAdc.canExportCredential).toBe(false);

        const agyGemini = byId.get(ProviderInstanceId.make("agy-gemini-key"))!;
        expect(agyGemini.authMethodId).toBe("gemini-api-key");
        expect(agyGemini.canExportCredential).toBe(true);

        const copilotCli = byId.get(ProviderInstanceId.make("copilot-gh-cli"))!;
        expect(copilotCli.authMethodId).toBe("gh-cli");
        expect(copilotCli.canExportCredential).toBe(false);

        const copilotToken = byId.get(ProviderInstanceId.make("copilot-instance-token"))!;
        expect(copilotToken.authMethodId).toBe("instance-token");
        expect(copilotToken.canExportCredential).toBe(true);

        const missingDriver = byId.get(ProviderInstanceId.make("uninstalled-custom"))!;
        expect(missingDriver.disposition).toBe("uninstalled_driver");
        expect(missingDriver.canExportCredential).toBe(false);

        const serialized = JSON.stringify(result);
        for (const secret of Object.values(SYNTHETIC_SECRETS)) {
          expect(serialized).not.toContain(secret);
        }
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect(
    "exports encrypted archive with exact membership, field selection, encrypted metadata, and untouched source sessions",
    () =>
      Effect.gen(function* () {
        const service = yield* ProviderPortabilityExportService;
        const codec = yield* PortabilityArchiveCodec;
        const credentials = yield* CredentialPortability;
        const { accounts, warmUpSnapshot } = buildSyntheticAccountPool();

        // Populate exclusive source sessions in ServerSecretStore + synthetic active-session state.
        const codexSessionBinding = yield* credentials.openInstanceBinding(
          CodexDriver.driverKind,
          ProviderInstanceId.make("codex-chatgpt-managed"),
        );
        yield* codexSessionBinding.set(
          new TextEncoder().encode(
            JSON.stringify({ refreshToken: SYNTHETIC_SECRETS.codexChatGptRefreshToken }),
          ),
        );

        const cursorBrowserBinding = yield* credentials.openInstanceBinding(
          CursorDriver.driverKind,
          ProviderInstanceId.make("cursor-browser-1"),
        );
        yield* cursorBrowserBinding.set(
          new TextEncoder().encode(
            JSON.stringify({ apiKey: SYNTHETIC_SECRETS.cursorBrowserSessionSecret }),
          ),
        );

        const activeSessions = new Map<string, { readonly sessionToken: string }>([
          ["codex-chatgpt-managed", { sessionToken: SYNTHETIC_SECRETS.codexChatGptRefreshToken }],
          ["cursor-browser-1", { sessionToken: SYNTHETIC_SECRETS.cursorBrowserSessionSecret }],
        ]);
        const accountsSnapshotBefore = structuredClone(accounts);

        vi.stubEnv("OPENAI_API_KEY", SYNTHETIC_SECRETS.ambientOpenAiKey);
        vi.stubEnv("CURSOR_API_KEY", SYNTHETIC_SECRETS.ambientCursorKey);
        vi.stubEnv("GEMINI_API_KEY", SYNTHETIC_SECRETS.ambientGeminiKey);
        vi.stubEnv("GH_TOKEN", SYNTHETIC_SECRETS.ambientGhToken);

        try {
          const exported = yield* service.exportArchive(
            {
              operationId: PortabilityOperationId.make("op-synthetic-export-1"),
              acknowledgePasswordLossWarning: true,
              includeWarmUpPrompt: true,
              password: TEST_PASSWORD,
              selections: [
                {
                  instanceId: ProviderInstanceId.make("codex-api-selected"),
                  includeSettings: true,
                  includeCredential: true,
                  includeSecretReferences: true,
                  includeWarmUpPreference: true,
                  includeLinkedHint: true,
                },
                {
                  instanceId: ProviderInstanceId.make("codex-chatgpt-managed"),
                  includeSettings: true,
                  includeCredential: true,
                  includeSecretReferences: false,
                  includeWarmUpPreference: false,
                  includeLinkedHint: true,
                },
                {
                  instanceId: ProviderInstanceId.make("cursor-browser-1"),
                  includeSettings: false,
                  includeCredential: true,
                  includeSecretReferences: false,
                  includeWarmUpPreference: false,
                  includeLinkedHint: false,
                },
                {
                  instanceId: ProviderInstanceId.make("cursor-api-1"),
                  includeSettings: true,
                  includeCredential: true,
                  includeSecretReferences: false,
                  includeWarmUpPreference: false,
                  includeLinkedHint: false,
                },
                {
                  instanceId: ProviderInstanceId.make("agy-adc-only"),
                  includeSettings: true,
                  includeCredential: true,
                  includeSecretReferences: false,
                  includeWarmUpPreference: false,
                  includeLinkedHint: false,
                },
                {
                  instanceId: ProviderInstanceId.make("agy-gemini-key"),
                  includeSettings: true,
                  includeCredential: true,
                  includeSecretReferences: false,
                  includeWarmUpPreference: false,
                  includeLinkedHint: false,
                },
                {
                  instanceId: ProviderInstanceId.make("copilot-gh-cli"),
                  includeSettings: true,
                  includeCredential: true,
                  includeSecretReferences: false,
                  includeWarmUpPreference: false,
                  includeLinkedHint: false,
                },
                {
                  instanceId: ProviderInstanceId.make("copilot-instance-token"),
                  includeSettings: true,
                  includeCredential: true,
                  includeSecretReferences: false,
                  includeWarmUpPreference: false,
                  includeLinkedHint: false,
                },
              ],
            },
            {
              environmentId: SOURCE_ENV_ID,
              instances: accounts,
              authorization: makeInteractiveAuthorization(),
              warmUp: () => Effect.succeed(warmUpSnapshot),
              sourceEnvironmentHint: {
                environmentId: SOURCE_ENV_ID,
                label: "Workstation Sensitive Label",
                os: "linux",
              },
              kdfProfile: FAST_TEST_KDF,
            },
          );

          // 1. Validate redacted public status.
          expect(decodeExportStatusStrict(exported.status)).toEqual(exported.status);
          expect(exported.status.entryCount).toBe(8);
          expect(exported.status.containsCredentials).toBe(true);

          const statusSerialized = JSON.stringify(exported.status);
          expect(statusSerialized).not.toContain(SYNTHETIC_PASSWORD_TEXT);
          expect(statusSerialized).not.toContain(exported.envelope.ciphertext);
          for (const secret of Object.values(SYNTHETIC_SECRETS)) {
            expect(statusSerialized).not.toContain(secret);
          }

          // 2. Public archive header contains NO account names, emails, or metadata.
          const headerSerialized = JSON.stringify(exported.envelope.header);
          expect(headerSerialized).not.toContain("codex-api-selected");
          expect(headerSerialized).not.toContain("Codex API Selected");
          expect(headerSerialized).not.toContain("codex-api@example.invalid");
          expect(headerSerialized).not.toContain("Workstation Sensitive Label");
          expect(headerSerialized).not.toContain("synthetic-warmup-ping");

          // 3. Decrypt archive bytes with password and assert exact membership & field selection.
          const decrypted = yield* codec.decrypt({
            archiveBytes: exported.archiveBytes,
            password: TEST_PASSWORD,
          });
          expect(decrypted.digest).toBe(exported.status.archiveDigest);
          expect(decrypted.payload.warmUp).toEqual({
            sharedPrompt: "synthetic-warmup-ping",
          });

          const entryIds = decrypted.payload.entries.map((entry) => entry.sourceInstanceIdHint);
          expect(entryIds).toEqual([
            "codex-api-selected",
            "codex-chatgpt-managed",
            "cursor-browser-1",
            "cursor-api-1",
            "agy-adc-only",
            "agy-gemini-key",
            "copilot-gh-cli",
            "copilot-instance-token",
          ]);
          expect(entryIds).not.toContain("codex-api-unselected");
          expect(entryIds).not.toContain("codex-cli-stale-profile");

          const entriesBySourceId = new Map(
            decrypted.payload.entries.map((entry) => [entry.sourceInstanceIdHint, entry]),
          );

          // Opaque archiveLocalId assigned per entry and unique.
          expect(new Set(decrypted.payload.entries.map((entry) => entry.archiveLocalId)).size).toBe(
            8,
          );

          // Codex selected API key: settings + credential + secretRef + warmUpPreference + linkedHint.
          const codexApiEntry = entriesBySourceId.get(
            ProviderInstanceId.make("codex-api-selected"),
          )!;
          expect(codexApiEntry.credential).toEqual({
            kind: "reusable_secret",
            fields: { OPENAI_API_KEY: SYNTHETIC_SECRETS.codexSelectedKey },
          });
          expect(codexApiEntry.secretReferences).toEqual([
            {
              reference: {
                provider: SecretProviderId.make("onepassword"),
                reference: SecretReferencePath.make("op://Vault/Codex/BACKUP_OPENAI_KEY"),
              },
              envVarName: ProviderInstanceEnvironmentVariableName.make("OPENAI_BACKUP_REF"),
            },
          ]);
          expect(codexApiEntry.warmUpPreference).toEqual({
            model: "gpt-5.4",
            selected: true,
            warmOnStart: true,
            warmEvery5h: true,
            sortOrder: 0,
          });
          expect(codexApiEntry.linkedAccountHint).toEqual({
            hostEnvironmentId: SOURCE_ENV_ID,
            hostLabel: "Workstation Sensitive Label",
            accountHint: "codex-api@example.invalid",
            sourceInstanceId: ProviderInstanceId.make("codex-api-selected"),
            suggestedModes: ["host"],
          });
          expect(codexApiEntry.settings.customModels).toEqual(["gpt-5.4"]);
          expect(codexApiEntry.settings.modelOptions).toEqual([
            { id: "reasoningEffort", value: "high" },
          ]);

          // Codex managed ChatGPT: NEVER exports credential, keeps linked hint + safe settings.
          const codexManagedEntry = entriesBySourceId.get(
            ProviderInstanceId.make("codex-chatgpt-managed"),
          )!;
          expect(codexManagedEntry.authMethodId).toBe("chatgpt");
          expect(codexManagedEntry.credential).toBeUndefined();
          expect(codexManagedEntry.linkedAccountHint?.suggestedModes).toEqual(["host"]);

          // Cursor browser: includeSettings=false -> minimal settings, NO credential!
          const cursorBrowserEntry = entriesBySourceId.get(
            ProviderInstanceId.make("cursor-browser-1"),
          )!;
          expect(cursorBrowserEntry.authMethodId).toBe("browser");
          expect(cursorBrowserEntry.settings).toEqual({ enabled: true });
          expect(cursorBrowserEntry.identityHint).toBeUndefined();
          expect(cursorBrowserEntry.credential).toBeUndefined();

          // Cursor API key: exports CURSOR_API_KEY + sanitized endpoint origin.
          const cursorApiEntry = entriesBySourceId.get(ProviderInstanceId.make("cursor-api-1"))!;
          expect(cursorApiEntry.credential).toEqual({
            kind: "reusable_secret",
            fields: { CURSOR_API_KEY: SYNTHETIC_SECRETS.cursorApiKey },
          });
          expect(cursorApiEntry.settings.endpoint).toEqual({
            origin: "https://cursor-proxy.example.invalid",
            kind: "custom_base_url",
          });

          // Antigravity ADC-only agent-platform: NO credential exported.
          const agyAdcEntry = entriesBySourceId.get(ProviderInstanceId.make("agy-adc-only"))!;
          expect(agyAdcEntry.credential).toBeUndefined();
          expect(agyAdcEntry.settings.portableOptions).toEqual({
            authMethod: "agent-platform",
            gcpProject: "acme-vertex-proj",
            gcpLocation: "us-central1",
          });

          // Antigravity explicit Gemini key: exported.
          const agyGeminiEntry = entriesBySourceId.get(ProviderInstanceId.make("agy-gemini-key"))!;
          expect(agyGeminiEntry.credential).toEqual({
            kind: "reusable_secret",
            fields: { apiKey: SYNTHETIC_SECRETS.agyGeminiKey },
          });

          // Copilot gh-cli vs instance-token.
          const copilotCliEntry = entriesBySourceId.get(ProviderInstanceId.make("copilot-gh-cli"))!;
          expect(copilotCliEntry.credential).toBeUndefined();
          const copilotTokenEntry = entriesBySourceId.get(
            ProviderInstanceId.make("copilot-instance-token"),
          )!;
          expect(copilotTokenEntry.credential).toEqual({
            kind: "reusable_secret",
            fields: { COPILOT_GITHUB_TOKEN: SYNTHETIC_SECRETS.copilotInstanceToken },
          });

          // 4. Assert zero forbidden secrets, ambient env, host paths, launch args, or warmup history.
          const decryptedSerialized = JSON.stringify(decrypted.payload);
          const forbiddenMarkers = [
            SYNTHETIC_PASSWORD_TEXT,
            SYNTHETIC_SECRETS.codexUnselectedKey,
            SYNTHETIC_SECRETS.codexChatGptRefreshToken,
            SYNTHETIC_SECRETS.cursorBrowserSessionSecret,
            SYNTHETIC_SECRETS.ambientOpenAiKey,
            SYNTHETIC_SECRETS.ambientCursorKey,
            SYNTHETIC_SECRETS.ambientGeminiKey,
            SYNTHETIC_SECRETS.ambientGhToken,
            SYNTHETIC_SECRETS.warmUpErrorMarker,
            "warmup-codex-unselected",
            "gpt-5.4-mini",
            "lastRunAt",
            "lastSuccessAt",
            "lastError",
            "consecutiveFailures",
            "nextRunAt",
            "unsafeSecretOption",
            "token=drop",
            ...SYNTHETIC_HOST_ARTIFACTS,
          ];
          for (const marker of forbiddenMarkers) {
            expect(decryptedSerialized).not.toContain(marker);
          }

          // 5. Source accounts, SecretStore bindings, and active sessions remain untouched.
          expect(accounts).toEqual(accountsSnapshotBefore);
          expect(activeSessions.get("codex-chatgpt-managed")?.sessionToken).toBe(
            SYNTHETIC_SECRETS.codexChatGptRefreshToken,
          );
          expect(activeSessions.get("cursor-browser-1")?.sessionToken).toBe(
            SYNTHETIC_SECRETS.cursorBrowserSessionSecret,
          );

          const storedCodex = yield* codexSessionBinding.get;
          expect(new TextDecoder().decode(Option.getOrThrow(storedCodex))).toContain(
            SYNTHETIC_SECRETS.codexChatGptRefreshToken,
          );
          const storedCursor = yield* cursorBrowserBinding.get;
          expect(new TextDecoder().decode(Option.getOrThrow(storedCursor))).toContain(
            SYNTHETIC_SECRETS.cursorBrowserSessionSecret,
          );
        } finally {
          vi.unstubAllEnvs();
        }
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect("omits warmUp bundle and secretReferences when optional flags are false", () =>
    Effect.gen(function* () {
      const service = yield* ProviderPortabilityExportService;
      const codec = yield* PortabilityArchiveCodec;
      const { accounts, warmUpSnapshot } = buildSyntheticAccountPool();

      const exported = yield* service.exportArchive(
        {
          acknowledgePasswordLossWarning: false,
          includeWarmUpPrompt: false,
          password: TEST_PASSWORD,
          selections: [
            {
              instanceId: ProviderInstanceId.make("codex-api-selected"),
              includeSettings: true,
              includeCredential: false,
              includeSecretReferences: false,
              includeWarmUpPreference: false,
              includeLinkedHint: false,
            },
          ],
        },
        {
          environmentId: SOURCE_ENV_ID,
          instances: accounts,
          authorization: makeInteractiveAuthorization(),
          warmUp: warmUpSnapshot,
          kdfProfile: FAST_TEST_KDF,
        },
      );

      expect(exported.status.containsCredentials).toBe(false);
      expect(exported.status.entries[0]!.includedCredential).toBe(false);
      expect(exported.status.entries[0]!.includedSecretReferencesCount).toBe(0);
      expect(exported.status.entries[0]!.includedWarmUpPreference).toBe(false);
      expect(exported.status.entries[0]!.includedLinkedHint).toBe(false);

      const decrypted = yield* codec.decrypt({
        archiveBytes: exported.archiveBytes,
        password: TEST_PASSWORD,
      });
      expect(decrypted.payload.warmUp).toBeUndefined();
      expect(decrypted.payload.entries).toHaveLength(1);
      const entry = decrypted.payload.entries[0]!;
      expect(entry.credential).toBeUndefined();
      expect(entry.secretReferences).toBeUndefined();
      expect(entry.warmUpPreference).toBeUndefined();
      expect(entry.linkedAccountHint).toBeUndefined();
      expect(JSON.stringify(decrypted.payload)).not.toContain(SYNTHETIC_SECRETS.codexSelectedKey);
    }).pipe(Effect.provide(testLayer)),
  );

  it.effect(
    "enforces acknowledgePasswordLossWarning, authorization preconditions, and zero secret leaks in logs or errors",
    () =>
      Effect.gen(function* () {
        const service = yield* ProviderPortabilityExportService;
        const { accounts } = buildSyntheticAccountPool();
        const capturedLogs: Array<string> = [];

        const captureLogger = Logger.make(({ message, cause, logLevel }) => {
          capturedLogs.push(JSON.stringify({ logLevel, message, cause }));
        });

        const baseRequest: PortabilityExportSecretRequest = {
          acknowledgePasswordLossWarning: false,
          includeWarmUpPrompt: false,
          password: TEST_PASSWORD,
          selections: [
            {
              instanceId: ProviderInstanceId.make("codex-api-selected"),
              includeSettings: true,
              includeCredential: true,
              includeSecretReferences: false,
              includeWarmUpPreference: false,
              includeLinkedHint: false,
            },
          ],
        };

        const exitOrResult = yield* Effect.gen(function* () {
          // 1. Missing acknowledgePasswordLossWarning when includeCredential: true.
          const missingAckExit = yield* Effect.exit(
            service.exportArchive(baseRequest, {
              environmentId: SOURCE_ENV_ID,
              instances: accounts,
              authorization: makeInteractiveAuthorization(),
              kdfProfile: FAST_TEST_KDF,
            }),
          );
          const missingAckErr = assertExitPortabilityReason(missingAckExit, "unauthorized");
          expect(missingAckErr.message).not.toContain(SYNTHETIC_PASSWORD_TEXT);

          const acknowledgedRequest = {
            ...baseRequest,
            acknowledgePasswordLossWarning: true,
          };

          // 2. Non-confidential transport rejected.
          const insecureExit = yield* Effect.exit(
            service.exportArchive(acknowledgedRequest, {
              environmentId: SOURCE_ENV_ID,
              instances: accounts,
              authorization: makeInteractiveAuthorization({ isLoopback: false, isTls: false }),
              kdfProfile: FAST_TEST_KDF,
            }),
          );
          assertExitPortabilityReason(insecureExit, "insecure_transport");

          // 3. Automated caller rejected.
          const mcpExit = yield* Effect.exit(
            service.exportArchive(acknowledgedRequest, {
              environmentId: SOURCE_ENV_ID,
              instances: accounts,
              authorization: makeInteractiveAuthorization({ callerKind: "mcp_client" }),
              kdfProfile: FAST_TEST_KDF,
            }),
          );
          assertExitPortabilityReason(mcpExit, "unauthorized");

          // 4. Missing interactive confirmation or access.write scope rejected.
          const noConfirmExit = yield* Effect.exit(
            service.exportArchive(acknowledgedRequest, {
              environmentId: SOURCE_ENV_ID,
              instances: accounts,
              authorization: makeInteractiveAuthorization({ interactiveConfirmed: false }),
              kdfProfile: FAST_TEST_KDF,
            }),
          );
          assertExitPortabilityReason(noConfirmExit, "unauthorized");

          const missingScopeExit = yield* Effect.exit(
            service.exportArchive(acknowledgedRequest, {
              environmentId: SOURCE_ENV_ID,
              instances: accounts,
              authorization: makeInteractiveAuthorization({ scopes: [AuthProvidersManageScope] }),
              kdfProfile: FAST_TEST_KDF,
            }),
          );
          assertExitPortabilityReason(missingScopeExit, "unauthorized");

          // 5. Linked account onward delegation rejected.
          const linkedAccountPool: ReadonlyArray<PortabilityAccountInstanceRecord> = [
            {
              ...accounts[0]!,
              targetAccount: { isLinkedAccount: true },
            },
          ];
          const delegationExit = yield* Effect.exit(
            service.exportArchive(acknowledgedRequest, {
              environmentId: SOURCE_ENV_ID,
              instances: linkedAccountPool,
              authorization: makeInteractiveAuthorization(),
              kdfProfile: FAST_TEST_KDF,
            }),
          );
          assertExitPortabilityReason(delegationExit, "unauthorized");
          return true;
        }).pipe(Effect.provide(Logger.layer([captureLogger])));

        expect(exitOrResult).toBe(true);

        // 6. Verify logs contain zero synthetic secret or password markers.
        const logText = capturedLogs.join("\n");
        expect(logText).not.toContain(SYNTHETIC_PASSWORD_TEXT);
        for (const secret of Object.values(SYNTHETIC_SECRETS)) {
          expect(logText).not.toContain(secret);
        }
      }).pipe(Effect.provide(testLayer)),
  );
});
