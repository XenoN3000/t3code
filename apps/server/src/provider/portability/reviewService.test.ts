import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import { assert, describe, expect, it, vi } from "@effect/vitest";
import { AuthSessionId, EnvironmentId, IsoDateTime } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  ArchiveDigest,
  PortabilityArchiveLocalId,
  PortabilityArchivePayload,
  PortabilityError,
  PortabilityInspectionReview,
  PortabilityReviewId,
  T3_ACCOUNTS_FORMAT_VERSION,
  T3_ACCOUNTS_KDF_KEY_BYTES,
  T3_ACCOUNTS_KDF_MIN_N,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import { WarmUpPrompt } from "@t3tools/contracts/warmUp";
import type { PortabilityDriverDescriptor } from "@t3tools/provider-core/server/portability";
import * as SecretResolver from "@t3tools/secret-provider-core/server/SecretResolver";
import * as Cause from "effect/Cause";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";
import * as TestClock from "effect/testing/TestClock";

import {
  PortabilityArchiveCodec,
  layer as archiveCodecLayer,
  type PortabilityKdfProfile,
} from "./archiveCodec.ts";
import {
  PortabilityReviewService,
  layer as reviewServiceLayer,
  makePortabilityReviewService,
  type PortabilityReviewDestinationDriver,
  type PortabilityReviewDestinationSnapshot,
} from "./reviewService.ts";

const FAST_TEST_KDF: PortabilityKdfProfile = {
  algorithm: "scrypt",
  costN: T3_ACCOUNTS_KDF_MIN_N,
  blockSizeR: 8,
  parallelizationP: 1,
  keyLengthBytes: T3_ACCOUNTS_KDF_KEY_BYTES,
};

const TEST_PASSWORD = Redacted.make("review-service-passphrase-1");
const WRONG_PASSWORD = Redacted.make("wrong-review-passphrase-999");

const SESSION_A = AuthSessionId.make("session-alpha");
const SESSION_B = AuthSessionId.make("session-beta");
const ENV_SOURCE = EnvironmentId.make("env-source");
const ENV_DEST = EnvironmentId.make("env-dest");
const ENV_OTHER = EnvironmentId.make("env-other");

const DRIVER_CODEX = ProviderDriverKind.make("codex");
const DRIVER_CLAUDE = ProviderDriverKind.make("claudeCode");
const DRIVER_OPENCODE = ProviderDriverKind.make("openCode");
const DRIVER_UNKNOWN = ProviderDriverKind.make("mysteryProvider");

const decodePayloadSync = Schema.decodeSync(PortabilityArchivePayload);
const decodeReviewStrict = decodePortabilityPublicStrict(PortabilityInspectionReview);
const isPortabilityError = Schema.is(PortabilityError);

const baseTestLayer = Layer.mergeAll(
  archiveCodecLayer,
  reviewServiceLayer.pipe(
    Layer.provide(Layer.mergeAll(archiveCodecLayer, NodeCrypto.layerSecureRandom)),
  ),
);

function expectPortabilityFailure(
  exit: Exit.Exit<unknown, PortabilityError>,
  expectedReason: PortabilityError["reason"],
): PortabilityError {
  assert.isTrue(Exit.isFailure(exit));
  if (Exit.isSuccess(exit)) {
    throw new Error("Expected PortabilityError failure");
  }
  const error = Cause.squash(exit.cause);
  assert.isTrue(isPortabilityError(error));
  if (!isPortabilityError(error)) {
    throw new Error("Expected PortabilityError cause");
  }
  assert.strictEqual(error.reason, expectedReason);
  return error;
}

function makeTestDrivers(spies?: {
  readonly onValidate?: () => void;
  readonly onReadCredential?: () => void;
  readonly onApplyCredential?: () => void;
  readonly onPrepareTransfer?: () => void;
  readonly onLocalHostAuth?: () => void;
}): ReadonlyArray<PortabilityReviewDestinationDriver> {
  const codexDriver: PortabilityDriverDescriptor = {
    driverKind: DRIVER_CODEX,
    metadata: { displayName: "Codex" },
    portability: {
      disposition: "config_only",
      methods: [
        {
          methodId: "apiKey",
          label: "OpenAI API Key",
          credentialOwner: "t3",
          credentialExportable: true,
          disposition: "independent_reusable",
          validatePassive: () =>
            Effect.sync(() => {
              spies?.onValidate?.();
              return { status: "valid" as const };
            }),
          readEligibleCredential: () =>
            Effect.sync(() => {
              spies?.onReadCredential?.();
              return null;
            }),
          applyRestoredCredential: () =>
            Effect.sync(() => {
              spies?.onApplyCredential?.();
              return {};
            }),
        },
        {
          methodId: "chatgpt",
          label: "ChatGPT Sign-In",
          credentialOwner: "t3",
          credentialExportable: false,
          singleOwnerTransferSupported: true,
          disposition: "single_owner_handoff",
          prepareSingleOwnerTransfer: (input) =>
            Effect.sync(() => {
              spies?.onPrepareTransfer?.();
              return {
                impactKind: "source_unchanged_fresh_signin" as const,
                summary: "Fresh sign-in required.",
                sourceInstanceId: input.sourceInstanceId,
                sourceEnvironmentId: input.sourceEnvironmentId,
                requiresSourceReauthAfterTransfer: false,
              };
            }),
          executeLocalHostAuth: () =>
            Effect.sync(() => {
              spies?.onLocalHostAuth?.();
              return { accepted: false };
            }),
        },
      ],
    },
  };

  const claudeDriver: PortabilityDriverDescriptor = {
    driverKind: DRIVER_CLAUDE,
    metadata: { displayName: "Claude Code" },
    portability: {
      disposition: "config_only",
      methods: [
        {
          methodId: "apiKey",
          label: "Anthropic API Key",
          credentialOwner: "t3",
          credentialExportable: true,
          disposition: "independent_reusable",
        },
      ],
    },
  };

  const openCodeDriver: PortabilityDriverDescriptor = {
    driverKind: DRIVER_OPENCODE,
    metadata: { displayName: "OpenCode" },
    portability: {
      disposition: "config_only",
      methods: [
        {
          methodId: "server",
          label: "OpenCode Server",
          credentialOwner: "provider",
          credentialExportable: false,
          disposition: "external_sign_in_required",
        },
      ],
    },
  };

  return [
    {
      driver: codexDriver,
      installed: true,
      availableModels: ["gpt-5.4", "gpt-5.3-codex"],
      supportsMultipleInstances: true,
    },
    {
      driver: claudeDriver,
      installed: true,
      availableModels: ["claude-sonnet-4-5", "claude-opus-4-1"],
      supportsMultipleInstances: true,
    },
    {
      driver: openCodeDriver,
      installed: true,
      availableModels: ["openai/gpt-5"],
      supportsMultipleInstances: true,
    },
  ];
}

function makeBaseDestination(
  overrides?: Partial<PortabilityReviewDestinationSnapshot>,
): PortabilityReviewDestinationSnapshot {
  return {
    destinationEnvironmentId: ENV_DEST,
    instanceRevisions: {
      [ProviderInstanceId.make("codex-main")]: 3,
    },
    destinationSettingsRevision: 10,
    destinationOs: "linux",
    drivers: makeTestDrivers(),
    instances: [
      {
        instanceId: ProviderInstanceId.make("codex-main"),
        driver: DRIVER_CODEX,
        displayName: "Codex Main",
        authMethodId: "apiKey",
        identityHint: {
          accountEmail: "alice@example.invalid",
          subject: "sub-alice",
        },
        revision: 3,
      },
    ],
    availableSecretProviders: [SecretProviderId.make("onepassword")],
    destinationWarmUpPrompt: "existing destination prompt",
    ...overrides,
  };
}

function encryptTestPayload(
  payload: PortabilityArchivePayload,
  password: Redacted.Redacted<string> = TEST_PASSWORD,
) {
  return Effect.gen(function* () {
    const codec = yield* PortabilityArchiveCodec;
    const encrypted = yield* codec.encrypt({
      payload,
      password,
      options: { kdfProfile: FAST_TEST_KDF },
    });
    return {
      ...encrypted,
      archiveBytesBase64: Buffer.from(encrypted.archiveBytes).toString("base64"),
    };
  });
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    Object.freeze(value);
    for (const child of Object.values(value as Record<string, unknown>)) {
      deepFreeze(child);
    }
  }
  return value;
}

describe("PortabilityReviewService", () => {
  it.effect(
    "inspects valid archive with zero mutations, subprocesses, outbound calls, or secret resolutions",
    () =>
      Effect.gen(function* () {
        const reviewService = yield* PortabilityReviewService;
        const hookSpy = vi.fn();
        const fetchSpy = vi.spyOn(globalThis, "fetch");
        const subprocessSpy = vi.fn();
        const vaultReadSpy = vi.fn();
        const spawnerLayer = Layer.succeed(
          ChildProcessSpawner.ChildProcessSpawner,
          ChildProcessSpawner.make(() => {
            subprocessSpy();
            return Effect.die("Subprocess launch forbidden during portability preview");
          }),
        );
        const secretResolverLayer = Layer.succeed(SecretResolver.SecretResolver, {
          read: () => {
            vaultReadSpy();
            return Effect.die("Vault resolution forbidden during portability preview");
          },
          invalidate: () => {
            vaultReadSpy();
            return Effect.die("Vault invalidation forbidden during portability preview");
          },
          label: () => Effect.succeed("unused"),
        });

        const syntheticSecret = "sk-synthetic-secret-never-leaked-in-review";
        const payload = decodePayloadSync({
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
          sourceEnvironmentHint: {
            environmentId: ENV_SOURCE,
            label: "Source MacBook",
            os: "darwin",
          },
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("entry-codex-key"),
              driver: DRIVER_CODEX,
              sourceInstanceIdHint: ProviderInstanceId.make("codex-fresh"),
              authMethodId: "apiKey",
              credentialOwner: "t3",
              settings: {
                displayName: "Codex Fresh",
                enabled: true,
                defaultModel: "gpt-5.4",
              },
              identityHint: {
                accountEmail: "new@example.invalid",
              },
              credential: {
                kind: "reusable_secret",
                fields: { OPENAI_API_KEY: syntheticSecret },
              },
              warmUpPreference: {
                model: "gpt-5.4",
                selected: true,
                warmOnStart: true,
                warmEvery5h: false,
                sortOrder: 0,
              },
            },
          ],
          warmUp: {
            sharedPrompt: WarmUpPrompt.make("custom warm up prompt"),
          },
        });

        const encrypted = yield* encryptTestPayload(payload);
        const destination = deepFreeze(
          makeBaseDestination({
            drivers: makeTestDrivers({
              onValidate: hookSpy,
              onReadCredential: hookSpy,
              onApplyCredential: hookSpy,
              onPrepareTransfer: hookSpy,
              onLocalHostAuth: hookSpy,
            }),
          }),
        );

        const review = yield* reviewService
          .inspectArchive({
            sessionId: SESSION_A,
            secretInput: {
              archiveBytesBase64: encrypted.archiveBytesBase64,
              password: TEST_PASSWORD,
            },
            destination,
          })
          .pipe(Effect.provide(Layer.mergeAll(spawnerLayer, secretResolverLayer)));

        expect(hookSpy).not.toHaveBeenCalled();
        expect(fetchSpy).not.toHaveBeenCalled();
        expect(subprocessSpy).not.toHaveBeenCalled();
        expect(vaultReadSpy).not.toHaveBeenCalled();

        fetchSpy.mockRestore();

        expect(decodeReviewStrict(review)).toEqual(review);
        expect(review.status).toBe("active");
        expect(review.binding.sessionId).toBe(SESSION_A);
        expect(review.binding.destinationEnvironmentId).toBe(ENV_DEST);
        expect(review.binding.archiveDigest).toBe(encrypted.digest);
        expect(review.binding.instanceRevisions).toEqual({ "codex-main": 3 });
        expect(review.binding.destinationSettingsRevision).toBe(10);
        expect(review.entries).toHaveLength(1);

        const entry = review.entries[0]!;
        expect(entry.hasCredential).toBe(true);
        expect(entry.hasWarmUpPreference).toBe(true);
        expect(entry.disposition).toBe("independent_reusable");
        expect(entry.compatibility).toBe("compatible_with_setup");
        expect(entry.conflictStatus).toBe("none");
        expect(entry.defaultResolution).toBe("import_as_new");
        expect(entry.allowedResolutions).toEqual(["skip", "import_as_new"]);
        expect(
          entry.reasons.some((r) => r.message.includes("darwin") && r.message.includes("linux")),
        ).toBe(true);

        expect(review.warmUp).toEqual({
          hasSharedPrompt: true,
          sharedPromptDiffersFromDestination: true,
          entryCount: 1,
          replaceSharedPromptDefault: false,
          enableAutomationDefault: false,
        });

        const serialized = JSON.stringify(review);
        expect(serialized).not.toContain(syntheticSecret);
        expect(serialized).not.toContain(Redacted.value(TEST_PASSWORD));
        expect(serialized).not.toContain(encrypted.archiveBytesBase64);
        expect(yield* reviewService.activeCount).toBe(1);
      }).pipe(Effect.provide(baseTestLayer)),
  );

  it.effect(
    "rejects wrong password, tampered bytes, unknown version, and oversize archive without storing anything",
    () =>
      Effect.gen(function* () {
        const reviewService = yield* PortabilityReviewService;
        const destination = makeBaseDestination();

        const payload = decodePayloadSync({
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("e-1"),
              driver: DRIVER_CODEX,
              settings: { displayName: "Test", enabled: true },
            },
          ],
        });

        const encrypted = yield* encryptTestPayload(payload);

        // 1. Wrong password
        const wrongPasswordExit = yield* Effect.exit(
          reviewService.inspectArchive({
            sessionId: SESSION_A,
            secretInput: {
              archiveBytesBase64: encrypted.archiveBytesBase64,
              password: WRONG_PASSWORD,
            },
            destination,
          }),
        );
        const wrongErr = expectPortabilityFailure(wrongPasswordExit, "wrong_password_or_tampered");
        expect(wrongErr.message).not.toContain(Redacted.value(WRONG_PASSWORD));
        expect(yield* reviewService.activeCount).toBe(0);

        // 2. Tampered ciphertext byte
        const tamperedBytes = Uint8Array.from(encrypted.archiveBytes);
        tamperedBytes[tamperedBytes.byteLength - 1] =
          (tamperedBytes[tamperedBytes.byteLength - 1] ?? 0) ^ 0xff;
        const tamperedExit = yield* Effect.exit(
          reviewService.inspectArchive({
            sessionId: SESSION_A,
            secretInput: {
              archiveBytesBase64: Buffer.from(tamperedBytes).toString("base64"),
              password: TEST_PASSWORD,
            },
            destination,
          }),
        );
        expectPortabilityFailure(tamperedExit, "wrong_password_or_tampered");
        expect(yield* reviewService.activeCount).toBe(0);

        // 3. Unknown archive version in preamble
        const unknownVersionBytes = Uint8Array.from(encrypted.archiveBytes);
        new DataView(unknownVersionBytes.buffer).setUint32(10, 99, false);
        const versionExit = yield* Effect.exit(
          reviewService.inspectArchive({
            sessionId: SESSION_A,
            secretInput: {
              archiveBytesBase64: Buffer.from(unknownVersionBytes).toString("base64"),
              password: TEST_PASSWORD,
            },
            destination,
          }),
        );
        expectPortabilityFailure(versionExit, "unsupported_version");
        expect(yield* reviewService.activeCount).toBe(0);

        // 4. Oversize archive
        const oversizeBase64 = "A".repeat(
          Math.ceil((T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1024) / 3) * 4 + 128,
        );
        const oversizeExit = yield* Effect.exit(
          reviewService.inspectArchive({
            sessionId: SESSION_A,
            secretInput: {
              archiveBytesBase64: oversizeBase64,
              password: TEST_PASSWORD,
            },
            destination,
          }),
        );
        expectPortabilityFailure(oversizeExit, "limit_exceeded");
        expect(yield* reviewService.activeCount).toBe(0);

        // 5. Malformed base64
        const malformedExit = yield* Effect.exit(
          reviewService.inspectArchive({
            sessionId: SESSION_A,
            secretInput: {
              archiveBytesBase64: "not-valid-base64!",
              password: TEST_PASSWORD,
            },
            destination,
          }),
        );
        expectPortabilityFailure(malformedExit, "invalid_archive");
        expect(yield* reviewService.activeCount).toBe(0);
      }).pipe(Effect.provide(baseTestLayer)),
  );

  it.effect(
    "classifies unknown/uninstalled drivers, unavailable models, endpoints, vault refs, linked hints, and warm-up defaults",
    () =>
      Effect.gen(function* () {
        const reviewService = yield* PortabilityReviewService;

        const payload = decodePayloadSync({
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
          sourceEnvironmentHint: {
            environmentId: ENV_SOURCE,
            os: "linux",
          },
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("unknown-driver"),
              driver: DRIVER_UNKNOWN,
              settings: { displayName: "Mystery", enabled: true },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("uninstalled-opencode"),
              driver: DRIVER_OPENCODE,
              authMethodId: "server",
              settings: {
                displayName: "Local OpenCode",
                enabled: true,
                endpoint: { origin: "http://127.0.0.1:4096", kind: "local_service" },
              },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("unavailable-models-codex"),
              driver: DRIVER_CODEX,
              authMethodId: "chatgpt-profile:acct-1",
              settings: {
                displayName: "Codex Models",
                enabled: true,
                defaultModel: "gpt-removed-model",
                customModels: ["gpt-5.4", "gpt-custom-missing"],
              },
              warmUpPreference: {
                model: "gpt-removed-model",
                selected: true,
                warmOnStart: false,
                warmEvery5h: true,
              },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("claude-router-and-vault"),
              driver: DRIVER_CLAUDE,
              authMethodId: "apiKey",
              settings: {
                displayName: "Claude Router",
                enabled: true,
                defaultModel: "claude-sonnet-4-5",
                endpoint: { origin: "https://router.example.invalid", kind: "router" },
              },
              secretReferences: [
                {
                  reference: {
                    provider: SecretProviderId.make("onepassword"),
                    reference: SecretReferencePath.make("op://Vault/Claude/key"),
                  },
                  targetField: "apiKey",
                },
                {
                  reference: {
                    provider: SecretProviderId.make("aws-secrets"),
                    reference: SecretReferencePath.make("arn:aws:secretsmanager:us-east-1:key"),
                  },
                  targetField: "backupKey",
                },
              ],
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("linked-hint-only"),
              driver: DRIVER_CODEX,
              authMethodId: "chatgpt",
              settings: {
                displayName: "Linked Codex",
                enabled: true,
                defaultModel: "gpt-5.4",
                endpoint: { origin: "https://proxy.example.invalid", kind: "external_server" },
              },
              linkedAccountHint: {
                hostEnvironmentId: ENV_SOURCE,
                hostLabel: "Desktop Host",
                accountHint: "team-host@example.invalid",
                suggestedModes: ["host"],
              },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("external-ref-credential"),
              driver: DRIVER_CLAUDE,
              authMethodId: "apiKey",
              credentialOwner: "vault",
              settings: {
                displayName: "Claude Vault Credential",
                enabled: true,
                defaultModel: "claude-sonnet-4-5",
              },
              credential: {
                kind: "external_reference",
                reference: {
                  provider: SecretProviderId.make("onepassword"),
                  reference: SecretReferencePath.make("op://Vault/Claude/ext-ref"),
                },
                envVarName: "ANTHROPIC_API_KEY",
              },
            },
          ],
          warmUp: {
            sharedPrompt: WarmUpPrompt.make("existing destination prompt"),
          },
        });

        const encrypted = yield* encryptTestPayload(payload);
        const drivers = makeTestDrivers().map((entry) =>
          entry.driver.driverKind === DRIVER_OPENCODE ? { ...entry, installed: false } : entry,
        );

        const review = yield* reviewService.inspectArchive({
          sessionId: SESSION_A,
          secretInput: {
            archiveBytesBase64: encrypted.archiveBytesBase64,
            password: TEST_PASSWORD,
          },
          destination: makeBaseDestination({
            drivers,
            instances: [],
            instanceRevisions: {},
          }),
        });

        expect(decodeReviewStrict(review)).toEqual(review);

        const byId = new Map(review.entries.map((entry) => [entry.archiveLocalId, entry]));

        const unknownEntry = byId.get(PortabilityArchiveLocalId.make("unknown-driver"))!;
        expect(unknownEntry.compatibility).toBe("uninstalled_driver");
        expect(unknownEntry.disposition).toBe("uninstalled_driver");
        expect(unknownEntry.allowedResolutions).toEqual(["skip"]);
        expect(unknownEntry.defaultResolution).toBe("skip");
        expect(unknownEntry.fallbackAlternatives.some((f) => f.kind === "install_driver")).toBe(
          true,
        );

        const uninstalledOpenCode = byId.get(
          PortabilityArchiveLocalId.make("uninstalled-opencode"),
        )!;
        expect(uninstalledOpenCode.compatibility).toBe("uninstalled_driver");
        expect(uninstalledOpenCode.disposition).toBe("uninstalled_driver");
        expect(uninstalledOpenCode.allowedResolutions).toEqual(["skip"]);
        expect(uninstalledOpenCode.endpointReviewItems).toHaveLength(1);
        expect(uninstalledOpenCode.endpointReviewItems[0]).toMatchObject({
          endpointOrigin: "http://127.0.0.1:4096",
          kind: "local_service",
          requiresExplicitApproval: true,
          approved: false,
        });

        const modelsEntry = byId.get(PortabilityArchiveLocalId.make("unavailable-models-codex"))!;
        expect(modelsEntry.compatibility).toBe("unsupported_models");
        expect(modelsEntry.disposition).toBe("single_owner_handoff");
        expect(modelsEntry.unavailableModels).toEqual(["gpt-removed-model", "gpt-custom-missing"]);
        expect(modelsEntry.hasWarmUpPreference).toBe(true);

        const routerVaultEntry = byId.get(
          PortabilityArchiveLocalId.make("claude-router-and-vault"),
        )!;
        expect(routerVaultEntry.compatibility).toBe("compatible_with_setup");
        expect(routerVaultEntry.endpointReviewItems).toHaveLength(1);
        expect(routerVaultEntry.endpointReviewItems[0]).toMatchObject({
          endpointOrigin: "https://router.example.invalid",
          kind: "router",
          requiresExplicitApproval: true,
          approved: false,
        });
        expect(routerVaultEntry.vaultReviewItems).toEqual([
          {
            secretProvider: SecretProviderId.make("onepassword"),
            referencePath: SecretReferencePath.make("op://Vault/Claude/key"),
            targetField: "apiKey",
            availableOnDestination: true,
            requiresExplicitBinding: true,
            approved: false,
          },
          {
            secretProvider: SecretProviderId.make("aws-secrets"),
            referencePath: SecretReferencePath.make("arn:aws:secretsmanager:us-east-1:key"),
            targetField: "backupKey",
            availableOnDestination: false,
            requiresExplicitBinding: true,
            approved: false,
          },
        ]);

        const linkedEntry = byId.get(PortabilityArchiveLocalId.make("linked-hint-only"))!;
        expect(linkedEntry.compatibility).toBe("linked_hint_only");
        expect(linkedEntry.defaultResolution).toBe("skip");
        expect(linkedEntry.linkedAccountHint).toEqual({
          hostEnvironmentId: ENV_SOURCE,
          hostLabel: "Desktop Host",
          accountHint: "team-host@example.invalid",
          suggestedModes: ["host"],
        });
        expect(linkedEntry.endpointReviewItems[0]).toMatchObject({
          endpointOrigin: "https://proxy.example.invalid",
          kind: "external_server",
          requiresExplicitApproval: true,
          approved: false,
        });
        expect(linkedEntry.fallbackAlternatives.some((f) => f.kind === "link_account")).toBe(true);

        const extRefEntry = byId.get(PortabilityArchiveLocalId.make("external-ref-credential"))!;
        expect(extRefEntry.hasCredential).toBe(false);
        expect(extRefEntry.vaultReviewItems).toEqual([
          {
            secretProvider: SecretProviderId.make("onepassword"),
            referencePath: SecretReferencePath.make("op://Vault/Claude/ext-ref"),
            targetField: "env:ANTHROPIC_API_KEY",
            availableOnDestination: true,
            requiresExplicitBinding: true,
            approved: false,
          },
        ]);

        expect(review.warmUp).toEqual({
          hasSharedPrompt: true,
          sharedPromptDiffersFromDestination: false,
          entryCount: 1,
          replaceSharedPromptDefault: false,
          enableAutomationDefault: false,
        });
      }).pipe(Effect.provide(baseTestLayer)),
  );

  it.effect(
    "detects display name collision, verified identity match, verified identity mismatch, and active/shared targets",
    () =>
      Effect.gen(function* () {
        const reviewService = yield* PortabilityReviewService;

        const payload = decodePayloadSync({
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("name-collision"),
              driver: DRIVER_CLAUDE,
              settings: { displayName: "Shared Name", enabled: true },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("identity-match"),
              driver: DRIVER_CODEX,
              sourceInstanceIdHint: ProviderInstanceId.make("codex-match"),
              settings: { displayName: "Codex Match", enabled: true },
              identityHint: { accountEmail: "MATCH@example.invalid", subject: "sub-match" },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("identity-mismatch"),
              driver: DRIVER_CODEX,
              sourceInstanceIdHint: ProviderInstanceId.make("codex-mismatch"),
              settings: { displayName: "Codex Mismatch", enabled: true },
              identityHint: { accountEmail: "alice@example.invalid", subject: "sub-alice" },
            },
            {
              archiveLocalId: PortabilityArchiveLocalId.make("active-shared"),
              driver: DRIVER_CODEX,
              sourceInstanceIdHint: ProviderInstanceId.make("codex-active"),
              settings: { displayName: "Codex Active", enabled: true },
              identityHint: { accountEmail: "active@example.invalid", subject: "sub-active" },
            },
          ],
        });

        const encrypted = yield* encryptTestPayload(payload);
        const destination = makeBaseDestination({
          instanceRevisions: {
            "claude-existing": 1,
            "codex-match": 2,
            "codex-mismatch": 3,
            "codex-active": 4,
          },
          instances: [
            {
              instanceId: ProviderInstanceId.make("claude-existing"),
              driver: DRIVER_CLAUDE,
              displayName: "shared name",
            },
            {
              instanceId: ProviderInstanceId.make("codex-match"),
              driver: DRIVER_CODEX,
              displayName: "Codex Match",
              identityHint: { accountEmail: "match@example.invalid", subject: "sub-match" },
            },
            {
              instanceId: ProviderInstanceId.make("codex-mismatch"),
              driver: DRIVER_CODEX,
              displayName: "Codex Mismatch",
              identityHint: { accountEmail: "bob@example.invalid", subject: "sub-bob" },
            },
            {
              instanceId: ProviderInstanceId.make("codex-active"),
              driver: DRIVER_CODEX,
              displayName: "Codex Active",
              identityHint: { accountEmail: "active@example.invalid", subject: "sub-active" },
              hasActiveSessions: true,
              hasLinkedGrants: true,
            },
          ],
        });

        const review = yield* reviewService.inspectArchive({
          sessionId: SESSION_A,
          secretInput: {
            archiveBytesBase64: encrypted.archiveBytesBase64,
            password: TEST_PASSWORD,
          },
          destination,
        });

        expect(decodeReviewStrict(review)).toEqual(review);
        const byId = new Map(review.entries.map((entry) => [entry.archiveLocalId, entry]));

        const nameCollision = byId.get(PortabilityArchiveLocalId.make("name-collision"))!;
        expect(nameCollision.conflictStatus).toBe("display_name_collision");
        expect(nameCollision.defaultResolution).toBe("skip");
        expect(nameCollision.allowedResolutions).toEqual(["skip", "import_as_new", "replace"]);
        expect(nameCollision.suggestedTargetInstanceId).toBe(
          ProviderInstanceId.make("claude-existing"),
        );
        expect(nameCollision.suggestedDisplayName).toBe("Shared Name (Imported)");

        const identityMatch = byId.get(PortabilityArchiveLocalId.make("identity-match"))!;
        expect(identityMatch.conflictStatus).toBe("verified_identity_match");
        expect(identityMatch.defaultResolution).toBe("skip");
        expect(identityMatch.allowedResolutions).toEqual(["skip", "import_as_new", "replace"]);
        expect(identityMatch.suggestedTargetInstanceId).toBe(
          ProviderInstanceId.make("codex-match"),
        );

        const identityMismatch = byId.get(PortabilityArchiveLocalId.make("identity-mismatch"))!;
        expect(identityMismatch.conflictStatus).toBe("verified_identity_mismatch");
        expect(identityMismatch.compatibility).toBe("incompatible_identity");
        expect(identityMismatch.defaultResolution).toBe("skip");
        expect(identityMismatch.allowedResolutions).toEqual(["skip", "import_as_new"]);
        expect(identityMismatch.allowedResolutions).not.toContain("replace");

        const activeShared = byId.get(PortabilityArchiveLocalId.make("active-shared"))!;
        expect(activeShared.conflictStatus).toBe("target_active_or_shared");
        expect(activeShared.defaultResolution).toBe("skip");
        expect(activeShared.allowedResolutions).toEqual(["skip", "import_as_new"]);
        expect(activeShared.allowedResolutions).not.toContain("replace");

        // Single-instance driver blocks import_as_new on conflict
        const singleInstanceDest = makeBaseDestination({
          drivers: makeTestDrivers().map((d) =>
            d.driver.driverKind === DRIVER_CODEX ? { ...d, supportsMultipleInstances: false } : d,
          ),
          instanceRevisions: { "codex-active": 4 },
          instances: [
            {
              instanceId: ProviderInstanceId.make("codex-active"),
              driver: DRIVER_CODEX,
              displayName: "Codex Active",
              identityHint: { accountEmail: "active@example.invalid", subject: "sub-active" },
              hasActiveSessions: true,
            },
          ],
        });
        const singleInstanceReview = yield* reviewService.inspectArchive({
          sessionId: SESSION_A,
          secretInput: {
            archiveBytesBase64: encrypted.archiveBytesBase64,
            password: TEST_PASSWORD,
          },
          destination: singleInstanceDest,
        });
        expect(decodeReviewStrict(singleInstanceReview)).toEqual(singleInstanceReview);
        const singleActiveEntry = singleInstanceReview.entries.find(
          (e) => e.archiveLocalId === PortabilityArchiveLocalId.make("active-shared"),
        )!;
        expect(singleActiveEntry.allowedResolutions).toEqual(["skip"]);
      }).pipe(Effect.provide(baseTestLayer)),
  );

  it.effect(
    "enforces session binding, digest/revision freshness, single-use payload consumption, and cancellation",
    () =>
      Effect.gen(function* () {
        const reviewService = yield* PortabilityReviewService;
        const payload = decodePayloadSync({
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("entry-1"),
              driver: DRIVER_CODEX,
              authMethodId: "apiKey",
              settings: { displayName: "Codex Imported", enabled: true },
              credential: {
                kind: "reusable_secret",
                fields: { OPENAI_API_KEY: "sk-synthetic-fresh-123" },
              },
            },
          ],
        });
        const encrypted = yield* encryptTestPayload(payload);
        const destination = makeBaseDestination();

        // Wrong session cannot read, assert, consume, or cancel
        const review1 = yield* reviewService.inspectArchive({
          sessionId: SESSION_A,
          secretInput: {
            archiveBytesBase64: encrypted.archiveBytesBase64,
            password: TEST_PASSWORD,
          },
          destination,
        });

        expectPortabilityFailure(
          yield* Effect.exit(reviewService.getReview(review1.reviewId, SESSION_B)),
          "unauthorized",
        );
        expectPortabilityFailure(
          yield* Effect.exit(
            reviewService.assertFreshReview(
              review1.reviewId,
              SESSION_B,
              review1.binding,
              destination,
            ),
          ),
          "unauthorized",
        );
        expectPortabilityFailure(
          yield* Effect.exit(reviewService.cancelReview(review1.reviewId, SESSION_B)),
          "unauthorized",
        );

        // Freshness check succeeds, then consume succeeds ONCE, then double-consume fails
        const checked = yield* reviewService.assertFreshReview(
          review1.reviewId,
          SESSION_A,
          review1.binding,
          destination,
        );
        expect(decodeReviewStrict(checked)).toEqual(review1);

        const consumed = yield* reviewService.consumeReviewPayload(
          review1.reviewId,
          SESSION_A,
          review1.binding,
          destination,
        );
        expect(consumed.entries[0]?.credential).toEqual({
          kind: "reusable_secret",
          fields: { OPENAI_API_KEY: "sk-synthetic-fresh-123" },
        });
        expect(yield* reviewService.activeCount).toBe(0);

        const afterConsume = yield* reviewService.getReview(review1.reviewId, SESSION_A);
        expect(decodeReviewStrict(afterConsume)).toEqual(afterConsume);
        expect(afterConsume.status).toBe("committed");

        expectPortabilityFailure(
          yield* Effect.exit(
            reviewService.consumeReviewPayload(
              review1.reviewId,
              SESSION_A,
              review1.binding,
              destination,
            ),
          ),
          "stale_review",
        );

        // Changed archiveDigest -> marks stale & wipes payload
        const reviewDigest = yield* reviewService.inspectArchive({
          sessionId: SESSION_A,
          secretInput: {
            archiveBytesBase64: encrypted.archiveBytesBase64,
            password: TEST_PASSWORD,
          },
          destination,
        });
        expectPortabilityFailure(
          yield* Effect.exit(
            reviewService.assertFreshReview(
              reviewDigest.reviewId,
              SESSION_A,
              { ...reviewDigest.binding, archiveDigest: ArchiveDigest.make("0".repeat(64)) },
              destination,
            ),
          ),
          "stale_review",
        );
        expect((yield* reviewService.getReview(reviewDigest.reviewId, SESSION_A)).status).toBe(
          "stale",
        );

        // Changed target instance revision -> marks stale
        const reviewInstanceRev = yield* reviewService.inspectArchive({
          sessionId: SESSION_A,
          secretInput: {
            archiveBytesBase64: encrypted.archiveBytesBase64,
            password: TEST_PASSWORD,
          },
          destination,
        });
        expectPortabilityFailure(
          yield* Effect.exit(
            reviewService.assertFreshReview(
              reviewInstanceRev.reviewId,
              SESSION_A,
              reviewInstanceRev.binding,
              {
                ...destination,
                instanceRevisions: { "codex-main": 4 },
              },
            ),
          ),
          "stale_review",
        );
        expect((yield* reviewService.getReview(reviewInstanceRev.reviewId, SESSION_A)).status).toBe(
          "stale",
        );

        // Changed destinationSettingsRevision -> marks stale
        const reviewSettingsRev = yield* reviewService.inspectArchive({
          sessionId: SESSION_A,
          secretInput: {
            archiveBytesBase64: encrypted.archiveBytesBase64,
            password: TEST_PASSWORD,
          },
          destination,
        });
        expectPortabilityFailure(
          yield* Effect.exit(
            reviewService.assertFreshReview(
              reviewSettingsRev.reviewId,
              SESSION_A,
              reviewSettingsRev.binding,
              {
                ...destination,
                destinationSettingsRevision: 11,
              },
            ),
          ),
          "stale_review",
        );

        // Changed destinationEnvironmentId -> marks stale
        const reviewEnv = yield* reviewService.inspectArchive({
          sessionId: SESSION_A,
          secretInput: {
            archiveBytesBase64: encrypted.archiveBytesBase64,
            password: TEST_PASSWORD,
          },
          destination,
        });
        expectPortabilityFailure(
          yield* Effect.exit(
            reviewService.consumeReviewPayload(reviewEnv.reviewId, SESSION_A, reviewEnv.binding, {
              ...destination,
              destinationEnvironmentId: ENV_OTHER,
            }),
          ),
          "stale_review",
        );

        // Cancellation wipes payload and rejects subsequent operations
        const reviewCancel = yield* reviewService.inspectArchive({
          sessionId: SESSION_A,
          secretInput: {
            archiveBytesBase64: encrypted.archiveBytesBase64,
            password: TEST_PASSWORD,
          },
          destination,
        });
        const cancelled = yield* reviewService.cancelReview(reviewCancel.reviewId, SESSION_A);
        expect(decodeReviewStrict(cancelled)).toEqual(cancelled);
        expect(cancelled.status).toBe("cancelled");
        expect(yield* reviewService.activeCount).toBe(0);

        expectPortabilityFailure(
          yield* Effect.exit(
            reviewService.assertFreshReview(
              reviewCancel.reviewId,
              SESSION_A,
              reviewCancel.binding,
              destination,
            ),
          ),
          "review_cancelled",
        );
        expectPortabilityFailure(
          yield* Effect.exit(
            reviewService.getReview(PortabilityReviewId.make("rev-missing"), SESSION_A),
          ),
          "stale_review",
        );
      }).pipe(Effect.provide(baseTestLayer)),
  );

  it.effect(
    "expires active reviews via TestClock, enforces maxActiveReviews cap, and wipes on scope finalizer",
    () =>
      Effect.gen(function* () {
        const customLayer = Layer.effect(
          PortabilityReviewService,
          makePortabilityReviewService({
            ttl: Duration.seconds(30),
            maxActiveReviews: 2,
          }),
        ).pipe(Layer.provideMerge(Layer.mergeAll(archiveCodecLayer, NodeCrypto.layerSecureRandom)));

        const serviceScope = yield* Scope.make();
        const context = yield* Layer.buildWithScope(customLayer, serviceScope);

        const payload = decodePayloadSync({
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("e-ttl"),
              driver: DRIVER_CODEX,
              authMethodId: "apiKey",
              settings: { displayName: "TTL Entry", enabled: true },
              credential: {
                kind: "reusable_secret",
                fields: { OPENAI_API_KEY: "sk-synthetic-ttl-key" },
              },
            },
          ],
        });

        const encrypted = yield* encryptTestPayload(payload).pipe(Effect.provide(context));
        const destination = makeBaseDestination();

        const runWithService = <A, E>(
          effect: Effect.Effect<A, E, PortabilityReviewService>,
        ): Effect.Effect<A, E> => effect.pipe(Effect.provide(context));

        const r1 = yield* runWithService(
          Effect.flatMap(PortabilityReviewService, (svc) =>
            svc.inspectArchive({
              sessionId: SESSION_A,
              secretInput: {
                archiveBytesBase64: encrypted.archiveBytesBase64,
                password: TEST_PASSWORD,
              },
              destination,
            }),
          ),
        );
        const r2 = yield* runWithService(
          Effect.flatMap(PortabilityReviewService, (svc) =>
            svc.inspectArchive({
              sessionId: SESSION_A,
              secretInput: {
                archiveBytesBase64: encrypted.archiveBytesBase64,
                password: TEST_PASSWORD,
              },
              destination,
            }),
          ),
        );

        expect(
          yield* runWithService(Effect.flatMap(PortabilityReviewService, (s) => s.activeCount)),
        ).toBe(2);

        // Third active review exceeds maxActiveReviews=2
        const capExit = yield* Effect.exit(
          runWithService(
            Effect.flatMap(PortabilityReviewService, (svc) =>
              svc.inspectArchive({
                sessionId: SESSION_A,
                secretInput: {
                  archiveBytesBase64: encrypted.archiveBytesBase64,
                  password: TEST_PASSWORD,
                },
                destination,
              }),
            ),
          ),
        );
        expectPortabilityFailure(capExit, "limit_exceeded");

        // Advance TestClock past 30s TTL (no real sleeps)
        yield* TestClock.adjust(Duration.seconds(31));

        expect(
          yield* runWithService(Effect.flatMap(PortabilityReviewService, (s) => s.activeCount)),
        ).toBe(0);

        expectPortabilityFailure(
          yield* Effect.exit(
            runWithService(
              Effect.flatMap(PortabilityReviewService, (svc) =>
                svc.assertFreshReview(r1.reviewId, SESSION_A, r1.binding, destination),
              ),
            ),
          ),
          "review_expired",
        );

        const expiredGet = yield* runWithService(
          Effect.flatMap(PortabilityReviewService, (svc) => svc.getReview(r2.reviewId, SESSION_A)),
        );
        expect(decodeReviewStrict(expiredGet)).toEqual(expiredGet);
        expect(expiredGet.status).toBe("expired");

        // After expiry, capacity is freed for a new inspection
        const r3 = yield* runWithService(
          Effect.flatMap(PortabilityReviewService, (svc) =>
            svc.inspectArchive({
              sessionId: SESSION_A,
              secretInput: {
                archiveBytesBase64: encrypted.archiveBytesBase64,
                password: TEST_PASSWORD,
              },
              destination,
            }),
          ),
        );
        expect(r3.status).toBe("active");
        expect(
          yield* runWithService(Effect.flatMap(PortabilityReviewService, (s) => s.activeCount)),
        ).toBe(1);

        // Closing service scope invokes finalizer and wipes active reviews
        yield* Scope.close(serviceScope, Exit.void);
        expect(
          yield* runWithService(Effect.flatMap(PortabilityReviewService, (s) => s.activeCount)),
        ).toBe(0);
      }),
  );
});
