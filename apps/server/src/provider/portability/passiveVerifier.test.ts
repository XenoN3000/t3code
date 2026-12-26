import { assert, describe, it, vi } from "@effect/vitest";
import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import {
  PortabilityArchiveLocalId,
  PortabilityEntryOutcome,
  PortabilityError,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import type {
  PortabilityDriverDescriptor,
  ProviderPortabilityValidationResult,
} from "@t3tools/provider-core/server/portability";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as TestClock from "effect/testing/TestClock";

import {
  PortabilityPassiveVerifier,
  layer as passiveVerifierLayer,
  makePortabilityPassiveVerifier,
  verifyRestoredAccount,
} from "./passiveVerifier.ts";

const DRIVER_KIND = ProviderDriverKind.make("custom-api");
const CODEX_KIND = ProviderDriverKind.make("codex");
const INSTANCE_TARGET = ProviderInstanceId.make("instance-target");
const INSTANCE_SIBLING = ProviderInstanceId.make("instance-sibling-working");
const LOCAL_ID = PortabilityArchiveLocalId.make("entry-1");
const API_KEY_ENV = ProviderInstanceEnvironmentVariableName.make("CUSTOM_API_KEY");

const decodeOutcomeStrict = decodePortabilityPublicStrict(PortabilityEntryOutcome);

function assertStrictOutcome(outcome: PortabilityEntryOutcome): PortabilityEntryOutcome {
  const decoded = decodeOutcomeStrict(outcome);
  assert.deepStrictEqual(decoded, outcome);
  return decoded;
}

function makeTestDriver(options?: {
  readonly validatePassive?: (input: {
    readonly instanceId: ProviderInstanceId;
    readonly driverKind: ProviderDriverKind;
    readonly methodId: string;
    readonly config: Record<string, unknown>;
  }) => Effect.Effect<ProviderPortabilityValidationResult, PortabilityError>;
  readonly onApplyCredential?: () => void;
  readonly onReadCredential?: () => void;
  readonly onPrepareTransfer?: () => void;
  readonly onLocalHostAuth?: () => void;
  readonly omitValidateHook?: boolean;
}): PortabilityDriverDescriptor<Record<string, unknown>> {
  return {
    driverKind: DRIVER_KIND,
    metadata: { displayName: "Custom API" },
    portability: {
      disposition: "independent_reusable",
      methods: [
        {
          methodId: "api-key",
          label: "API Key",
          credentialOwner: "t3",
          credentialExportable: true,
          disposition: "independent_reusable",
          ...(options?.omitValidateHook
            ? {}
            : {
                validatePassive:
                  options?.validatePassive ?? (() => Effect.succeed({ status: "valid" as const })),
              }),
          readEligibleCredential: () =>
            Effect.sync(() => {
              options?.onReadCredential?.();
              return null;
            }),
          applyRestoredCredential: () =>
            Effect.sync(() => {
              options?.onApplyCredential?.();
              return {};
            }),
        },
        {
          methodId: "cli-login",
          label: "CLI Login",
          credentialOwner: "provider",
          credentialExportable: false,
          disposition: "external_sign_in_required",
          ...(options?.omitValidateHook
            ? {}
            : {
                validatePassive:
                  options?.validatePassive ??
                  (() =>
                    Effect.succeed({
                      status: "unverified" as const,
                      reasons: [
                        {
                          code: "provider_external_login",
                          message: "Managed externally by provider CLI.",
                          severity: "info",
                        },
                      ],
                    })),
              }),
          prepareSingleOwnerTransfer: (input) =>
            Effect.sync(() => {
              options?.onPrepareTransfer?.();
              return {
                impactKind: "source_unchanged_fresh_signin",
                summary: "Fresh sign-in.",
                sourceInstanceId: input.sourceInstanceId,
                sourceEnvironmentId: input.sourceEnvironmentId,
                requiresSourceReauthAfterTransfer: false,
              };
            }),
          executeLocalHostAuth: () =>
            Effect.sync(() => {
              options?.onLocalHostAuth?.();
              return { accepted: false };
            }),
        },
      ],
    },
  };
}

describe("PortabilityPassiveVerifier", () => {
  it.effect("maps valid passive check to verified imported and replaced outcomes", () =>
    Effect.gen(function* () {
      const verifier = yield* PortabilityPassiveVerifier;
      let applyCalls = 0;
      let readCalls = 0;
      const driver = makeTestDriver({
        onApplyCredential: () => {
          applyCalls += 1;
        },
        onReadCredential: () => {
          readCalls += 1;
        },
      });

      const imported = assertStrictOutcome(
        yield* verifier.verifyRestoredAccount({
          archiveLocalId: LOCAL_ID,
          driver,
          instanceId: INSTANCE_TARGET,
          resolution: "import_as_new",
          methodId: "api-key",
          displayName: "Primary Key",
          config: { baseUrl: "https://api.example.com" },
        }),
      );
      assert.strictEqual(imported.status, "imported");
      assert.strictEqual(imported.verificationStatus, "verified");
      assert.strictEqual(imported.recoveryState, "complete");
      assert.strictEqual(imported.committedInstanceId, INSTANCE_TARGET);
      assert.strictEqual(imported.displayName, "Primary Key");
      assert.isUndefined(imported.error);

      const replaced = assertStrictOutcome(
        yield* verifier.verifyRestoredAccount({
          archiveLocalId: LOCAL_ID,
          driver,
          instanceId: INSTANCE_TARGET,
          resolution: "replace",
          methodId: "api-key",
          config: {},
        }),
      );
      assert.strictEqual(replaced.status, "replaced");
      assert.strictEqual(replaced.verificationStatus, "verified");
      assert.strictEqual(replaced.recoveryState, "complete");
      assert.strictEqual(applyCalls, 0);
      assert.strictEqual(readCalls, 0);
    }).pipe(Effect.provide(passiveVerifierLayer)),
  );

  it.effect("maps expired credentials to expired outcome with sign_in and link_account", () =>
    Effect.gen(function* () {
      const driver = makeTestDriver({
        validatePassive: () =>
          Effect.succeed({
            status: "expired",
            reasons: [
              {
                code: "credential_expired",
                message: "Access token expired at 2026-01-01T00:00:00Z.",
                severity: "warning",
              },
            ],
          }),
      });

      const outcome = assertStrictOutcome(
        yield* verifyRestoredAccount({
          archiveLocalId: LOCAL_ID,
          driver,
          instanceId: INSTANCE_TARGET,
          resolution: "import_as_new",
          methodId: "api-key",
          config: {},
        }),
      );

      assert.strictEqual(outcome.status, "expired");
      assert.strictEqual(outcome.verificationStatus, "expired");
      assert.strictEqual(outcome.recoveryState, "requires_user_action");
      const fallbackKinds = outcome.fallbackAlternatives.map((item) => item.kind);
      assert.include(fallbackKinds, "sign_in");
      assert.include(fallbackKinds, "link_account");
    }),
  );

  it.effect(
    "maps missing credentials to unverified with applicable remediation and ignores ambient process.env",
    () =>
      Effect.gen(function* () {
        vi.stubEnv(API_KEY_ENV, "ambient-env-token-must-be-ignored");
        try {
          const driver = makeTestDriver({
            validatePassive: () => Effect.succeed({ status: "missing" }),
          });

          const missingWithRef = assertStrictOutcome(
            yield* verifyRestoredAccount({
              archiveLocalId: LOCAL_ID,
              driver,
              instanceId: INSTANCE_TARGET,
              resolution: "import_as_new",
              methodId: "api-key",
              config: {},
              environment: [],
              hasExternalSecretReference: true,
            }),
          );
          assert.strictEqual(missingWithRef.status, "unverified");
          assert.strictEqual(missingWithRef.verificationStatus, "unverified");
          assert.strictEqual(missingWithRef.recoveryState, "requires_user_action");
          assert.include(
            missingWithRef.fallbackAlternatives.map((item) => item.kind),
            "sign_in",
          );
          assert.include(
            missingWithRef.fallbackAlternatives.map((item) => item.kind),
            "bind_secret_reference",
          );

          const uninstalled = assertStrictOutcome(
            yield* verifyRestoredAccount({
              archiveLocalId: LOCAL_ID,
              driver,
              instanceId: INSTANCE_TARGET,
              resolution: "import_as_new",
              methodId: "api-key",
              config: {},
              driverInstalled: false,
            }),
          );
          assert.strictEqual(uninstalled.status, "unverified");
          assert.strictEqual(uninstalled.verificationStatus, "unverified");
          assert.include(
            uninstalled.fallbackAlternatives.map((item) => item.kind),
            "install_driver",
          );
          assert.include(
            uninstalled.fallbackAlternatives.map((item) => item.kind),
            "sign_in",
          );

          const missingDisabled = assertStrictOutcome(
            yield* verifyRestoredAccount({
              archiveLocalId: LOCAL_ID,
              driver,
              instanceId: INSTANCE_TARGET,
              resolution: "import_as_new",
              methodId: "api-key",
              config: {},
              allowDisabledConfigOnly: true,
            }),
          );
          assert.strictEqual(missingDisabled.status, "disabled_config_only");
          assert.strictEqual(missingDisabled.verificationStatus, "unverified");
        } finally {
          vi.unstubAllEnvs();
        }
      }),
  );

  it.effect(
    "maps offline, unreachable, timeout (via TestClock), and thrown error to unverified with retry/sign_in/link_account",
    () =>
      Effect.gen(function* () {
        const offlineErrorDriver = makeTestDriver({
          validatePassive: () =>
            Effect.fail(
              new PortabilityError({
                reason: "host_offline",
                message: "Verification endpoint is unreachable.",
                retryable: true,
              }),
            ),
        });
        const offlineOutcome = assertStrictOutcome(
          yield* verifyRestoredAccount({
            archiveLocalId: LOCAL_ID,
            driver: offlineErrorDriver,
            instanceId: INSTANCE_TARGET,
            resolution: "import_as_new",
            methodId: "api-key",
            config: {},
          }),
        );
        assert.strictEqual(offlineOutcome.status, "unverified");
        assert.strictEqual(offlineOutcome.verificationStatus, "unverified");
        assert.isTrue(offlineOutcome.error?.retryable);
        assert.include(
          offlineOutcome.fallbackAlternatives.map((item) => item.kind),
          "retry",
        );
        assert.include(
          offlineOutcome.fallbackAlternatives.map((item) => item.kind),
          "sign_in",
        );
        assert.include(
          offlineOutcome.fallbackAlternatives.map((item) => item.kind),
          "link_account",
        );

        const slowDriver = makeTestDriver({
          validatePassive: () =>
            Effect.sleep(Duration.seconds(10)).pipe(Effect.as({ status: "valid" as const })),
        });
        const verifier = makePortabilityPassiveVerifier({
          defaultTimeout: Duration.seconds(2),
        });
        const pendingFiber = yield* verifier
          .verifyRestoredAccount({
            archiveLocalId: LOCAL_ID,
            driver: slowDriver,
            instanceId: INSTANCE_TARGET,
            resolution: "import_as_new",
            methodId: "api-key",
            config: {},
          })
          .pipe(Effect.forkChild);

        yield* TestClock.adjust(Duration.seconds(3));
        const timeoutOutcome = assertStrictOutcome(yield* Fiber.join(pendingFiber));
        assert.strictEqual(timeoutOutcome.status, "unverified");
        assert.strictEqual(timeoutOutcome.verificationStatus, "unverified");
        assert.strictEqual(timeoutOutcome.error?.code, "passive_validation_timeout");
        assert.isTrue(timeoutOutcome.error?.retryable);
        assert.include(
          timeoutOutcome.fallbackAlternatives.map((item) => item.kind),
          "retry",
        );
        assert.include(
          timeoutOutcome.fallbackAlternatives.map((item) => item.kind),
          "sign_in",
        );
        assert.include(
          timeoutOutcome.fallbackAlternatives.map((item) => item.kind),
          "link_account",
        );

        const throwingDriver = makeTestDriver({
          validatePassive: () => {
            throw new Error("ECONNREFUSED reaching local socket");
          },
        });
        const thrownOutcome = assertStrictOutcome(
          yield* verifyRestoredAccount({
            archiveLocalId: LOCAL_ID,
            driver: throwingDriver,
            instanceId: INSTANCE_TARGET,
            resolution: "import_as_new",
            methodId: "api-key",
            config: {},
          }),
        );
        assert.strictEqual(thrownOutcome.status, "unverified");
        assert.strictEqual(thrownOutcome.verificationStatus, "unverified");
        assert.include(
          thrownOutcome.fallbackAlternatives.map((item) => item.kind),
          "retry",
        );
        assert.include(
          thrownOutcome.fallbackAlternatives.map((item) => item.kind),
          "sign_in",
        );
        assert.include(
          thrownOutcome.fallbackAlternatives.map((item) => item.kind),
          "link_account",
        );
      }),
  );

  it.effect(
    "keeps unverified accounts and drivers without validatePassive hook strictly unverified",
    () =>
      Effect.gen(function* () {
        const externalDriver = makeTestDriver();
        const cliOutcome = assertStrictOutcome(
          yield* verifyRestoredAccount({
            archiveLocalId: LOCAL_ID,
            driver: externalDriver,
            instanceId: INSTANCE_TARGET,
            resolution: "import_as_new",
            methodId: "cli-login",
            config: {},
          }),
        );
        assert.strictEqual(cliOutcome.status, "unverified");
        assert.strictEqual(cliOutcome.verificationStatus, "unverified");
        assert.notStrictEqual(cliOutcome.status, "imported");
        assert.notStrictEqual(cliOutcome.verificationStatus, "verified");

        const hooklessDriver: PortabilityDriverDescriptor<Record<string, unknown>> = {
          driverKind: ProviderDriverKind.make("hookless"),
          metadata: { displayName: "Hookless Driver" },
        };
        const hooklessOutcome = assertStrictOutcome(
          yield* verifyRestoredAccount({
            archiveLocalId: LOCAL_ID,
            driver: hooklessDriver,
            instanceId: INSTANCE_TARGET,
            resolution: "import_as_new",
            config: {},
          }),
        );
        assert.strictEqual(hooklessOutcome.status, "unverified");
        assert.strictEqual(hooklessOutcome.verificationStatus, "unverified");
        assert.include(
          hooklessOutcome.fallbackAlternatives.map((item) => item.kind),
          "sign_in",
        );
      }),
  );

  it.effect("maps invalid validation result to failed with redacted error", () =>
    Effect.gen(function* () {
      const driver = makeTestDriver({
        validatePassive: () =>
          Effect.succeed({
            status: "invalid",
            reasons: [
              {
                code: "policy_restricted",
                message: "Managed mode prohibits explicit API key overrides.",
                severity: "blocking",
              },
            ],
          }),
      });

      const outcome = assertStrictOutcome(
        yield* verifyRestoredAccount({
          archiveLocalId: LOCAL_ID,
          driver,
          instanceId: INSTANCE_TARGET,
          resolution: "replace",
          methodId: "api-key",
          config: { setupMode: "managed" },
          priorCredentialPreserved: true,
        }),
      );

      assert.strictEqual(outcome.status, "failed");
      assert.strictEqual(outcome.verificationStatus, "unverified");
      assert.strictEqual(outcome.recoveryState, "rolled_back_to_prior");
      assert.strictEqual(outcome.error?.code, "passive_validation_invalid");
      assert.isFalse(outcome.error?.retryable);
    }),
  );

  it.effect(
    "supports allowDisabledConfigOnly without overwriting credentials or falling back to a working sibling account",
    () =>
      Effect.gen(function* () {
        let applyCalls = 0;
        const validatedInstances: Array<ProviderInstanceId> = [];
        const workingSiblingEnv = [
          { name: API_KEY_ENV, value: "sibling-valid-secret-key", sensitive: true },
        ];
        const targetEnv = [
          { name: API_KEY_ENV, value: "target-existing-working-key", sensitive: true },
        ];

        const driver = makeTestDriver({
          onApplyCredential: () => {
            applyCalls += 1;
          },
          validatePassive: (input) =>
            Effect.sync(() => {
              validatedInstances.push(input.instanceId);
              if (input.instanceId === INSTANCE_SIBLING) {
                return { status: "valid" as const };
              }
              return { status: "unverified" as const };
            }),
        });

        // Verify sibling works independently while target never falls back to sibling.
        const siblingOutcome = assertStrictOutcome(
          yield* verifyRestoredAccount({
            archiveLocalId: LOCAL_ID,
            driver,
            instanceId: INSTANCE_SIBLING,
            resolution: "import_as_new",
            methodId: "api-key",
            config: {},
            environment: workingSiblingEnv,
          }),
        );
        assert.strictEqual(siblingOutcome.status, "imported");
        assert.strictEqual(siblingOutcome.verificationStatus, "verified");

        const targetDisabledOutcome = assertStrictOutcome(
          yield* verifyRestoredAccount({
            archiveLocalId: LOCAL_ID,
            driver,
            instanceId: INSTANCE_TARGET,
            resolution: "replace",
            methodId: "cli-login",
            config: { workspaceProfile: "default" },
            environment: targetEnv,
            allowDisabledConfigOnly: true,
            isExternalAccount: true,
            priorCredentialPreserved: true,
          }),
        );

        assert.strictEqual(targetDisabledOutcome.status, "disabled_config_only");
        assert.strictEqual(targetDisabledOutcome.verificationStatus, "unverified");
        assert.strictEqual(targetDisabledOutcome.committedInstanceId, INSTANCE_TARGET);
        assert.strictEqual(applyCalls, 0);
        assert.deepStrictEqual(validatedInstances, [INSTANCE_SIBLING, INSTANCE_TARGET]);
        // Target's existing credential environment slice was never mutated or overwritten.
        assert.strictEqual(targetEnv[0]?.value, "target-existing-working-key");

        // Even a hookless driver with allowDisabledConfigOnly returns disabled_config_only cleanly.
        const hooklessDriver: PortabilityDriverDescriptor<Record<string, unknown>> = {
          driverKind: CODEX_KIND,
          metadata: { displayName: "Codex" },
        };
        const hooklessDisabled = assertStrictOutcome(
          yield* verifyRestoredAccount({
            archiveLocalId: LOCAL_ID,
            driver: hooklessDriver,
            instanceId: INSTANCE_TARGET,
            resolution: "import_as_new",
            config: {},
            allowDisabledConfigOnly: true,
          }),
        );
        assert.strictEqual(hooklessDisabled.status, "disabled_config_only");
        assert.strictEqual(hooklessDisabled.verificationStatus, "not_applicable");
      }),
  );

  it.effect("redacts synthetic secret markers thrown or returned by validatePassive hooks", () =>
    Effect.gen(function* () {
      const syntheticSecret = "SYNTHETIC_SECRET_MARKER_PASSIVE_42";
      const bearerToken = "Bearer tok_synthetic_998877";

      const portabilityFailDriver = makeTestDriver({
        validatePassive: () =>
          Effect.fail(
            new PortabilityError({
              reason: "storage",
              message: `Cannot inspect key ${syntheticSecret} with ${bearerToken}`,
              retryable: false,
              cause: new Error(`underlying ${syntheticSecret}`),
            }),
          ),
      });

      const failOutcome = assertStrictOutcome(
        yield* verifyRestoredAccount({
          archiveLocalId: LOCAL_ID,
          driver: portabilityFailDriver,
          instanceId: INSTANCE_TARGET,
          resolution: "import_as_new",
          methodId: "api-key",
          config: { apiKey: syntheticSecret },
          environment: [{ name: API_KEY_ENV, value: syntheticSecret, sensitive: true }],
        }),
      );
      const failSerialized = JSON.stringify(failOutcome);
      assert.isFalse(failSerialized.includes(syntheticSecret));
      assert.isFalse(failSerialized.includes("tok_synthetic_998877"));

      const defectDriver = makeTestDriver({
        validatePassive: () => {
          throw new Error(`Unhandled crash with ${syntheticSecret} and sk-live-secret9999`);
        },
      });
      const defectOutcome = assertStrictOutcome(
        yield* verifyRestoredAccount({
          archiveLocalId: LOCAL_ID,
          driver: defectDriver,
          instanceId: INSTANCE_TARGET,
          resolution: "import_as_new",
          methodId: "api-key",
          config: {},
          redactValues: [syntheticSecret],
        }),
      );
      const defectSerialized = JSON.stringify(defectOutcome);
      assert.isFalse(defectSerialized.includes(syntheticSecret));
      assert.isFalse(defectSerialized.includes("sk-live-secret9999"));

      const reasonLeakDriver = makeTestDriver({
        validatePassive: () =>
          Effect.succeed({
            status: "invalid",
            reasons: [
              {
                code: "policy_restricted",
                message: `Rejected credential ${syntheticSecret} (api_key=abc12345secret)`,
                severity: "blocking",
              },
            ],
          }),
      });
      const reasonOutcome = assertStrictOutcome(
        yield* verifyRestoredAccount({
          archiveLocalId: LOCAL_ID,
          driver: reasonLeakDriver,
          instanceId: INSTANCE_TARGET,
          resolution: "import_as_new",
          methodId: "api-key",
          config: {},
          redactValues: [syntheticSecret],
        }),
      );
      const reasonSerialized = JSON.stringify(reasonOutcome);
      assert.isFalse(reasonSerialized.includes(syntheticSecret));
      assert.isFalse(reasonSerialized.includes("abc12345secret"));
    }),
  );

  it.effect(
    "handles skip resolution and Codex chatgpt-profile normalization without running hooks",
    () =>
      Effect.gen(function* () {
        let hookCalls = 0;
        const driver = makeTestDriver({
          validatePassive: () =>
            Effect.sync(() => {
              hookCalls += 1;
              return { status: "valid" as const };
            }),
        });

        const skipped = assertStrictOutcome(
          yield* verifyRestoredAccount({
            archiveLocalId: LOCAL_ID,
            driver,
            instanceId: INSTANCE_TARGET,
            resolution: "skip",
            methodId: "api-key",
            config: {},
          }),
        );
        assert.strictEqual(skipped.status, "skipped");
        assert.strictEqual(skipped.verificationStatus, "not_applicable");
        assert.strictEqual(hookCalls, 0);

        const codexDriver: PortabilityDriverDescriptor<Record<string, unknown>> = {
          driverKind: CODEX_KIND,
          metadata: { displayName: "Codex" },
          portability: {
            disposition: "config_only",
            methods: [
              {
                methodId: "chatgpt",
                label: "Sign in with ChatGPT",
                credentialOwner: "t3",
                credentialExportable: false,
                singleOwnerTransferSupported: true,
                disposition: "single_owner_handoff",
                validatePassive: () =>
                  Effect.sync(() => {
                    hookCalls += 1;
                    return {
                      status: "unverified" as const,
                      reasons: [
                        {
                          code: "single_owner_exchange_only",
                          message:
                            "ChatGPT profiles require single-owner handoff or fresh sign-in.",
                          severity: "info",
                        },
                      ],
                    };
                  }),
              },
            ],
          },
        };

        const profileOutcome = assertStrictOutcome(
          yield* verifyRestoredAccount({
            archiveLocalId: LOCAL_ID,
            driver: codexDriver,
            instanceId: INSTANCE_TARGET,
            resolution: "import_as_new",
            methodId: "chatgpt-profile:prof-123",
            config: {},
          }),
        );
        assert.strictEqual(hookCalls, 1);
        assert.strictEqual(profileOutcome.status, "unverified");
        assert.strictEqual(profileOutcome.verificationStatus, "unverified");
      }),
  );
});
