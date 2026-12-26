import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, it, vi } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";

import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import { PortabilityError } from "@t3tools/contracts/providerPortability";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import type { PortabilityDriverDescriptor } from "@t3tools/provider-core/server/portability";

import * as ServerConfig from "../../config.ts";
import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import {
  CredentialPortability,
  layer as credentialPortabilityLayer,
  redactPortabilityError,
} from "./credentialPortability.ts";

const testLayer = credentialPortabilityLayer.pipe(
  Layer.provideMerge(
    ServerSecretStore.layer.pipe(
      Layer.provide(
        ServerConfig.layerTest(process.cwd(), { prefix: "t3-credential-portability-test-" }),
      ),
      Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
    ),
  ),
);

const DRIVER_KIND = ProviderDriverKind.make("custom-api");
const INSTANCE_A = ProviderInstanceId.make("instance-alpha");
const INSTANCE_B = ProviderInstanceId.make("instance-beta");
const ENV_VAR_NAME = ProviderInstanceEnvironmentVariableName.make("CUSTOM_API_KEY");

function makeTestDriver(
  overrides?: Partial<PortabilityDriverDescriptor>,
): PortabilityDriverDescriptor {
  return {
    driverKind: DRIVER_KIND,
    metadata: { displayName: "Custom API" },
    portability: {
      disposition: "independent_reusable",
      allowedConfigKeys: ["baseUrl"],
      allowedExportEnvVarNames: [ENV_VAR_NAME],
      methods: [
        {
          methodId: "api-key",
          label: "API Key",
          credentialOwner: "t3",
          credentialExportable: true,
          disposition: "independent_reusable",
          allowedExportEnvVarNames: [ENV_VAR_NAME],
        },
        {
          methodId: "oauth-device",
          label: "OAuth Device",
          credentialOwner: "provider",
          credentialExportable: false,
          disposition: "external_sign_in_required",
        },
      ],
    },
    ...overrides,
  };
}

describe("CredentialPortability", () => {
  it.effect(
    "exports eligible explicit instance keys and isolates storage and staged bindings per instanceId",
    () =>
      Effect.gen(function* () {
        const service = yield* CredentialPortability;
        const driver = makeTestDriver();

        const bindingA = yield* service.openInstanceBinding(DRIVER_KIND, INSTANCE_A);
        const bindingB = yield* service.openInstanceBinding(DRIVER_KIND, INSTANCE_B);
        const stagedA = yield* service.openStagedBinding(DRIVER_KIND, INSTANCE_A, "op-1");
        const stagedB = yield* service.openStagedBinding(DRIVER_KIND, INSTANCE_B, "op-1");

        assert.notStrictEqual(bindingA.binding.key, bindingB.binding.key);
        assert.notStrictEqual(stagedA.binding.key, stagedB.binding.key);
        assert.notStrictEqual(bindingA.binding.key, stagedA.binding.key);

        yield* bindingA.set(new TextEncoder().encode("t3-secret-alpha"));
        assert.isTrue(Option.isNone(yield* bindingB.get));
        assert.isTrue(Option.isNone(yield* stagedA.get));

        const extractedA = yield* service.extractInstanceCredentials({
          driver,
          instanceId: INSTANCE_A,
          methodId: "api-key",
          includeCredential: true,
          includeSecretReferences: false,
          instance: {
            environment: [{ name: ENV_VAR_NAME, value: "key-alpha-explicit", sensitive: true }],
          },
        });
        assert.deepStrictEqual(extractedA.credential, {
          kind: "reusable_secret",
          fields: { [ENV_VAR_NAME]: "key-alpha-explicit" },
        });
        assert.deepStrictEqual(extractedA.secretReferences, []);

        // Second same-driver instance uses its own T3-owned ServerSecretStore binding when no env var is set.
        yield* bindingB.set(new TextEncoder().encode("t3-secret-beta"));
        const extractedB = yield* service.extractInstanceCredentials({
          driver,
          instanceId: INSTANCE_B,
          methodId: "api-key",
          includeCredential: true,
          includeSecretReferences: false,
          instance: {},
        });
        assert.deepStrictEqual(extractedB.credential, {
          kind: "reusable_secret",
          fields: { t3Credential: "t3-secret-beta" },
        });
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect(
    "never copies ambient process.env values even when the env var name is allowlisted",
    () =>
      Effect.gen(function* () {
        const service = yield* CredentialPortability;
        const driver = makeTestDriver();
        vi.stubEnv(ENV_VAR_NAME, "ambient-process-env-secret");

        try {
          const extracted = yield* service.extractInstanceCredentials({
            driver,
            instanceId: INSTANCE_A,
            methodId: "api-key",
            includeCredential: true,
            includeSecretReferences: false,
            instance: {
              environment: [],
            },
          });
          assert.isUndefined(extracted.credential);
        } finally {
          vi.unstubAllEnvs();
        }
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect("never copies unresolved SECRET_REDACTED placeholders", () =>
    Effect.gen(function* () {
      const service = yield* CredentialPortability;
      const driver = makeTestDriver({
        portability: {
          disposition: "independent_reusable",
          allowedExportEnvVarNames: [ENV_VAR_NAME],
          methods: [
            {
              methodId: "api-key",
              label: "API Key",
              credentialOwner: "t3",
              credentialExportable: true,
              disposition: "independent_reusable",
              allowedExportEnvVarNames: [ENV_VAR_NAME],
              readEligibleCredential: () =>
                Effect.succeed({
                  kind: "reusable_secret",
                  fields: { apiKey: SECRET_REDACTED },
                }),
            },
          ],
        },
      });

      const extracted = yield* service.extractInstanceCredentials({
        driver,
        instanceId: INSTANCE_A,
        methodId: "api-key",
        includeCredential: true,
        includeSecretReferences: false,
        instance: {
          environment: [
            {
              name: ENV_VAR_NAME,
              value: SECRET_REDACTED,
              sensitive: true,
              valueRedacted: true,
            },
          ],
        },
      });

      assert.isUndefined(extracted.credential);
    }).pipe(Effect.provide(testLayer)),
  );

  it.effect(
    "never resolves SecretReference (vault) on export and only preserves descriptor when opted in",
    () =>
      Effect.gen(function* () {
        const service = yield* CredentialPortability;
        const driver = makeTestDriver();
        const vaultReference = {
          provider: SecretProviderId.make("1password"),
          reference: SecretReferencePath.make("op://Engineering/CustomApi/credential"),
        };

        const withoutRefOptIn = yield* service.extractInstanceCredentials({
          driver,
          instanceId: INSTANCE_A,
          methodId: "api-key",
          includeCredential: true,
          includeSecretReferences: false,
          instance: {
            config: { apiKey: vaultReference },
            environment: [{ name: ENV_VAR_NAME, value: vaultReference, sensitive: true }],
          },
        });
        assert.isUndefined(withoutRefOptIn.credential);
        assert.deepStrictEqual(withoutRefOptIn.secretReferences, []);

        const withRefOptIn = yield* service.extractInstanceCredentials({
          driver,
          instanceId: INSTANCE_A,
          methodId: "api-key",
          includeCredential: true,
          includeSecretReferences: true,
          instance: {
            config: { apiKey: vaultReference },
            environment: [{ name: ENV_VAR_NAME, value: vaultReference, sensitive: true }],
          },
        });
        assert.isUndefined(withRefOptIn.credential);
        assert.deepStrictEqual(withRefOptIn.secretReferences, [
          { reference: vaultReference, targetField: "apiKey" },
          { reference: vaultReference, envVarName: ENV_VAR_NAME },
        ]);
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect("rejects credential export for undeclared or non-exportable methods", () =>
    Effect.gen(function* () {
      const service = yield* CredentialPortability;
      const driver = makeTestDriver();

      const nonExportableExit = yield* Effect.exit(
        service.extractInstanceCredentials({
          driver,
          instanceId: INSTANCE_A,
          methodId: "oauth-device",
          includeCredential: true,
          instance: {
            environment: [{ name: ENV_VAR_NAME, value: "should-not-export", sensitive: true }],
          },
        }),
      );
      assert.isTrue(Exit.isFailure(nonExportableExit));
      if (Exit.isFailure(nonExportableExit)) {
        const err = nonExportableExit.cause.reasons[0];
        assert.isTrue(err !== undefined && err._tag === "Fail");
        if (err && err._tag === "Fail") {
          assert.strictEqual(err.error.reason, "unsupported_mode");
        }
      }

      const undeclaredExit = yield* Effect.exit(
        service.extractInstanceCredentials({
          driver,
          instanceId: INSTANCE_A,
          methodId: "undeclared-method",
          includeCredential: true,
          instance: {
            environment: [{ name: ENV_VAR_NAME, value: "should-not-export", sensitive: true }],
          },
        }),
      );
      assert.isTrue(Exit.isFailure(undeclaredExit));
      if (Exit.isFailure(undeclaredExit)) {
        const err = undeclaredExit.cause.reasons[0];
        assert.isTrue(err !== undefined && err._tag === "Fail");
        if (err && err._tag === "Fail") {
          assert.strictEqual(err.error.reason, "unsupported_mode");
        }
      }
    }).pipe(Effect.provide(testLayer)),
  );

  it.effect("redacts errors so synthetic secret markers never appear in returned errors", () =>
    Effect.gen(function* () {
      const service = yield* CredentialPortability;
      const syntheticMarker = "SYNTHETIC_SECRET_MARKER_987654";
      const driver = makeTestDriver({
        portability: {
          disposition: "independent_reusable",
          allowedExportEnvVarNames: [ENV_VAR_NAME],
          methods: [
            {
              methodId: "api-key",
              label: "API Key",
              credentialOwner: "t3",
              credentialExportable: true,
              disposition: "independent_reusable",
              allowedExportEnvVarNames: [ENV_VAR_NAME],
              readEligibleCredential: () =>
                Effect.fail(
                  new PortabilityError({
                    reason: "storage",
                    message: `Hook failed with ${syntheticMarker} and Bearer tok-123456`,
                    retryable: false,
                    cause: new Error(`inner cause ${syntheticMarker}`),
                  }),
                ),
            },
          ],
        },
      });

      const exit = yield* Effect.exit(
        service.extractInstanceCredentials({
          driver,
          instanceId: INSTANCE_A,
          methodId: "api-key",
          includeCredential: true,
          instance: {
            environment: [{ name: ENV_VAR_NAME, value: syntheticMarker, sensitive: true }],
          },
        }),
      );

      assert.isTrue(Exit.isFailure(exit));
      if (Exit.isFailure(exit)) {
        const serialized = JSON.stringify(exit.cause);
        assert.isFalse(serialized.includes(syntheticMarker));
        assert.isFalse(serialized.includes("tok-123456"));
      }

      const rawError = redactPortabilityError(new Error(`leak ${syntheticMarker}`), {
        fallbackReason: "storage",
        redactValues: [syntheticMarker],
      });
      assert.isFalse(rawError.message.includes(syntheticMarker));
      assert.isUndefined(rawError.cause);
    }).pipe(Effect.provide(testLayer)),
  );
});
