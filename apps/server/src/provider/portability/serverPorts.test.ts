import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, it } from "@effect/vitest";
import { AuthProvidersManageScope } from "@t3tools/contracts/auth";
import { AuthSessionId, EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityEligibilityListResult,
  PortabilityError,
} from "@t3tools/contracts/providerPortability";
import * as FeatureFlags from "@t3tools/shared/FeatureFlags";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Effect from "effect/Effect";
import * as HttpServerRequest from "effect/http/HttpServerRequest";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";

import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import * as ServerConfig from "../../config.ts";
import * as ServerEnvironment from "../../environment/ServerEnvironment.ts";
import * as ManagedPolicy from "../../policy/ManagedPolicy.ts";
import * as ProviderRegistry from "../ProviderRegistry.ts";
import * as ServerSettings from "../../serverSettings.ts";
import * as PortabilityRpcFacade from "./portabilityRpcFacade.ts";
import * as PortabilityServerPorts from "./serverPorts.ts";

const decodeEligibility = Schema.decodeUnknownEffect(PortabilityEligibilityListResult);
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

  it.effect("gates PortabilityRpcFacade on feature flag while keeping local settings intact", () =>
    Effect.gen(function* () {
      const offResult = yield* Effect.gen(function* () {
        const facade = yield* PortabilityRpcFacade.PortabilityRpcFacade;
        const settings = yield* ServerSettings.ServerSettingsService;
        const isEnabled = yield* facade.isEnabled;
        const currentSettings = yield* settings.getSettings;
        const dispatched = yield* Effect.result(
          facade.dispatch({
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
          }),
        );
        return { isEnabled, currentSettings, dispatched };
      }).pipe(Effect.provide(makePortsLayer(false)));

      assert.strictEqual(offResult.isEnabled, false);
      assert.isDefined(offResult.currentSettings.providerInstances[instanceId]);
      assert.isTrue(Result.isFailure(offResult.dispatched));
      if (Result.isFailure(offResult.dispatched)) {
        assert.isTrue(isPortabilityError(offResult.dispatched.failure));
        assert.strictEqual(offResult.dispatched.failure.reason, "unsupported_mode");
      }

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
      assert.isTrue(onResult.decoded.accounts.some((account) => account.instanceId === instanceId));
    }),
  );
});
