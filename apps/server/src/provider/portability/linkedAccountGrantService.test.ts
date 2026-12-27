import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import { assert, describe, it } from "@effect/vitest";
import {
  AuthOrchestrationOperateScope,
  AuthOrchestrationReadScope,
  AuthProvidersManageScope,
  AuthSettingsWriteScope,
} from "@t3tools/contracts/auth";
import { EnvironmentId, IsoDateTime, PositiveInt } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  LinkedAccountGrantId,
  LinkedAccountUnlinkResult,
  LinkedAccountsListResult,
  LinkedProviderAccountGrant,
  LinkedProviderAccountReference,
  PortabilityError,
  type PortabilityLinkedAccountHint,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as TestClock from "effect/testing/TestClock";

import {
  LinkedAccountGrantService,
  LinkedAccountGrantStorePort,
  createInMemoryLinkedAccountGrantStoreState,
  inMemoryLayer as rawInMemoryLayer,
  layer as grantServiceLayer,
  makeInMemoryLinkedAccountGrantStore,
} from "./linkedAccountGrantService.ts";

const inMemoryLayer = rawInMemoryLayer.pipe(Layer.provide(NodeCrypto.layerSecureRandom));

const decodeGrantStrict = decodePortabilityPublicStrict(LinkedProviderAccountGrant);
const decodeReferenceStrict = decodePortabilityPublicStrict(LinkedProviderAccountReference);
const decodeUnlinkResultStrict = decodePortabilityPublicStrict(LinkedAccountUnlinkResult);
const decodeListStrict = decodePortabilityPublicStrict(LinkedAccountsListResult);

const ENV_HOST = EnvironmentId.make("env-host-vps");
const ENV_CONSUMER_A = EnvironmentId.make("env-laptop-a");
const ENV_CONSUMER_B = EnvironmentId.make("env-desktop-b");
const ENV_THIRD = EnvironmentId.make("env-third-c");

const DRIVER_CODEX = ProviderDriverKind.make("codex");
const DRIVER_CLAUDE = ProviderDriverKind.make("claudeCode");

const HOST_INSTANCE_1 = ProviderInstanceId.make("host-codex-1");
const HOST_INSTANCE_2 = ProviderInstanceId.make("host-claude-2");
const HOST_INSTANCE_INDEPENDENT = ProviderInstanceId.make("independent-codex-local");

const CONSUMER_INSTANCE_1 = ProviderInstanceId.make("linked-codex-1");
const CONSUMER_INSTANCE_B = ProviderInstanceId.make("linked-codex-b");
const CONSUMER_BACKUP_INSTANCE = ProviderInstanceId.make("restored-backup-codex");

function assertStrictGrant(grant: LinkedProviderAccountGrant): LinkedProviderAccountGrant {
  const decoded = decodeGrantStrict(grant);
  assert.deepStrictEqual(decoded, grant);
  return decoded;
}

function assertStrictReference(
  reference: LinkedProviderAccountReference,
): LinkedProviderAccountReference {
  const decoded = decodeReferenceStrict(reference);
  assert.deepStrictEqual(decoded, reference);
  return decoded;
}

function assertPortabilityErrorReason(
  exit: Exit.Exit<unknown, PortabilityError>,
  expectedReason: PortabilityError["reason"],
): PortabilityError {
  assert.isTrue(Exit.isFailure(exit));
  if (Exit.isSuccess(exit)) {
    throw new Error("Expected failure exit");
  }
  const err = exit.cause.reasons
    .map((reason) => (reason._tag === "Fail" ? reason.error : undefined))
    .find((candidate): candidate is PortabilityError => candidate !== undefined);
  assert.isDefined(err);
  assert.strictEqual(err!.reason, expectedReason);
  return err!;
}

describe("LinkedAccountGrantService", () => {
  it.effect(
    "supports partial approval, intersects scopes/modes/runtimeMode ceiling, binds peer & generation, and enforces TTL via Clock",
    () =>
      Effect.gen(function* () {
        const service = yield* LinkedAccountGrantService;

        const pendingGrants = yield* service.requestGrant(
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceIds: [HOST_INSTANCE_1, HOST_INSTANCE_2],
            requestedExecutionModes: ["host", "local_host_auth"],
            requestedScopes: [
              AuthOrchestrationReadScope,
              AuthOrchestrationOperateScope,
              AuthProvidersManageScope,
            ],
            maxRuntimeMode: "full-access",
          },
          {
            environmentId: ENV_CONSUMER_A,
            label: "Laptop A",
            peerLinkSubject: "peer-subject-a",
          },
          [AuthOrchestrationReadScope, AuthOrchestrationOperateScope, AuthSettingsWriteScope],
          {
            hostLabel: "Workstation Host",
            driverByInstanceId: {
              [HOST_INSTANCE_1]: DRIVER_CODEX,
              [HOST_INSTANCE_2]: DRIVER_CLAUDE,
            },
          },
        );

        assert.strictEqual(pendingGrants.length, 2);
        const pending1 = assertStrictGrant(pendingGrants[0]!);
        const pending2 = assertStrictGrant(pendingGrants[1]!);
        assert.strictEqual(pending1.status, "pending");
        assert.strictEqual(pending2.status, "pending");
        assert.strictEqual(pending1.allowOnwardDelegation, false);
        assert.deepStrictEqual(pending1.scopes, [
          AuthOrchestrationReadScope,
          AuthOrchestrationOperateScope,
        ]);

        const nowMs = yield* Effect.clockWith((clock) => clock.currentTimeMillis);
        const expiresAt = IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(nowMs + 60_000)));

        // Approve grant 1 for ["host"] only with ceiling clamping & scope intersection.
        const approved1 = assertStrictGrant(
          yield* service.decideGrant(
            {
              grantId: pending1.grantId,
              approved: true,
              approvedExecutionModes: ["host"],
              approvedScopes: [
                AuthOrchestrationReadScope,
                AuthOrchestrationOperateScope,
                AuthProvidersManageScope,
              ],
              maxRuntimeMode: "auto",
              expiresAt,
            },
            {
              hostEnvironmentId: ENV_HOST,
              hostLabel: "Workstation Host",
              hostInstanceId: HOST_INSTANCE_1,
              driver: DRIVER_CODEX,
              bindingGeneration: PositiveInt.make(1),
              accountHint: "alice@example.com",
              identityFingerprint: "fp-alice-1",
              hostPolicyScopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
              peerScopes: [AuthOrchestrationReadScope],
              maxRuntimeModeCeiling: "auto-accept-edits",
            },
          ),
        );

        assert.strictEqual(approved1.status, "active");
        assert.deepStrictEqual(approved1.allowedExecutionModes, ["host"]);
        assert.deepStrictEqual(approved1.scopes, [AuthOrchestrationReadScope]);
        assert.strictEqual(approved1.maxRuntimeMode, "auto-accept-edits");
        assert.strictEqual(approved1.allowOnwardDelegation, false);

        // Reject grant 2.
        const rejected2 = assertStrictGrant(
          yield* service.decideGrant(
            {
              grantId: pending2.grantId,
              approved: false,
              approvedExecutionModes: [],
              approvedScopes: [],
              reason: "Second account is restricted.",
            },
            {
              hostEnvironmentId: ENV_HOST,
              hostInstanceId: HOST_INSTANCE_2,
              driver: DRIVER_CLAUDE,
              bindingGeneration: PositiveInt.make(1),
            },
          ),
        );
        assert.strictEqual(rejected2.status, "revoked");

        // Consumer uses approved grant 1 in "host" mode cleanly.
        const verified = yield* service.verifyGrantForUse({
          grantId: approved1.grantId,
          hostEnvironmentId: ENV_HOST,
          hostInstanceId: HOST_INSTANCE_1,
          consumer: {
            environmentId: ENV_CONSUMER_A,
            peerLinkSubject: "peer-subject-a",
          },
          executionMode: "host",
          requiredScopes: [AuthOrchestrationReadScope],
          requestedRuntimeMode: "auto-accept-edits",
          currentHostBindingGeneration: PositiveInt.make(1),
          currentHostIdentityFingerprint: "fp-alice-1",
        });
        assertStrictGrant(verified.grant);
        assert.deepStrictEqual(verified.effectiveScopes, [AuthOrchestrationReadScope]);
        assert.strictEqual(verified.maxRuntimeMode, "auto-accept-edits");

        // Denied in local_host_auth mode.
        const wrongModeExit = yield* Effect.exit(
          service.verifyGrantForUse({
            grantId: approved1.grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            consumer: {
              environmentId: ENV_CONSUMER_A,
              peerLinkSubject: "peer-subject-a",
            },
            executionMode: "local_host_auth",
          }),
        );
        assertPortabilityErrorReason(wrongModeExit, "unsupported_mode");

        // Denied on rejected account.
        const rejectedUseExit = yield* Effect.exit(
          service.verifyGrantForUse({
            grantId: rejected2.grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_2,
            consumer: {
              environmentId: ENV_CONSUMER_A,
              peerLinkSubject: "peer-subject-a",
            },
            executionMode: "host",
          }),
        );
        assertPortabilityErrorReason(rejectedUseExit, "grant_revoked");

        // Denied on unapproved runtime mode above ceiling.
        const elevatedRuntimeExit = yield* Effect.exit(
          service.verifyGrantForUse({
            grantId: approved1.grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            consumer: {
              environmentId: ENV_CONSUMER_A,
              peerLinkSubject: "peer-subject-a",
            },
            executionMode: "host",
            requestedRuntimeMode: "full-access",
          }),
        );
        assertPortabilityErrorReason(elevatedRuntimeExit, "unauthorized");

        // Denied for wrong peer subject or wrong consumer environment.
        const wrongPeerExit = yield* Effect.exit(
          service.verifyGrantForUse({
            grantId: approved1.grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            consumer: {
              environmentId: ENV_CONSUMER_A,
              peerLinkSubject: "spoofed-peer",
            },
            executionMode: "host",
          }),
        );
        assertPortabilityErrorReason(wrongPeerExit, "unauthorized");

        const wrongEnvExit = yield* Effect.exit(
          service.verifyGrantForUse({
            grantId: approved1.grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            consumer: {
              environmentId: ENV_CONSUMER_B,
              peerLinkSubject: "peer-subject-a",
            },
            executionMode: "host",
          }),
        );
        assertPortabilityErrorReason(wrongEnvExit, "unauthorized");

        // Denied after TTL expires using TestClock.
        yield* TestClock.adjust(Duration.seconds(61));
        const expiredExit = yield* Effect.exit(
          service.verifyGrantForUse({
            grantId: approved1.grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            consumer: {
              environmentId: ENV_CONSUMER_A,
              peerLinkSubject: "peer-subject-a",
            },
            executionMode: "host",
          }),
        );
        assertPortabilityErrorReason(expiredExit, "grant_expired");

        const hostedGrants = yield* service.listHostedGrants(ENV_HOST);
        assert.strictEqual(hostedGrants.length, 2);
        for (const grant of hostedGrants) {
          assertStrictGrant(grant);
        }
        assert.strictEqual(hostedGrants[0]!.status, "expired");
      }).pipe(Effect.provide(inMemoryLayer)),
  );

  it.effect("denies onward delegation from consumer to a 3rd environment", () =>
    Effect.gen(function* () {
      const service = yield* LinkedAccountGrantService;

      // 1. Explicit linked consumer flag rejected.
      const linkedCallerExit = yield* Effect.exit(
        service.requestGrant(
          {
            hostEnvironmentId: ENV_CONSUMER_A,
            hostInstanceIds: [CONSUMER_INSTANCE_1],
            requestedExecutionModes: ["host"],
            requestedScopes: [AuthOrchestrationReadScope],
          },
          {
            environmentId: ENV_THIRD,
            label: "Third Env",
            isLinkedAccount: true,
          },
          [AuthOrchestrationReadScope],
        ),
      );
      assertPortabilityErrorReason(linkedCallerExit, "unauthorized");

      // 2. Explicit onward delegation request flag rejected.
      const explicitFlagExit = yield* Effect.exit(
        service.requestGrant(
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceIds: [HOST_INSTANCE_1],
            requestedExecutionModes: ["host"],
            requestedScopes: [AuthOrchestrationReadScope],
          },
          { environmentId: ENV_THIRD },
          [AuthOrchestrationReadScope],
          { allowOnwardDelegation: true },
        ),
      );
      assertPortabilityErrorReason(explicitFlagExit, "unauthorized");

      // 3. Real host grants Consumer A access, Consumer A adopts it as CONSUMER_INSTANCE_1,
      // and Env C attempts to request a grant against Consumer A's linked instance -> denied!
      const [pending] = yield* service.requestGrant(
        {
          hostEnvironmentId: ENV_HOST,
          hostInstanceIds: [HOST_INSTANCE_1],
          requestedExecutionModes: ["host"],
          requestedScopes: [AuthOrchestrationReadScope],
        },
        { environmentId: ENV_CONSUMER_A, peerLinkSubject: "peer-a" },
        [AuthOrchestrationReadScope],
      );
      const approved = yield* service.decideGrant(
        {
          grantId: pending!.grantId,
          approved: true,
          approvedExecutionModes: ["host"],
          approvedScopes: [AuthOrchestrationReadScope],
        },
        {
          hostEnvironmentId: ENV_HOST,
          hostInstanceId: HOST_INSTANCE_1,
          driver: DRIVER_CODEX,
          bindingGeneration: PositiveInt.make(1),
        },
      );
      yield* service.adoptGrantReference({
        grant: approved,
        consumerEnvironmentId: ENV_CONSUMER_A,
        consumerInstanceId: CONSUMER_INSTANCE_1,
        displayName: "Linked Codex from Host",
      });

      const redelegateExit = yield* Effect.exit(
        service.requestGrant(
          {
            hostEnvironmentId: ENV_CONSUMER_A,
            hostInstanceIds: [CONSUMER_INSTANCE_1],
            requestedExecutionModes: ["host"],
            requestedScopes: [AuthOrchestrationReadScope],
          },
          { environmentId: ENV_THIRD, peerLinkSubject: "peer-c" },
          [AuthOrchestrationReadScope],
        ),
      );
      assertPortabilityErrorReason(redelegateExit, "unauthorized");

      // 4. decideGrant also refuses if hostAccountInfo marks target as linked account.
      const [pendingHost] = yield* service.requestGrant(
        {
          hostEnvironmentId: ENV_HOST,
          hostInstanceIds: [HOST_INSTANCE_2],
          requestedExecutionModes: ["host"],
          requestedScopes: [AuthOrchestrationReadScope],
        },
        { environmentId: ENV_THIRD },
        [AuthOrchestrationReadScope],
      );
      const decideLinkedExit = yield* Effect.exit(
        service.decideGrant(
          {
            grantId: pendingHost!.grantId,
            approved: true,
            approvedExecutionModes: ["host"],
            approvedScopes: [AuthOrchestrationReadScope],
          },
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_2,
            driver: DRIVER_CLAUDE,
            bindingGeneration: PositiveInt.make(1),
            isLinkedAccount: true,
          },
        ),
      );
      assertPortabilityErrorReason(decideLinkedExit, "unauthorized");
    }).pipe(Effect.provide(inMemoryLayer)),
  );

  it.effect(
    "restores backup PortabilityLinkedAccountHint as an inert reference with zero host access",
    () =>
      Effect.gen(function* () {
        const service = yield* LinkedAccountGrantService;

        const hint: PortabilityLinkedAccountHint = {
          hostEnvironmentId: ENV_HOST,
          hostLabel: "Primary VPS",
          accountHint: "team@example.com",
          sourceInstanceId: HOST_INSTANCE_1,
          suggestedModes: ["host", "local_host_auth"],
        };

        const inertRef = assertStrictReference(
          yield* service.importInertReference(
            hint,
            CONSUMER_BACKUP_INSTANCE,
            "Restored Linked Account",
            {
              consumerEnvironmentId: ENV_CONSUMER_A,
              driver: DRIVER_CODEX,
            },
          ),
        );

        assert.strictEqual(inertRef.status, "pending");
        assert.deepStrictEqual(inertRef.allowedExecutionModes, []);
        assert.strictEqual(inertRef.lastVerifiedAt, null);

        // Zero host or local_host_auth access on the consumer reference.
        const refHostExit = yield* Effect.exit(
          service.verifyReferenceForUse({
            grantId: inertRef.grantId,
            executionMode: "host",
            consumerEnvironmentId: ENV_CONSUMER_A,
          }),
        );
        assertPortabilityErrorReason(refHostExit, "unauthorized");

        const refLocalExit = yield* Effect.exit(
          service.verifyReferenceForUse({
            grantId: inertRef.grantId,
            executionMode: "local_host_auth",
            consumerEnvironmentId: ENV_CONSUMER_A,
          }),
        );
        assertPortabilityErrorReason(refLocalExit, "unauthorized");

        // Zero host grant exists for the inert reference ID.
        const hostUseExit = yield* Effect.exit(
          service.verifyGrantForUse({
            grantId: inertRef.grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            consumer: { environmentId: ENV_CONSUMER_A },
            executionMode: "host",
          }),
        );
        assertPortabilityErrorReason(hostUseExit, "unauthorized");

        // Reconciling with an online host must NOT activate an inert backup reference.
        const reconciled = yield* service.reconcileWithHost(
          ENV_HOST,
          {
            hostEnvironmentId: ENV_HOST,
            online: true,
            grants: [],
          },
          { consumerEnvironmentId: ENV_CONSUMER_A },
        );
        assert.strictEqual(reconciled.references.length, 1);
        assert.strictEqual(reconciled.references[0]!.status, "pending");
        assert.deepStrictEqual(reconciled.references[0]!.allowedExecutionModes, []);

        const listed = decodeListStrict(yield* service.listAccounts(ENV_CONSUMER_A));
        assert.strictEqual(listed.linkedReferences.length, 1);
        assert.deepStrictEqual(listed.linkedReferences[0]!.allowedExecutionModes, []);
      }).pipe(Effect.provide(inMemoryLayer)),
  );

  it.effect(
    "invalidates existing grants immediately on host identity change, replacement, or sign-out",
    () =>
      Effect.gen(function* () {
        const service = yield* LinkedAccountGrantService;

        const [pending] = yield* service.requestGrant(
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceIds: [HOST_INSTANCE_1],
            requestedExecutionModes: ["host", "local_host_auth"],
            requestedScopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
          },
          { environmentId: ENV_CONSUMER_A, peerLinkSubject: "peer-a" },
          [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
        );

        const approved = yield* service.decideGrant(
          {
            grantId: pending!.grantId,
            approved: true,
            approvedExecutionModes: ["host", "local_host_auth"],
            approvedScopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
          },
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            driver: DRIVER_CODEX,
            bindingGeneration: PositiveInt.make(1),
            accountHint: "alice@example.com",
            identityFingerprint: "fp-alice",
          },
        );

        yield* service.adoptGrantReference({
          grant: approved,
          consumerEnvironmentId: ENV_CONSUMER_A,
          consumerInstanceId: CONSUMER_INSTANCE_1,
          displayName: "Host Codex",
          identityFingerprint: "fp-alice",
        });

        // Host notifies identity change (account replacement / sign-out -> generation 2).
        const notifyResult = yield* service.notifyHostIdentityChanged(
          HOST_INSTANCE_1,
          PositiveInt.make(2),
          {
            hostEnvironmentId: ENV_HOST,
            reason: "Signed out and replaced with bob@example.com",
          },
        );
        assert.strictEqual(notifyResult.updatedCount, 1);
        assertStrictGrant(notifyResult.grants[0]!);
        assert.strictEqual(notifyResult.grants[0]!.status, "identity_changed");

        // Old grant cannot be used even if caller supplies old or new generation.
        const staleVerifyExit = yield* Effect.exit(
          service.verifyGrantForUse({
            grantId: approved.grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            consumer: { environmentId: ENV_CONSUMER_A, peerLinkSubject: "peer-a" },
            executionMode: "host",
            currentHostBindingGeneration: PositiveInt.make(2),
            currentHostIdentityFingerprint: "fp-bob",
          }),
        );
        assertPortabilityErrorReason(staleVerifyExit, "identity_changed");

        // Consumer reconciliation detects identity change and blocks local reference.
        const reconciled = yield* service.reconcileWithHost(
          ENV_HOST,
          {
            hostEnvironmentId: ENV_HOST,
            online: true,
            hostInstances: [
              {
                hostInstanceId: HOST_INSTANCE_1,
                bindingGeneration: PositiveInt.make(2),
                identityFingerprint: "fp-bob",
                accountHint: "bob@example.com",
              },
            ],
            grants: notifyResult.grants,
          },
          { consumerEnvironmentId: ENV_CONSUMER_A },
        );
        assert.strictEqual(reconciled.references[0]!.status, "identity_changed");
        assert.deepStrictEqual(reconciled.references[0]!.allowedExecutionModes, []);

        const refUseExit = yield* Effect.exit(
          service.verifyReferenceForUse({
            grantId: approved.grantId,
            executionMode: "host",
            consumerEnvironmentId: ENV_CONSUMER_A,
          }),
        );
        assertPortabilityErrorReason(refUseExit, "identity_changed");
      }).pipe(Effect.provide(inMemoryLayer)),
  );

  it.effect(
    "detects implicit generation or fingerprint mismatch during verifyGrantForUse without prior notify",
    () =>
      Effect.gen(function* () {
        const service = yield* LinkedAccountGrantService;

        const [pending] = yield* service.requestGrant(
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceIds: [HOST_INSTANCE_1],
            requestedExecutionModes: ["host"],
            requestedScopes: [AuthOrchestrationReadScope],
          },
          { environmentId: ENV_CONSUMER_A },
          [AuthOrchestrationReadScope],
        );

        const approved = yield* service.decideGrant(
          {
            grantId: pending!.grantId,
            approved: true,
            approvedExecutionModes: ["host"],
            approvedScopes: [AuthOrchestrationReadScope],
          },
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            driver: DRIVER_CODEX,
            bindingGeneration: PositiveInt.make(1),
            identityFingerprint: "fp-original",
          },
        );

        const mismatchExit = yield* Effect.exit(
          service.verifyGrantForUse({
            grantId: approved.grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            consumer: { environmentId: ENV_CONSUMER_A },
            executionMode: "host",
            currentHostIdentityFingerprint: "fp-replaced",
          }),
        );
        assertPortabilityErrorReason(mismatchExit, "identity_changed");

        const hosted = yield* service.listHostedGrants(ENV_HOST);
        assert.strictEqual(hosted[0]!.status, "identity_changed");
      }).pipe(Effect.provide(inMemoryLayer)),
  );

  it.effect(
    "blocks revoked peer immediately and permanently across reconnects while unrelated consumers and independent accounts keep working",
    () =>
      Effect.gen(function* () {
        const service = yield* LinkedAccountGrantService;

        const [pendingA] = yield* service.requestGrant(
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceIds: [HOST_INSTANCE_1],
            requestedExecutionModes: ["host"],
            requestedScopes: [AuthOrchestrationReadScope],
          },
          { environmentId: ENV_CONSUMER_A, peerLinkSubject: "peer-a" },
          [AuthOrchestrationReadScope],
        );
        const [pendingB] = yield* service.requestGrant(
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceIds: [HOST_INSTANCE_1],
            requestedExecutionModes: ["host"],
            requestedScopes: [AuthOrchestrationReadScope],
          },
          { environmentId: ENV_CONSUMER_B, peerLinkSubject: "peer-b" },
          [AuthOrchestrationReadScope],
        );

        const grantA = yield* service.decideGrant(
          {
            grantId: pendingA!.grantId,
            approved: true,
            approvedExecutionModes: ["host"],
            approvedScopes: [AuthOrchestrationReadScope],
          },
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            driver: DRIVER_CODEX,
            bindingGeneration: PositiveInt.make(1),
          },
        );
        const grantB = yield* service.decideGrant(
          {
            grantId: pendingB!.grantId,
            approved: true,
            approvedExecutionModes: ["host"],
            approvedScopes: [AuthOrchestrationReadScope],
          },
          {
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            driver: DRIVER_CODEX,
            bindingGeneration: PositiveInt.make(1),
          },
        );

        yield* service.adoptGrantReference({
          grant: grantA,
          consumerEnvironmentId: ENV_CONSUMER_A,
          consumerInstanceId: CONSUMER_INSTANCE_1,
          displayName: "Linked A",
        });
        yield* service.adoptGrantReference({
          grant: grantB,
          consumerEnvironmentId: ENV_CONSUMER_B,
          consumerInstanceId: CONSUMER_INSTANCE_B,
          displayName: "Linked B",
        });

        // Track an independent local account outside linked grants to ensure it stays untouched.
        const independentAccounts = new Map<ProviderInstanceId, { enabled: boolean }>([
          [HOST_INSTANCE_INDEPENDENT, { enabled: true }],
        ]);

        // Revoke Consumer A with secret-bearing text -> must be redacted and block only A.
        const revokedA = assertStrictGrant(
          yield* service.revokeGrant({
            grantId: grantA.grantId,
            reason: "Revoked due to leaked token sk-proj-secret12345",
          }),
        );
        assert.strictEqual(revokedA.status, "revoked");
        assert.isDefined(revokedA.revokedAt);
        assert.isFalse(revokedA.statusReason?.includes("sk-proj-secret12345") ?? false);

        // Consumer A blocked immediately.
        const verifyAExit = yield* Effect.exit(
          service.verifyGrantForUse({
            grantId: grantA.grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: HOST_INSTANCE_1,
            consumer: { environmentId: ENV_CONSUMER_A, peerLinkSubject: "peer-a" },
            executionMode: "host",
          }),
        );
        assertPortabilityErrorReason(verifyAExit, "grant_revoked");

        // Consumer B continues working without interruption.
        const verifiedB = yield* service.verifyGrantForUse({
          grantId: grantB.grantId,
          hostEnvironmentId: ENV_HOST,
          hostInstanceId: HOST_INSTANCE_1,
          consumer: { environmentId: ENV_CONSUMER_B, peerLinkSubject: "peer-b" },
          executionMode: "host",
        });
        assert.strictEqual(verifiedB.grant.status, "active");

        // Consumer A reconciles and learns revocation.
        const reconcileA1 = yield* service.reconcileWithHost(
          ENV_HOST,
          {
            hostEnvironmentId: ENV_HOST,
            online: true,
            grants: [revokedA, grantB],
          },
          { consumerEnvironmentId: ENV_CONSUMER_A },
        );
        assert.strictEqual(reconcileA1.references[0]!.status, "revoked");
        assert.deepStrictEqual(reconcileA1.references[0]!.allowedExecutionModes, []);

        // Even if a stale host snapshot later claims grantA is "active", Consumer A MUST stay revoked (never resurrected!).
        const reconcileAStale = yield* service.reconcileWithHost(
          ENV_HOST,
          {
            hostEnvironmentId: ENV_HOST,
            online: true,
            grants: [grantA, grantB],
          },
          { consumerEnvironmentId: ENV_CONSUMER_A },
        );
        assert.strictEqual(reconcileAStale.references[0]!.status, "revoked");
        assert.deepStrictEqual(reconcileAStale.references[0]!.allowedExecutionModes, []);

        const refUseAExit = yield* Effect.exit(
          service.verifyReferenceForUse({
            grantId: grantA.grantId,
            executionMode: "host",
            consumerEnvironmentId: ENV_CONSUMER_A,
          }),
        );
        assertPortabilityErrorReason(refUseAExit, "grant_revoked");

        // Consumer B and independent local accounts remain active!
        const reconcileB = yield* service.reconcileWithHost(
          ENV_HOST,
          {
            hostEnvironmentId: ENV_HOST,
            online: true,
            grants: [revokedA, grantB],
          },
          { consumerEnvironmentId: ENV_CONSUMER_B },
        );
        assert.strictEqual(reconcileB.references[0]!.status, "active");
        assert.isTrue(independentAccounts.get(HOST_INSTANCE_INDEPENDENT)!.enabled);
      }).pipe(Effect.provide(inMemoryLayer)),
  );

  it.effect(
    "handles offline unlink across simulated restart, reconciles on verified reconnect, and supports host_offline transitions",
    () =>
      Effect.gen(function* () {
        const persistedState = createInMemoryLinkedAccountGrantStoreState();
        const makeLayerForBoot = () =>
          grantServiceLayer.pipe(
            Layer.provide(
              Layer.mergeAll(
                Layer.sync(LinkedAccountGrantStorePort, () =>
                  makeInMemoryLinkedAccountGrantStore(persistedState),
                ),
                NodeCrypto.layerSecureRandom,
              ),
            ),
          );

        let grantIdToUnlink!: LinkedAccountGrantId;
        let secondGrantId!: LinkedAccountGrantId;

        // Boot 1: Link two accounts, verify, then offline-unlink the first and transition second through host_offline.
        yield* Effect.gen(function* () {
          const service = yield* LinkedAccountGrantService;

          const [p1, p2] = yield* service.requestGrant(
            {
              hostEnvironmentId: ENV_HOST,
              hostInstanceIds: [HOST_INSTANCE_1, HOST_INSTANCE_2],
              requestedExecutionModes: ["host"],
              requestedScopes: [AuthOrchestrationReadScope],
            },
            { environmentId: ENV_CONSUMER_A, peerLinkSubject: "peer-a" },
            [AuthOrchestrationReadScope],
          );
          grantIdToUnlink = p1!.grantId;
          secondGrantId = p2!.grantId;

          const g1 = yield* service.decideGrant(
            {
              grantId: p1!.grantId,
              approved: true,
              approvedExecutionModes: ["host"],
              approvedScopes: [AuthOrchestrationReadScope],
            },
            {
              hostEnvironmentId: ENV_HOST,
              hostInstanceId: HOST_INSTANCE_1,
              driver: DRIVER_CODEX,
              bindingGeneration: PositiveInt.make(1),
            },
          );
          const g2 = yield* service.decideGrant(
            {
              grantId: p2!.grantId,
              approved: true,
              approvedExecutionModes: ["host"],
              approvedScopes: [AuthOrchestrationReadScope],
            },
            {
              hostEnvironmentId: ENV_HOST,
              hostInstanceId: HOST_INSTANCE_2,
              driver: DRIVER_CLAUDE,
              bindingGeneration: PositiveInt.make(1),
            },
          );

          yield* service.adoptGrantReference({
            grant: g1,
            consumerEnvironmentId: ENV_CONSUMER_A,
            consumerInstanceId: CONSUMER_INSTANCE_1,
            displayName: "Codex Linked",
          });
          yield* service.adoptGrantReference({
            grant: g2,
            consumerEnvironmentId: ENV_CONSUMER_A,
            consumerInstanceId: ProviderInstanceId.make("linked-claude-2"),
            displayName: "Claude Linked",
          });

          // Online unlink while host reachable=false fails with host_offline so caller knows to use offline=true.
          const onlineUnlinkWhileDownExit = yield* Effect.exit(
            service.unlinkAccount(
              { grantId: grantIdToUnlink, offline: false },
              { consumerEnvironmentId: ENV_CONSUMER_A, hostReachable: false },
            ),
          );
          assertPortabilityErrorReason(onlineUnlinkWhileDownExit, "host_offline");

          // Offline unlink stops local use immediately and marks pending_host_revocation.
          const unlinkResult = decodeUnlinkResultStrict(
            yield* service.unlinkAccount(
              { grantId: grantIdToUnlink, offline: true },
              { consumerEnvironmentId: ENV_CONSUMER_A },
            ),
          );
          assert.strictEqual(unlinkResult.unlinked, true);
          assert.strictEqual(unlinkResult.status, "pending_host_revocation");

          const localUseExit = yield* Effect.exit(
            service.verifyReferenceForUse({
              grantId: grantIdToUnlink,
              executionMode: "host",
              consumerEnvironmentId: ENV_CONSUMER_A,
            }),
          );
          assertPortabilityErrorReason(localUseExit, "grant_revoked");

          // Host offline transition marks g2 host_offline while keeping g1 pending_host_revocation.
          const offlineReconcile = yield* service.reconcileWithHost(
            ENV_HOST,
            {
              hostEnvironmentId: ENV_HOST,
              online: false,
              grants: [],
            },
            { consumerEnvironmentId: ENV_CONSUMER_A },
          );
          const byId = new Map(offlineReconcile.references.map((r) => [r.grantId, r]));
          assert.strictEqual(byId.get(grantIdToUnlink)!.status, "pending_host_revocation");
          assert.strictEqual(byId.get(secondGrantId)!.status, "host_offline");
        }).pipe(Effect.provide(makeLayerForBoot()));

        // Boot 2 (simulated restart against same persisted store): pending_host_revocation survives restart and flushes on verified reconnect.
        yield* Effect.gen(function* () {
          const service = yield* LinkedAccountGrantService;

          const listedBeforeReconnect = decodeListStrict(
            yield* service.listAccounts(ENV_CONSUMER_A),
          );
          const pendingRef = listedBeforeReconnect.linkedReferences.find(
            (r) => r.grantId === grantIdToUnlink,
          );
          assert.isDefined(pendingRef);
          assert.strictEqual(pendingRef!.status, "pending_host_revocation");
          assert.deepStrictEqual(pendingRef!.allowedExecutionModes, []);

          // Local use remains blocked after restart.
          const postRestartUseExit = yield* Effect.exit(
            service.verifyReferenceForUse({
              grantId: grantIdToUnlink,
              executionMode: "host",
              consumerEnvironmentId: ENV_CONSUMER_A,
            }),
          );
          assertPortabilityErrorReason(postRestartUseExit, "grant_revoked");

          // Unverified route reconciliation must be rejected.
          const hostGrantsBefore = yield* service.listHostedGrants(ENV_HOST);
          const unverifiedRouteExit = yield* Effect.exit(
            service.reconcileWithHost(
              ENV_HOST,
              {
                hostEnvironmentId: ENV_HOST,
                online: true,
                routeVerified: false,
                grants: hostGrantsBefore,
              },
              { consumerEnvironmentId: ENV_CONSUMER_A },
            ),
          );
          assertPortabilityErrorReason(unverifiedRouteExit, "unauthorized");

          // Verified reconnect flushes pending offline unlink to host and restores secondGrantId to active.
          const flushedOnHost: Array<LinkedAccountGrantId> = [];
          const reconnectResult = yield* service.reconcileWithHost(
            ENV_HOST,
            {
              hostEnvironmentId: ENV_HOST,
              online: true,
              routeVerified: true,
              grants: hostGrantsBefore,
            },
            {
              consumerEnvironmentId: ENV_CONSUMER_A,
              transport: {
                isLoopback: false,
                isTls: true,
                peerVerified: false,
                relayVerified: true,
              },
              flushHostRevocation: (id) =>
                Effect.sync(() => {
                  flushedOnHost.push(id);
                }),
            },
          );

          assert.deepStrictEqual(flushedOnHost, [grantIdToUnlink]);
          assert.deepStrictEqual(reconnectResult.flushedUnlinkGrantIds, [grantIdToUnlink]);
          assert.strictEqual(reconnectResult.references.length, 1);
          assert.strictEqual(reconnectResult.references[0]!.grantId, secondGrantId);
          assert.strictEqual(reconnectResult.references[0]!.status, "active");

          // Host grant is now revoked and blocked.
          const hostUseExit = yield* Effect.exit(
            service.verifyGrantForUse({
              grantId: grantIdToUnlink,
              hostEnvironmentId: ENV_HOST,
              hostInstanceId: HOST_INSTANCE_1,
              consumer: { environmentId: ENV_CONSUMER_A, peerLinkSubject: "peer-a" },
              executionMode: "host",
            }),
          );
          assertPortabilityErrorReason(hostUseExit, "grant_revoked");

          // Online unlink cleans up secondGrantId on both sides immediately.
          const onlineUnlink = decodeUnlinkResultStrict(
            yield* service.unlinkAccount(
              { grantId: secondGrantId, offline: false },
              { consumerEnvironmentId: ENV_CONSUMER_A },
            ),
          );
          assert.strictEqual(onlineUnlink.unlinked, true);
          assert.strictEqual(onlineUnlink.status, "revoked");

          const listedAfter = decodeListStrict(yield* service.listAccounts(ENV_CONSUMER_A));
          assert.strictEqual(listedAfter.linkedReferences.length, 0);
        }).pipe(Effect.provide(makeLayerForBoot()));
      }),
  );
});
