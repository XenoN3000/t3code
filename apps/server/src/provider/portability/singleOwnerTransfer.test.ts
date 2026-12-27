import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import { assert, describe, expect, it } from "@effect/vitest";
import { EnvironmentId, IsoDateTime } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  ArchiveDigest,
  PORTABILITY_STRICT_PARSE_OPTIONS,
  PortabilityArchiveLocalId,
  PortabilityArchivePayload,
  PortabilityError,
  PortabilityHandoffOutcome,
  PortabilityHandoffReview,
  PortabilityTransferId,
  T3_ACCOUNTS_FORMAT_VERSION,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import type { PortabilityDriverDescriptor } from "@t3tools/provider-core/server/portability";
import * as Cause from "effect/Cause";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";
import * as TestClock from "effect/testing/TestClock";

import {
  SingleOwnerTransfer,
  explainUnavailableSingleOwnerTransfer,
  layer as singleOwnerTransferLayer,
  makeSingleOwnerTransfer,
} from "./singleOwnerTransfer.ts";

const testLayer = singleOwnerTransferLayer.pipe(
  Layer.provide(Layer.mergeAll(NodeCrypto.layerDigest, NodeCrypto.layerSecureRandom)),
);

const ENV_SOURCE = EnvironmentId.make("env-source");
const ENV_DEST = EnvironmentId.make("env-dest");
const INSTANCE_SOURCE = ProviderInstanceId.make("codex-source");
const INSTANCE_DEST = ProviderInstanceId.make("codex-dest");
const DRIVER_KIND = ProviderDriverKind.make("codex");
const OWNER_A = "session:alpha";
const OWNER_B = "session:beta";

const decodeReviewStrict = decodePortabilityPublicStrict(PortabilityHandoffReview);
const decodeOutcomeStrict = decodePortabilityPublicStrict(PortabilityHandoffOutcome);
const decodeArchivePayloadStrict = Schema.decodeUnknownSync(PortabilityArchivePayload);
const isPortabilityError = Schema.is(PortabilityError);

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

function makeSupportedDriver(options?: {
  readonly impactKind?:
    | "source_session_invalidated"
    | "source_switched_to_unauthenticated"
    | "source_unchanged_fresh_signin"
    | "concurrent_use_prohibited";
  readonly requiresSourceReauthAfterTransfer?: boolean;
  readonly summary?: string;
  readonly onPrepareHook?: () => void;
  readonly failPrepareWith?: PortabilityError | Error;
}): PortabilityDriverDescriptor<{ readonly profile?: string }> {
  const impactKind = options?.impactKind ?? "source_session_invalidated";
  const requiresReauth =
    options?.requiresSourceReauthAfterTransfer ??
    (impactKind === "source_session_invalidated" ||
      impactKind === "source_switched_to_unauthenticated");

  return {
    driverKind: DRIVER_KIND,
    metadata: { displayName: "Codex" },
    portability: {
      disposition: "single_owner_handoff",
      methods: [
        {
          methodId: "chatgpt",
          label: "ChatGPT Sign-In",
          credentialOwner: "provider",
          credentialExportable: false,
          singleOwnerTransferSupported: true,
          disposition: "single_owner_handoff",
          fallbackAlternatives: [
            {
              kind: "link_account",
              label: "Link host ChatGPT account",
              supportedExecutionModes: ["host"],
            },
          ],
          prepareSingleOwnerTransfer: (input) => {
            options?.onPrepareHook?.();
            if (options?.failPrepareWith) {
              return isPortabilityError(options.failPrepareWith)
                ? Effect.fail(options.failPrepareWith)
                : Effect.die(options.failPrepareWith);
            }
            return Effect.succeed({
              impactKind,
              summary:
                options?.summary ??
                "Transferring this single-owner session invalidates the source login.",
              sourceInstanceId: input.sourceInstanceId,
              sourceEnvironmentId: input.sourceEnvironmentId,
              requiresSourceReauthAfterTransfer: requiresReauth,
            });
          },
        },
        {
          methodId: "api-key",
          label: "OpenAI API Key",
          credentialOwner: "t3",
          credentialExportable: true,
          singleOwnerTransferSupported: false,
          disposition: "independent_reusable",
        },
        {
          methodId: "broken-handoff",
          label: "Broken Handoff",
          credentialOwner: "provider",
          credentialExportable: false,
          singleOwnerTransferSupported: true,
          disposition: "single_owner_handoff",
        },
      ],
    },
  };
}

describe("SingleOwnerTransfer", () => {
  it.effect(
    "completes prepare -> confirm -> transferred for source_session_invalidated without mutating during prepare",
    () =>
      Effect.gen(function* () {
        const service = yield* SingleOwnerTransfer;
        let sourceSessionInvalidated = false;
        let prepareHookCalls = 0;

        const driver = makeSupportedDriver({
          impactKind: "source_session_invalidated",
          onPrepareHook: () => {
            prepareHookCalls += 1;
          },
        });

        const review = yield* service.prepare({
          handoff: {
            sourceEnvironmentId: ENV_SOURCE,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_SOURCE,
            destinationInstanceId: INSTANCE_DEST,
            authMethodId: "chatgpt",
          },
          driver,
          config: { profile: "work" },
          ownerKey: OWNER_A,
          identityHint: { accountEmail: "user@example.com" },
        });

        expect(prepareHookCalls).toBe(1);
        expect(sourceSessionInvalidated).toBe(false);
        expect(decodeReviewStrict(review)).toEqual(review);
        expect(review.confirmationDigest).toMatch(/^[a-f0-9]{64}$/);
        expect(review.sourceImpact.impactKind).toBe("source_session_invalidated");
        expect(review.sourceImpact.requiresSourceReauthAfterTransfer).toBe(true);
        expect(yield* service.pendingCount).toBe(1);

        let executeCalls = 0;
        const outcome = yield* service.confirm(
          {
            transferId: review.transferId,
            confirmationDigest: review.confirmationDigest,
            acceptedSourceImpact: true,
            decision: "confirm",
          },
          OWNER_A,
          (ctx) =>
            Effect.sync(() => {
              executeCalls += 1;
              expect(ctx.review.transferId).toBe(review.transferId);
              expect(ctx.ownerKey).toBe(OWNER_A);
              sourceSessionInvalidated = true;
              return {
                status: "transferred",
                destinationInstanceId: INSTANCE_DEST,
                destinationVerified: true,
                sourceImpactApplied: true,
              };
            }),
        );

        expect(executeCalls).toBe(1);
        expect(sourceSessionInvalidated).toBe(true);
        expect(decodeOutcomeStrict(outcome)).toEqual(outcome);
        expect(outcome.status).toBe("transferred");
        expect(outcome.destinationVerified).toBe(true);
        expect(outcome.sourceImpactApplied).toBe(true);
        expect(outcome.destinationInstanceId).toBe(INSTANCE_DEST);
        expect(yield* service.pendingCount).toBe(0);
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect("reports sourceImpactApplied: false when source_unchanged_fresh_signin succeeds", () =>
    Effect.gen(function* () {
      const service = yield* SingleOwnerTransfer;
      const driver = makeSupportedDriver({
        impactKind: "source_unchanged_fresh_signin",
        requiresSourceReauthAfterTransfer: false,
        summary: "Destination requires fresh sign-in; source stays signed in.",
      });

      const review = yield* service.prepare({
        handoff: {
          sourceEnvironmentId: ENV_SOURCE,
          destinationEnvironmentId: ENV_DEST,
          sourceInstanceId: INSTANCE_SOURCE,
          authMethodId: "chatgpt",
        },
        driver,
        config: {},
        ownerKey: OWNER_A,
      });

      const outcome = yield* service.confirm(
        {
          transferId: review.transferId,
          confirmationDigest: review.confirmationDigest,
          acceptedSourceImpact: true,
          decision: "confirm",
        },
        OWNER_A,
        () =>
          Effect.succeed({
            status: "transferred",
            destinationInstanceId: INSTANCE_DEST,
            destinationVerified: true,
          }),
      );

      expect(decodeOutcomeStrict(outcome)).toEqual(outcome);
      expect(outcome.status).toBe("transferred");
      expect(outcome.destinationVerified).toBe(true);
      expect(outcome.sourceImpactApplied).toBe(false);
    }).pipe(Effect.provide(testLayer)),
  );

  it.effect(
    "cancels via confirm decision 'cancel' and cancel() helper with zero side effects",
    () =>
      Effect.gen(function* () {
        const service = yield* SingleOwnerTransfer;
        const driver = makeSupportedDriver();

        const review1 = yield* service.prepare({
          handoff: {
            sourceEnvironmentId: ENV_SOURCE,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_SOURCE,
            destinationInstanceId: INSTANCE_DEST,
            authMethodId: "chatgpt",
          },
          driver,
          config: {},
          ownerKey: OWNER_A,
        });

        let invoked = 0;
        const cancelViaConfirm = yield* service.confirm(
          {
            transferId: review1.transferId,
            confirmationDigest: review1.confirmationDigest,
            acceptedSourceImpact: true,
            decision: "cancel",
          },
          OWNER_A,
          () =>
            Effect.sync(() => {
              invoked += 1;
              return { status: "transferred", destinationVerified: true };
            }),
        );

        expect(invoked).toBe(0);
        expect(decodeOutcomeStrict(cancelViaConfirm)).toEqual(cancelViaConfirm);
        expect(cancelViaConfirm.status).toBe("cancelled");
        expect(cancelViaConfirm.sourceImpactApplied).toBe(false);
        expect(cancelViaConfirm.destinationVerified).toBe(false);

        const reconfirmCancelled = yield* Effect.exit(
          service.confirm(
            {
              transferId: review1.transferId,
              confirmationDigest: review1.confirmationDigest,
              acceptedSourceImpact: true,
              decision: "confirm",
            },
            OWNER_A,
            () => Effect.succeed({ status: "transferred", destinationVerified: true }),
          ),
        );
        expectPortabilityFailure(reconfirmCancelled, "review_cancelled");

        const review2 = yield* service.prepare({
          handoff: {
            sourceEnvironmentId: ENV_SOURCE,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_SOURCE,
            authMethodId: "chatgpt",
          },
          driver,
          config: {},
          ownerKey: OWNER_A,
        });

        const cancelViaHelper = yield* service.cancel(review2.transferId, OWNER_A);
        expect(decodeOutcomeStrict(cancelViaHelper)).toEqual(cancelViaHelper);
        expect(cancelViaHelper.status).toBe("cancelled");
        expect(cancelViaHelper.sourceImpactApplied).toBe(false);
        expect(cancelViaHelper.destinationVerified).toBe(false);
        expect(yield* service.pendingCount).toBe(0);

        const recancel = yield* Effect.exit(service.cancel(review2.transferId, OWNER_A));
        expectPortabilityFailure(recancel, "review_cancelled");
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect(
    "leaves source untouched when destination rejects, fails verification, or throws secret errors",
    () =>
      Effect.gen(function* () {
        const service = yield* SingleOwnerTransfer;
        const driver = makeSupportedDriver();
        const syntheticSecret = "SYNTHETIC_DEST_SECRET_4242";

        const review1 = yield* service.prepare({
          handoff: {
            sourceEnvironmentId: ENV_SOURCE,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_SOURCE,
            destinationInstanceId: INSTANCE_DEST,
            authMethodId: "chatgpt",
          },
          driver,
          config: {},
          ownerKey: OWNER_A,
          redactValues: [syntheticSecret],
        });

        const rejectedOutcome = yield* service.confirm(
          {
            transferId: review1.transferId,
            confirmationDigest: review1.confirmationDigest,
            acceptedSourceImpact: true,
            decision: "confirm",
          },
          OWNER_A,
          () =>
            Effect.succeed({
              status: "rejected_by_destination",
              destinationInstanceId: INSTANCE_DEST,
              message: `Destination rejected with ${syntheticSecret} and Bearer tok-987654 at /home/alice/.codex/auth.json`,
            }),
        );

        expect(decodeOutcomeStrict(rejectedOutcome)).toEqual(rejectedOutcome);
        expect(rejectedOutcome.status).toBe("rejected_by_destination");
        expect(rejectedOutcome.sourceImpactApplied).toBe(false);
        expect(rejectedOutcome.destinationVerified).toBe(false);
        expect(rejectedOutcome.error?.message).not.toContain(syntheticSecret);
        expect(rejectedOutcome.error?.message).not.toContain("tok-987654");
        expect(rejectedOutcome.error?.message).not.toContain("/home/alice/.codex/auth.json");
        expect(rejectedOutcome.fallbackAlternatives.map((alt) => alt.kind)).toEqual(
          expect.arrayContaining(["link_account", "sign_in", "config_only_import"]),
        );

        // Verification false is also treated as destination rejection with zero source impact.
        const review2 = yield* service.prepare({
          handoff: {
            sourceEnvironmentId: ENV_SOURCE,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_SOURCE,
            authMethodId: "chatgpt",
          },
          driver,
          config: {},
          ownerKey: OWNER_A,
        });

        const unverifiedOutcome = yield* service.confirm(
          {
            transferId: review2.transferId,
            confirmationDigest: review2.confirmationDigest,
            acceptedSourceImpact: true,
            decision: "confirm",
          },
          OWNER_A,
          () =>
            Effect.succeed({
              status: "transferred",
              destinationVerified: false,
              sourceImpactApplied: true,
            }),
        );
        expect(decodeOutcomeStrict(unverifiedOutcome)).toEqual(unverifiedOutcome);
        expect(unverifiedOutcome.status).toBe("rejected_by_destination");
        expect(unverifiedOutcome.sourceImpactApplied).toBe(false);
        expect(unverifiedOutcome.destinationVerified).toBe(false);

        // Thrown callback errors and secret markers are caught and redacted.
        const review3 = yield* service.prepare({
          handoff: {
            sourceEnvironmentId: ENV_SOURCE,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_SOURCE,
            authMethodId: "chatgpt",
          },
          driver,
          config: {},
          ownerKey: OWNER_A,
          redactValues: [syntheticSecret],
        });

        const thrownOutcome = yield* service.confirm(
          {
            transferId: review3.transferId,
            confirmationDigest: review3.confirmationDigest,
            acceptedSourceImpact: true,
            decision: "confirm",
          },
          OWNER_A,
          () =>
            Effect.fail(
              new PortabilityError({
                reason: "storage",
                message: `Callback failed with ${syntheticSecret} sk-secret9999 /Users/bob/.t3/secrets.json`,
                retryable: false,
                cause: new Error(`raw cause ${syntheticSecret}`),
              }),
            ),
        );

        expect(decodeOutcomeStrict(thrownOutcome)).toEqual(thrownOutcome);
        expect(thrownOutcome.status).toBe("rejected_by_destination");
        expect(thrownOutcome.sourceImpactApplied).toBe(false);
        expect(thrownOutcome.destinationVerified).toBe(false);
        const serialized = JSON.stringify(thrownOutcome);
        expect(serialized).not.toContain(syntheticSecret);
        expect(serialized).not.toContain("sk-secret9999");
        expect(serialized).not.toContain("/Users/bob/.t3/secrets.json");
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect("returns redacted error and fallbacks on provider rejection", () =>
    Effect.gen(function* () {
      const service = yield* SingleOwnerTransfer;
      const driver = makeSupportedDriver();
      const syntheticToken = "SYNTHETIC_OAUTH_REFRESH_777";

      const review = yield* service.prepare({
        handoff: {
          sourceEnvironmentId: ENV_SOURCE,
          destinationEnvironmentId: ENV_DEST,
          sourceInstanceId: INSTANCE_SOURCE,
          authMethodId: "chatgpt",
        },
        driver,
        config: {},
        ownerKey: OWNER_A,
        redactValues: [syntheticToken],
      });

      const outcome = yield* service.confirm(
        {
          transferId: review.transferId,
          confirmationDigest: review.confirmationDigest,
          acceptedSourceImpact: true,
          decision: "confirm",
        },
        OWNER_A,
        () =>
          Effect.succeed({
            status: "rejected_by_provider",
            sourceImpactApplied: false,
            message: `Provider denied handoff token=${syntheticToken}`,
            retryable: true,
          }),
      );

      expect(decodeOutcomeStrict(outcome)).toEqual(outcome);
      expect(outcome.status).toBe("rejected_by_provider");
      expect(outcome.destinationVerified).toBe(false);
      expect(outcome.sourceImpactApplied).toBe(false);
      expect(outcome.error?.retryable).toBe(true);
      expect(outcome.error?.message).not.toContain(syntheticToken);
      expect(outcome.fallbackAlternatives.map((alt) => alt.kind)).toEqual(
        expect.arrayContaining(["link_account", "sign_in", "config_only_import"]),
      );
    }).pipe(Effect.provide(testLayer)),
  );

  it.effect(
    "enforces caller binding, digest integrity, TTL expiry via TestClock, and single-use no-replay",
    () =>
      Effect.gen(function* () {
        const service = yield* SingleOwnerTransfer;
        const driver = makeSupportedDriver();

        const review = yield* service.prepare({
          handoff: {
            sourceEnvironmentId: ENV_SOURCE,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_SOURCE,
            authMethodId: "chatgpt",
          },
          driver,
          config: {},
          ownerKey: OWNER_A,
        });

        // Empty ownerKey rejected.
        const emptyOwnerConfirm = yield* Effect.exit(
          service.confirm(
            {
              transferId: review.transferId,
              confirmationDigest: review.confirmationDigest,
              acceptedSourceImpact: true,
              decision: "confirm",
            },
            "   ",
            () => Effect.succeed({ status: "transferred", destinationVerified: true }),
          ),
        );
        expectPortabilityFailure(emptyOwnerConfirm, "unauthorized");

        // Wrong owner rejected on both confirm and cancel, leaving review intact.
        const wrongOwnerConfirm = yield* Effect.exit(
          service.confirm(
            {
              transferId: review.transferId,
              confirmationDigest: review.confirmationDigest,
              acceptedSourceImpact: true,
              decision: "confirm",
            },
            OWNER_B,
            () => Effect.succeed({ status: "transferred", destinationVerified: true }),
          ),
        );
        expectPortabilityFailure(wrongOwnerConfirm, "unauthorized");

        const wrongOwnerCancel = yield* Effect.exit(service.cancel(review.transferId, OWNER_B));
        expectPortabilityFailure(wrongOwnerCancel, "unauthorized");

        // Mismatched confirmationDigest rejected without consuming review.
        const mismatchedDigest = ArchiveDigest.make("0".repeat(64));
        const badDigestExit = yield* Effect.exit(
          service.confirm(
            {
              transferId: review.transferId,
              confirmationDigest: mismatchedDigest,
              acceptedSourceImpact: true,
              decision: "confirm",
            },
            OWNER_A,
            () => Effect.succeed({ status: "transferred", destinationVerified: true }),
          ),
        );
        expectPortabilityFailure(badDigestExit, "stale_review");

        // Unknown transferId rejected.
        const unknownExit = yield* Effect.exit(
          service.confirm(
            {
              transferId: PortabilityTransferId.make("xfer-unknown"),
              confirmationDigest: review.confirmationDigest,
              acceptedSourceImpact: true,
              decision: "confirm",
            },
            OWNER_A,
            () => Effect.succeed({ status: "transferred", destinationVerified: true }),
          ),
        );
        expectPortabilityFailure(unknownExit, "stale_review");

        // Valid confirm executes once; replay fails.
        let calls = 0;
        const okOutcome = yield* service.confirm(
          {
            transferId: review.transferId,
            confirmationDigest: review.confirmationDigest,
            acceptedSourceImpact: true,
            decision: "confirm",
          },
          OWNER_A,
          () =>
            Effect.sync(() => {
              calls += 1;
              return { status: "transferred", destinationVerified: true };
            }),
        );
        expect(okOutcome.status).toBe("transferred");
        expect(calls).toBe(1);

        const replayExit = yield* Effect.exit(
          service.confirm(
            {
              transferId: review.transferId,
              confirmationDigest: review.confirmationDigest,
              acceptedSourceImpact: true,
              decision: "confirm",
            },
            OWNER_A,
            () =>
              Effect.sync(() => {
                calls += 1;
                return { status: "transferred", destinationVerified: true };
              }),
          ),
        );
        expectPortabilityFailure(replayExit, "stale_review");
        expect(calls).toBe(1);

        // TTL expiry checked via TestClock (no real sleeps).
        const expiringReview = yield* service.prepare({
          handoff: {
            sourceEnvironmentId: ENV_SOURCE,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_SOURCE,
            authMethodId: "chatgpt",
          },
          driver,
          config: {},
          ownerKey: OWNER_A,
        });
        expect(yield* service.pendingCount).toBe(1);

        yield* TestClock.adjust("15 minutes");
        expect(yield* service.pendingCount).toBe(0);

        const expiredConfirm = yield* Effect.exit(
          service.confirm(
            {
              transferId: expiringReview.transferId,
              confirmationDigest: expiringReview.confirmationDigest,
              acceptedSourceImpact: true,
              decision: "confirm",
            },
            OWNER_A,
            () => Effect.succeed({ status: "transferred", destinationVerified: true }),
          ),
        );
        expectPortabilityFailure(expiredConfirm, "review_expired");
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect("enforces bounded pending count and clears in-memory state on scope finalizer", () =>
    Effect.gen(function* () {
      const driver = makeSupportedDriver();
      const customLayer = Layer.effect(
        SingleOwnerTransfer,
        makeSingleOwnerTransfer({
          ttl: Duration.seconds(30),
          maxPendingTransfers: 2,
        }),
      ).pipe(Layer.provide(Layer.mergeAll(NodeCrypto.layerDigest, NodeCrypto.layerSecureRandom)));

      const serviceScope = yield* Scope.make();
      const context = yield* Layer.buildWithScope(customLayer, serviceScope);
      const service = Context.get(context, SingleOwnerTransfer);

      const first = yield* service.prepare({
        handoff: {
          sourceEnvironmentId: ENV_SOURCE,
          destinationEnvironmentId: ENV_DEST,
          sourceInstanceId: INSTANCE_SOURCE,
          authMethodId: "chatgpt",
        },
        driver,
        config: {},
        ownerKey: OWNER_A,
      });
      yield* service.prepare({
        handoff: {
          sourceEnvironmentId: ENV_SOURCE,
          destinationEnvironmentId: ENV_DEST,
          sourceInstanceId: INSTANCE_SOURCE,
          authMethodId: "chatgpt",
        },
        driver,
        config: {},
        ownerKey: OWNER_A,
      });

      const overLimit = yield* Effect.exit(
        service.prepare({
          handoff: {
            sourceEnvironmentId: ENV_SOURCE,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_SOURCE,
            authMethodId: "chatgpt",
          },
          driver,
          config: {},
          ownerKey: OWNER_A,
        }),
      );
      expectPortabilityFailure(overLimit, "limit_exceeded");

      // Cancelling one frees a pending slot.
      yield* service.cancel(first.transferId, OWNER_A);
      const third = yield* service.prepare({
        handoff: {
          sourceEnvironmentId: ENV_SOURCE,
          destinationEnvironmentId: ENV_DEST,
          sourceInstanceId: INSTANCE_SOURCE,
          authMethodId: "chatgpt",
        },
        driver,
        config: {},
        ownerKey: OWNER_A,
      });
      expect(yield* service.pendingCount).toBe(2);

      // Closing the scope clears pending reviews.
      yield* Scope.close(serviceScope, Exit.void);
      expect(yield* service.pendingCount).toBe(0);

      const afterClose = yield* Effect.exit(service.cancel(third.transferId, OWNER_A));
      expectPortabilityFailure(afterClose, "stale_review");
    }),
  );

  it.effect(
    "explains when no provider-approved single-owner move exists and returns fallback alternatives",
    () =>
      Effect.gen(function* () {
        const service = yield* SingleOwnerTransfer;
        const driver = makeSupportedDriver();

        // 1. Reusable API-key method does not support single-owner transfer.
        const reusablePrepare = yield* Effect.exit(
          service.prepare({
            handoff: {
              sourceEnvironmentId: ENV_SOURCE,
              destinationEnvironmentId: ENV_DEST,
              sourceInstanceId: INSTANCE_SOURCE,
              authMethodId: "api-key",
            },
            driver,
            config: {},
            ownerKey: OWNER_A,
          }),
        );
        const reusableErr = expectPortabilityFailure(reusablePrepare, "handoff_unavailable");
        expect(reusableErr.message.toLowerCase()).toContain("reusable");

        // 2. Method declared singleOwnerTransferSupported but missing hook.
        const brokenPrepare = yield* Effect.exit(
          service.prepare({
            handoff: {
              sourceEnvironmentId: ENV_SOURCE,
              destinationEnvironmentId: ENV_DEST,
              sourceInstanceId: INSTANCE_SOURCE,
              authMethodId: "broken-handoff",
            },
            driver,
            config: {},
            ownerKey: OWNER_A,
          }),
        );
        const brokenErr = expectPortabilityFailure(brokenPrepare, "handoff_unavailable");
        expect(brokenErr.message.toLowerCase()).toContain("handler");

        // 3. Undeclared method.
        const undeclaredPrepare = yield* Effect.exit(
          service.prepare({
            handoff: {
              sourceEnvironmentId: ENV_SOURCE,
              destinationEnvironmentId: ENV_DEST,
              sourceInstanceId: INSTANCE_SOURCE,
              authMethodId: "undeclared-method",
            },
            driver,
            config: {},
            ownerKey: OWNER_A,
          }),
        );
        const undeclaredErr = expectPortabilityFailure(undeclaredPrepare, "handoff_unavailable");
        expect(undeclaredErr.message.toLowerCase()).toContain("no provider-approved");

        const explanation = explainUnavailableSingleOwnerTransfer(driver, "undeclared-method");
        expect(explanation.code).toBe("handoff_unavailable");
        expect(explanation.fallbackAlternatives.map((alt) => alt.kind)).toEqual(
          expect.arrayContaining(["link_account", "sign_in", "config_only_import"]),
        );

        const unavailableOutcome = yield* service.explainUnavailable({
          driver,
          authMethodId: "undeclared-method",
          sourceInstanceId: INSTANCE_SOURCE,
          destinationInstanceId: INSTANCE_DEST,
        });
        expect(decodeOutcomeStrict(unavailableOutcome)).toEqual(unavailableOutcome);
        expect(unavailableOutcome.status).toBe("unavailable");
        expect(unavailableOutcome.sourceImpactApplied).toBe(false);
        expect(unavailableOutcome.destinationVerified).toBe(false);
        expect(unavailableOutcome.error?.code).toBe("handoff_unavailable");
        expect(unavailableOutcome.fallbackAlternatives.map((alt) => alt.kind)).toEqual(
          expect.arrayContaining(["link_account", "sign_in", "config_only_import"]),
        );
      }).pipe(Effect.provide(testLayer)),
  );

  it.effect(
    "rejects secret fields under strict decoding and prevents embedding handoff state in archives",
    () =>
      Effect.gen(function* () {
        const service = yield* SingleOwnerTransfer;
        const syntheticSecret = "SYNTHETIC_HOOK_SECRET_1111";
        const failingDriver = makeSupportedDriver({
          failPrepareWith: new PortabilityError({
            reason: "handoff_unavailable",
            message: `Hook failed with ${syntheticSecret} token=abc123`,
            retryable: false,
            cause: new Error(`secret ${syntheticSecret}`),
          }),
        });

        const prepareFailExit = yield* Effect.exit(
          service.prepare({
            handoff: {
              sourceEnvironmentId: ENV_SOURCE,
              destinationEnvironmentId: ENV_DEST,
              sourceInstanceId: INSTANCE_SOURCE,
              authMethodId: "chatgpt",
            },
            driver: failingDriver,
            config: {},
            ownerKey: OWNER_A,
            redactValues: [syntheticSecret],
          }),
        );
        const err = expectPortabilityFailure(prepareFailExit, "handoff_unavailable");
        expect(err.message).not.toContain(syntheticSecret);
        expect(err.message).not.toContain("abc123");
        expect(err.cause).toBeUndefined();

        const driver = makeSupportedDriver();
        const review = yield* service.prepare({
          handoff: {
            sourceEnvironmentId: ENV_SOURCE,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_SOURCE,
            authMethodId: "chatgpt",
          },
          driver,
          config: {},
          ownerKey: OWNER_A,
        });

        expect(() => decodeReviewStrict({ ...review, token: "leak" })).toThrow();
        expect(() => decodeReviewStrict({ ...review, ownerKey: OWNER_A })).toThrow();

        // Reusable archive payloads reject single-owner handoff state fields.
        const baseArchive = {
          version: T3_ACCOUNTS_FORMAT_VERSION,
          exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
          entries: [
            {
              archiveLocalId: PortabilityArchiveLocalId.make("entry-1"),
              driver: DRIVER_KIND,
              settings: { enabled: true },
              credential: { kind: "config_only" as const },
            },
          ],
        };
        expect(() =>
          decodeArchivePayloadStrict(
            { ...baseArchive, transferId: review.transferId },
            PORTABILITY_STRICT_PARSE_OPTIONS,
          ),
        ).toThrow();
        expect(() =>
          decodeArchivePayloadStrict(
            {
              ...baseArchive,
              entries: [
                {
                  ...baseArchive.entries[0],
                  confirmationDigest: review.confirmationDigest,
                },
              ],
            },
            PORTABILITY_STRICT_PARSE_OPTIONS,
          ),
        ).toThrow();
      }).pipe(Effect.provide(testLayer)),
  );
});
