import {
  AuthAccessWriteScope,
  AuthDiagnosticsReadScope,
  AuthFilesystemReadScope,
  AuthOrchestrationOperateScope,
  AuthOrchestrationReadScope,
  AuthProvidersManageScope,
  AuthSettingsWriteScope,
  type AuthEnvironmentScope,
} from "@t3tools/contracts/auth";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { clientRpcRequiredScopes } from "@t3tools/contracts/clientRpcPermissions";
import {
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityArchiveLocalId,
  PortabilityOperationId,
  PortabilityReviewId,
  PortabilityTransferId,
  LinkedAccountGrantId,
} from "@t3tools/contracts/providerPortability";
import { describe, expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";

import {
  assertNoSecretsInAutomatedResult,
  authorizePortabilityOperation,
  intersectPortabilityScopes,
  isConfidentialVerifiedTransport,
  type PortabilityCallerContext,
  type PortabilityTransportContext,
} from "./PortabilityAuthorization.ts";
import {
  PORTABILITY_RPC_REQUIRED_SCOPES,
  requiredScopeForRpcMethod,
  requiredScopesForRpcCall,
} from "./RpcAuthorization.ts";

const DIGEST_A = "a".repeat(64);
const SYNTHETIC_PASSWORD = "synthetic-password-marker-98765";
const SYNTHETIC_SECRET_TOKEN = "sk-synthetic-secret-marker-43210";

const ENV_HOST = EnvironmentId.make("env-host");
const ENV_CONSUMER = EnvironmentId.make("env-consumer");

const loopbackTransport: PortabilityTransportContext = {
  isLoopback: true,
  isTls: false,
  relayVerified: false,
  peerVerified: false,
};

const verifiedTlsTransport: PortabilityTransportContext = {
  isLoopback: false,
  isTls: true,
  relayVerified: false,
  peerVerified: true,
  transportHeader: "https",
};

const verifiedRelayTransport: PortabilityTransportContext = {
  isLoopback: false,
  isTls: true,
  relayVerified: true,
  peerVerified: false,
  transportHeader: "https",
};

const plaintextNonLoopbackTransport: PortabilityTransportContext = {
  isLoopback: false,
  isTls: false,
  relayVerified: false,
  peerVerified: true,
};

const unverifiedTlsTransport: PortabilityTransportContext = {
  isLoopback: false,
  isTls: true,
  relayVerified: false,
  peerVerified: false,
};

const downgradedHeaderTransport: PortabilityTransportContext = {
  isLoopback: false,
  isTls: true,
  relayVerified: true,
  peerVerified: true,
  transportHeader: "http",
};

const fullInteractiveCaller = (
  scopes: ReadonlyArray<AuthEnvironmentScope>,
  overrides?: Partial<PortabilityCallerContext>,
): PortabilityCallerContext => ({
  subject: "browser-session-user",
  callerKind: "interactive_user",
  scopes,
  interactiveConfirmed: true,
  environmentId: ENV_HOST,
  ...overrides,
});

const validExportConfigInput = {
  selections: [{ instanceId: "codex-main", includeSettings: true }],
};

const validExportSecretInput = {
  selections: [{ instanceId: "codex-main", includeSettings: true, includeCredential: true }],
  password: SYNTHETIC_PASSWORD,
};

const validExportSecretRefInput = {
  selections: [
    { instanceId: "opencode-main", includeSettings: true, includeSecretReferences: true },
  ],
  password: SYNTHETIC_PASSWORD,
};

const validInspectInput = {
  archiveBytesBase64: "ZW5jcnlwdGVkLWFyY2hpdmU=",
  password: SYNTHETIC_PASSWORD,
};

const validCancelReviewInput = {
  reviewId: PortabilityReviewId.make("rev-1"),
};

const validCommitInput = (warmUp?: {
  readonly mapPreferences?: boolean;
  readonly enableAutomation?: boolean;
  readonly replaceSharedPrompt?: boolean;
}) => ({
  operationId: PortabilityOperationId.make("op-1"),
  reviewId: PortabilityReviewId.make("rev-1"),
  expectedBinding: {
    sessionId: "sess-1",
    destinationEnvironmentId: ENV_HOST,
    archiveDigest: DIGEST_A,
    instanceRevisions: { "codex-main": 1 },
  },
  decisions: [
    {
      archiveLocalId: PortabilityArchiveLocalId.make("acc-1"),
      resolution: "import_as_new" as const,
    },
  ],
  ...(warmUp === undefined ? {} : { warmUp }),
});

const validPrepareHandoffInput = {
  sourceEnvironmentId: ENV_HOST,
  destinationEnvironmentId: ENV_CONSUMER,
  sourceInstanceId: "codex-main",
  authMethodId: "chatgpt",
};

const validConfirmHandoffInput = {
  transferId: PortabilityTransferId.make("xfer-1"),
  confirmationDigest: DIGEST_A,
  acceptedSourceImpact: true as const,
  decision: "confirm" as const,
};

const validRequestGrantInput = {
  hostEnvironmentId: ENV_HOST,
  hostInstanceIds: ["claude-work"],
  requestedExecutionModes: ["host", "local_host_auth"],
  requestedScopes: [AuthOrchestrationOperateScope],
};

const validDecideGrantInput = (approvedScopes: ReadonlyArray<AuthEnvironmentScope> = []) => ({
  grantId: LinkedAccountGrantId.make("grant-1"),
  approved: true,
  approvedExecutionModes: ["host", "local_host_auth"],
  approvedScopes,
});

const validRevokeGrantInput = {
  grantId: LinkedAccountGrantId.make("grant-1"),
};

const validUnlinkInput = (offline = false) => ({
  grantId: LinkedAccountGrantId.make("grant-1"),
  offline,
});

const validGrantIdInput = {
  grantId: LinkedAccountGrantId.make("grant-1"),
};

describe("PortabilityAuthorization", () => {
  describe("scope intersection", () => {
    it("intersects caller, host policy, peer, and optional grant scopes without widening", () => {
      const caller = [
        AuthProvidersManageScope,
        AuthAccessWriteScope,
        AuthOrchestrationOperateScope,
        AuthFilesystemReadScope,
      ];
      const hostPolicy = [
        AuthProvidersManageScope,
        AuthOrchestrationOperateScope,
        AuthFilesystemReadScope,
      ];
      const peer = [AuthProvidersManageScope, AuthAccessWriteScope, AuthOrchestrationOperateScope];
      const grant = [AuthOrchestrationOperateScope, AuthDiagnosticsReadScope];

      expect(intersectPortabilityScopes(caller, hostPolicy, peer)).toEqual([
        AuthProvidersManageScope,
        AuthOrchestrationOperateScope,
      ]);
      expect(intersectPortabilityScopes(caller, hostPolicy, peer, grant)).toEqual([
        AuthOrchestrationOperateScope,
      ]);
      expect(intersectPortabilityScopes(caller, hostPolicy, peer, [])).toEqual([]);
    });
  });

  describe("independent scope enforcement", () => {
    it.effect("rejects missing providers:manage on portability and grant management ops", () =>
      Effect.gen(function* () {
        const cases: ReadonlyArray<{ readonly method: string; readonly input: unknown }> = [
          { method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility, input: {} },
          { method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive, input: validExportConfigInput },
          { method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive, input: validInspectInput },
          { method: PROVIDER_PORTABILITY_WS_METHODS.cancelReview, input: validCancelReviewInput },
          { method: PROVIDER_PORTABILITY_WS_METHODS.commitImport, input: validCommitInput() },
          {
            method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
            input: validPrepareHandoffInput,
          },
          {
            method: PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
            input: validConfirmHandoffInput,
          },
          {
            method: PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
            input: validRequestGrantInput,
          },
          {
            method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
            input: validDecideGrantInput(),
          },
          {
            method: PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant,
            input: validRevokeGrantInput,
          },
          {
            method: PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
            input: validUnlinkInput(true),
          },
        ];

        for (const testCase of cases) {
          const error = yield* authorizePortabilityOperation({
            method: testCase.method,
            input: testCase.input,
            caller: fullInteractiveCaller([
              AuthAccessWriteScope,
              AuthOrchestrationReadScope,
              AuthOrchestrationOperateScope,
              AuthSettingsWriteScope,
            ]),
            transport: loopbackTransport,
          }).pipe(Effect.flip);

          expect(error._tag).toBe("PortabilityError");
          expect(error.reason).toBe("unauthorized");
          expect(error.message).toContain(AuthProvidersManageScope);
        }
      }),
    );

    it.effect(
      "rejects missing access:write on credential export, secret-ref export, handoff, grant ops, and online unlink",
      () =>
        Effect.gen(function* () {
          const requiresAccessWrite: ReadonlyArray<{
            readonly method: string;
            readonly input: unknown;
          }> = [
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: validExportSecretInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: validExportSecretRefInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
              input: validPrepareHandoffInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
              input: validConfirmHandoffInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
              input: validRequestGrantInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
              input: validDecideGrantInput(),
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant,
              input: validRevokeGrantInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
              input: validUnlinkInput(false),
            },
          ];

          for (const testCase of requiresAccessWrite) {
            const error = yield* authorizePortabilityOperation({
              method: testCase.method,
              input: testCase.input,
              caller: fullInteractiveCaller([
                AuthProvidersManageScope,
                AuthOrchestrationOperateScope,
              ]),
              transport: loopbackTransport,
            }).pipe(Effect.flip);

            expect(error.reason).toBe("unauthorized");
            expect(error.message).toContain(AuthAccessWriteScope);
          }

          // Config-only export and offline unlink do not require access:write.
          const configExport = yield* authorizePortabilityOperation({
            method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
            input: validExportConfigInput,
            caller: fullInteractiveCaller([AuthProvidersManageScope]),
            transport: loopbackTransport,
          });
          expect(configExport.requiredScopes).toEqual([AuthProvidersManageScope]);

          const offlineUnlink = yield* authorizePortabilityOperation({
            method: PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
            input: validUnlinkInput(true),
            caller: fullInteractiveCaller([AuthProvidersManageScope]),
            transport: loopbackTransport,
          });
          expect(offlineUnlink.requiredScopes).toEqual([AuthProvidersManageScope]);
        }),
    );

    it.effect(
      "requires every delegated scope in approvedScopes on decideGrant and fails closed on invalid input",
      () =>
        Effect.gen(function* () {
          const delegated = [AuthOrchestrationOperateScope, AuthFilesystemReadScope] as const;
          const input = validDecideGrantInput(delegated);

          const missingOperate = yield* authorizePortabilityOperation({
            method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
            input,
            caller: fullInteractiveCaller([
              AuthProvidersManageScope,
              AuthAccessWriteScope,
              AuthFilesystemReadScope,
            ]),
            transport: loopbackTransport,
          }).pipe(Effect.flip);
          expect(missingOperate.reason).toBe("unauthorized");
          expect(missingOperate.message).toContain(AuthOrchestrationOperateScope);

          const missingFsRead = yield* authorizePortabilityOperation({
            method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
            input,
            caller: fullInteractiveCaller([
              AuthProvidersManageScope,
              AuthAccessWriteScope,
              AuthOrchestrationOperateScope,
            ]),
            transport: loopbackTransport,
          }).pipe(Effect.flip);
          expect(missingFsRead.reason).toBe("unauthorized");
          expect(missingFsRead.message).toContain(AuthFilesystemReadScope);

          const permitted = yield* authorizePortabilityOperation({
            method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
            input,
            caller: fullInteractiveCaller([
              AuthProvidersManageScope,
              AuthAccessWriteScope,
              ...delegated,
            ]),
            transport: loopbackTransport,
          });
          expect(permitted.requiredScopes).toEqual([
            AuthProvidersManageScope,
            AuthAccessWriteScope,
            ...delegated,
          ]);

          for (const badInput of [
            undefined,
            null,
            {},
            { grantId: "grant-1", approved: true, approvedScopes: ["not:a:valid:scope"] },
          ]) {
            const invalidErr = yield* authorizePortabilityOperation({
              method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
              input: badInput,
              caller: fullInteractiveCaller([AuthProvidersManageScope, AuthAccessWriteScope]),
              transport: loopbackTransport,
            }).pipe(Effect.flip);
            expect(invalidErr.reason).toBe("unauthorized");
          }

          expect(() =>
            clientRpcRequiredScopes(PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant, {
              grantId: "grant-1",
              approved: true,
              approvedScopes: ["bogus:scope"],
            }),
          ).toThrow();
        }),
    );

    it.effect(
      "requires orchestration:operate on warm-up automation, shared prompt replacement, execution disclosure, and local model run",
      () =>
        Effect.gen(function* () {
          const needsOperate: ReadonlyArray<{ readonly method: string; readonly input: unknown }> =
            [
              {
                method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
                input: validCommitInput({ mapPreferences: true, enableAutomation: true }),
              },
              {
                method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
                input: validCommitInput({ mapPreferences: true, replaceSharedPrompt: true }),
              },
              {
                method: PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
                input: validGrantIdInput,
              },
              {
                method: PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
                input: validGrantIdInput,
              },
            ];

          for (const testCase of needsOperate) {
            const error = yield* authorizePortabilityOperation({
              method: testCase.method,
              input: testCase.input,
              caller: fullInteractiveCaller([
                AuthProvidersManageScope,
                AuthAccessWriteScope,
                AuthOrchestrationReadScope,
              ]),
              transport: loopbackTransport,
            }).pipe(Effect.flip);
            expect(error.reason).toBe("unauthorized");
            expect(error.message).toContain(AuthOrchestrationOperateScope);
          }

          // Mapping warm-up preferences without enabling automation or replacing prompt needs only providers:manage.
          const safeCommit = yield* authorizePortabilityOperation({
            method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
            input: validCommitInput({
              mapPreferences: true,
              enableAutomation: false,
              replaceSharedPrompt: false,
            }),
            caller: fullInteractiveCaller([AuthProvidersManageScope]),
            transport: loopbackTransport,
          });
          expect(safeCommit.requiredScopes).toEqual([AuthProvidersManageScope]);
        }),
    );

    it.effect("enforces scope narrowing across caller, host policy, peer, and grant scopes", () =>
      Effect.gen(function* () {
        const deniedByPeer = yield* authorizePortabilityOperation({
          method: PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
          input: validGrantIdInput,
          caller: fullInteractiveCaller([AuthOrchestrationOperateScope], {
            hostPolicyScopes: [AuthOrchestrationOperateScope],
            peerScopes: [AuthOrchestrationReadScope],
            grantScopes: [AuthOrchestrationOperateScope],
          }),
          transport: loopbackTransport,
        }).pipe(Effect.flip);
        expect(deniedByPeer.reason).toBe("unauthorized");
        expect(deniedByPeer.message).toContain(AuthOrchestrationOperateScope);
      }),
    );
  });

  describe("mcp-client and automated caller boundaries", () => {
    it.effect(
      "rejects mcp-client and automated callers on self-approval, credential export, archive inspection, and mutations",
      () =>
        Effect.gen(function* () {
          const allAdminScopes: ReadonlyArray<AuthEnvironmentScope> = [
            AuthProvidersManageScope,
            AuthAccessWriteScope,
            AuthOrchestrationReadScope,
            AuthOrchestrationOperateScope,
          ];
          const automatedCallers: ReadonlyArray<PortabilityCallerContext> = [
            { subject: "mcp-client", callerKind: "mcp_client", scopes: allAdminScopes },
            { subject: "scheduled-task", callerKind: "scheduled_task", scopes: allAdminScopes },
            { isAutomated: true, scopes: allAdminScopes, interactiveConfirmed: true },
          ];

          const forbiddenForAutomation: ReadonlyArray<{
            readonly method: string;
            readonly input: unknown;
          }> = [
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
              input: validDecideGrantInput(),
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: validExportSecretInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: validExportConfigInput,
            },
            { method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive, input: validInspectInput },
            { method: PROVIDER_PORTABILITY_WS_METHODS.commitImport, input: validCommitInput() },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
              input: validConfirmHandoffInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant,
              input: validRevokeGrantInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
              input: validUnlinkInput(true),
            },
            { method: PROVIDER_PORTABILITY_WS_METHODS.cancelReview, input: validCancelReviewInput },
          ];

          for (const caller of automatedCallers) {
            for (const testCase of forbiddenForAutomation) {
              const error = yield* authorizePortabilityOperation({
                method: testCase.method,
                input: testCase.input,
                caller,
                transport: loopbackTransport,
              }).pipe(Effect.flip);
              expect(error.reason).toBe("unauthorized");
            }
          }

          // Permitted automated flows: redacted status, permitted linked execution, and review initiation.
          const allowedForAutomation: ReadonlyArray<{
            readonly method: string;
            readonly input: unknown;
          }> = [
            { method: PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts, input: {} },
            { method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility, input: {} },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
              input: validGrantIdInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
              input: validGrantIdInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
              input: validRequestGrantInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
              input: validPrepareHandoffInput,
            },
          ];

          for (const testCase of allowedForAutomation) {
            const decision = yield* authorizePortabilityOperation({
              method: testCase.method,
              input: testCase.input,
              caller: { subject: "mcp-client", callerKind: "mcp_client", scopes: allAdminScopes },
              transport: verifiedTlsTransport,
            });
            expect(decision.isAutomatedCaller).toBe(true);
          }
        }),
    );

    it.effect("requires private interactive confirmation on privileged interactive actions", () =>
      Effect.gen(function* () {
        const error = yield* authorizePortabilityOperation({
          method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
          input: validDecideGrantInput(),
          caller: fullInteractiveCaller([AuthProvidersManageScope, AuthAccessWriteScope], {
            interactiveConfirmed: false,
          }),
          transport: loopbackTransport,
        }).pipe(Effect.flip);
        expect(error.reason).toBe("unauthorized");
        expect(error.message).toContain("interactive");
      }),
    );

    it.effect("rejects secret fields and Redacted values in automated results", () =>
      Effect.gen(function* () {
        const clean = yield* assertNoSecretsInAutomatedResult({
          environmentId: ENV_HOST,
          accounts: [{ instanceId: "codex", disposition: "independent_reusable" }],
        });
        expect(clean.environmentId).toBe(ENV_HOST);

        const forbiddenErr = yield* assertNoSecretsInAutomatedResult({
          nested: { apiKey: SYNTHETIC_SECRET_TOKEN },
        }).pipe(Effect.flip);
        expect(forbiddenErr.reason).toBe("unauthorized");
        expect(JSON.stringify(forbiddenErr)).not.toContain(SYNTHETIC_SECRET_TOKEN);

        const redactedErr = yield* assertNoSecretsInAutomatedResult({
          note: Redacted.make(SYNTHETIC_PASSWORD),
        }).pipe(Effect.flip);
        expect(redactedErr.reason).toBe("unauthorized");
        expect(JSON.stringify(redactedErr)).not.toContain(SYNTHETIC_PASSWORD);
      }),
    );
  });

  describe("confidential and verified transport enforcement", () => {
    it("allows loopback and verified TLS or relay routes, and rejects plaintext or unverified non-loopback routes", () => {
      expect(isConfidentialVerifiedTransport(loopbackTransport)).toBe(true);
      expect(isConfidentialVerifiedTransport(verifiedTlsTransport)).toBe(true);
      expect(isConfidentialVerifiedTransport(verifiedRelayTransport)).toBe(true);
      expect(isConfidentialVerifiedTransport(plaintextNonLoopbackTransport)).toBe(false);
      expect(isConfidentialVerifiedTransport(unverifiedTlsTransport)).toBe(false);
      expect(isConfidentialVerifiedTransport(downgradedHeaderTransport)).toBe(false);
    });

    it.effect(
      "rejects unverified or plaintext non-loopback routes on secret-bearing operations",
      () =>
        Effect.gen(function* () {
          const secretOps: ReadonlyArray<{ readonly method: string; readonly input: unknown }> = [
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: validExportSecretInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: validExportSecretRefInput,
            },
            { method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive, input: validInspectInput },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
              input: validPrepareHandoffInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
              input: validConfirmHandoffInput,
            },
          ];
          const caller = fullInteractiveCaller([AuthProvidersManageScope, AuthAccessWriteScope]);

          for (const op of secretOps) {
            for (const badTransport of [
              plaintextNonLoopbackTransport,
              unverifiedTlsTransport,
              downgradedHeaderTransport,
            ]) {
              const error = yield* authorizePortabilityOperation({
                method: op.method,
                input: op.input,
                caller,
                transport: badTransport,
              }).pipe(Effect.flip);
              expect(error.reason).toBe("insecure_transport");
            }

            for (const goodTransport of [
              loopbackTransport,
              verifiedTlsTransport,
              verifiedRelayTransport,
            ]) {
              const decision = yield* authorizePortabilityOperation({
                method: op.method,
                input: op.input,
                caller,
                transport: goodTransport,
              });
              expect(decision.isSecretBearing).toBe(true);
            }
          }
        }),
    );
  });

  describe("onward delegation prevention", () => {
    it.effect(
      "rejects consumer attempts to issue, approve, or hand off a linked account it does not host",
      () =>
        Effect.gen(function* () {
          const caller = fullInteractiveCaller([AuthProvidersManageScope, AuthAccessWriteScope]);

          const linkedTargetErr = yield* authorizePortabilityOperation({
            method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
            input: validDecideGrantInput(),
            caller,
            transport: loopbackTransport,
            targetAccount: { isLinkedAccount: true, hostEnvironmentId: ENV_HOST },
          }).pipe(Effect.flip);
          expect(linkedTargetErr.reason).toBe("unauthorized");

          const wrongHostErr = yield* authorizePortabilityOperation({
            method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
            input: validDecideGrantInput(),
            caller: fullInteractiveCaller([AuthProvidersManageScope, AuthAccessWriteScope], {
              environmentId: ENV_CONSUMER,
            }),
            transport: loopbackTransport,
            targetAccount: { isLinkedAccount: false, hostEnvironmentId: ENV_HOST },
          }).pipe(Effect.flip);
          expect(wrongHostErr.reason).toBe("unauthorized");

          const flagAttemptErr = yield* authorizePortabilityOperation({
            method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
            input: { ...validDecideGrantInput(), allowOnwardDelegation: true },
            caller,
            transport: loopbackTransport,
          }).pipe(Effect.flip);
          expect(flagAttemptErr.reason).toBe("unauthorized");

          const requestOnwardErr = yield* authorizePortabilityOperation({
            method: PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
            input: validRequestGrantInput,
            caller,
            transport: loopbackTransport,
            targetAccount: { isLinkedAccount: true, hostEnvironmentId: ENV_HOST },
          }).pipe(Effect.flip);
          expect(requestOnwardErr.reason).toBe("unauthorized");
        }),
    );
  });

  describe("client/server scope parity and secret redaction in errors", () => {
    it("matches clientRpcRequiredScopes with server requiredScopesForRpcCall for every portability method", () => {
      const sampleInputs: ReadonlyArray<{ readonly method: string; readonly input: unknown }> = [
        { method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility, input: {} },
        { method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive, input: validExportConfigInput },
        { method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive, input: validExportSecretInput },
        { method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive, input: validExportSecretRefInput },
        { method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive, input: validInspectInput },
        { method: PROVIDER_PORTABILITY_WS_METHODS.cancelReview, input: validCancelReviewInput },
        { method: PROVIDER_PORTABILITY_WS_METHODS.commitImport, input: validCommitInput() },
        {
          method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
          input: validCommitInput({ enableAutomation: true }),
        },
        {
          method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
          input: validCommitInput({ replaceSharedPrompt: true }),
        },
        { method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff, input: validPrepareHandoffInput },
        { method: PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff, input: validConfirmHandoffInput },
        { method: PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts, input: {} },
        {
          method: PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
          input: validRequestGrantInput,
        },
        {
          method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
          input: validDecideGrantInput([AuthOrchestrationOperateScope, AuthFilesystemReadScope]),
        },
        { method: PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant, input: validRevokeGrantInput },
        {
          method: PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
          input: validUnlinkInput(false),
        },
        {
          method: PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
          input: validUnlinkInput(true),
        },
        {
          method: PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
          input: validGrantIdInput,
        },
        {
          method: PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
          input: validGrantIdInput,
        },
      ];

      expect(new Set(Object.keys(PORTABILITY_RPC_REQUIRED_SCOPES))).toEqual(
        new Set(Object.values(PROVIDER_PORTABILITY_WS_METHODS)),
      );

      for (const { method, input } of sampleInputs) {
        expect(requiredScopesForRpcCall(method, input)).toEqual(
          clientRpcRequiredScopes(method, input),
        );
        expect(clientRpcRequiredScopes(method, undefined)).toContain(
          requiredScopeForRpcMethod(method),
        );
      }
    });

    it.effect("never echoes synthetic passwords, tokens, or secrets in error responses", () =>
      Effect.gen(function* () {
        const sensitiveInputs = [
          {
            method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
            input: validExportSecretInput,
            transport: plaintextNonLoopbackTransport,
          },
          {
            method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
            input: { archiveBytesBase64: "ZW5jcnlwdGVk", password: SYNTHETIC_PASSWORD },
            transport: unverifiedTlsTransport,
          },
          {
            method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
            input: { archiveBytesBase64: "ZW5jcnlwdGVk", password: "short" },
            transport: loopbackTransport,
          },
          {
            method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
            input: {
              selections: [{ instanceId: "codex-main", includeCredential: true }],
              password: SYNTHETIC_SECRET_TOKEN,
            },
            transport: loopbackTransport,
          },
        ] as const;

        for (const scenario of sensitiveInputs) {
          const error = yield* authorizePortabilityOperation({
            method: scenario.method,
            input: scenario.input,
            caller: fullInteractiveCaller([]),
            transport: scenario.transport,
          }).pipe(Effect.flip);

          const serialized = JSON.stringify(error);
          expect(serialized).not.toContain(SYNTHETIC_PASSWORD);
          expect(serialized).not.toContain(SYNTHETIC_SECRET_TOKEN);
          expect(serialized).not.toContain("ZW5jcnlwdGVk");
          expect(error.cause).toBeUndefined();
        }
      }),
    );
  });
});
