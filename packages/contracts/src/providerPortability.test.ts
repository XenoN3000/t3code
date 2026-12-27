import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { describe, expect, it } from "vite-plus/test";

import {
  ArchiveDigest,
  FORBIDDEN_PORTABILITY_SECRET_KEYS,
  LinkedAccountGrantId,
  LinkedAccountGrantStatus,
  LinkedAccountsListResult,
  LinkedExecutionLocationDisclosure,
  LinkedLocalModelRunAuthorization,
  LinkedProviderAccountGrant,
  LinkedProviderAccountReference,
  PORTABILITY_STRICT_PARSE_OPTIONS,
  PortabilityAccountEligibility,
  PortabilityArchiveEnvelope,
  PortabilityArchiveHeader,
  PortabilityArchiveLocalId,
  PortabilityArchivePayload,
  PortabilityCommitEntryDecision,
  PortabilityCommitInput,
  PortabilityCommitResult,
  PortabilityEligibilityListResult,
  PortabilityEntryOutcomeStatus,
  PortabilityError,
  PortabilityExportAccountSelection,
  PortabilityExportRequest,
  PortabilityExportSecretRequest,
  PortabilityExportStatusResult,
  PortabilityHandoffConfirmInput,
  PortabilityHandoffOutcome,
  PortabilityHandoffReview,
  PortabilityInspectSecretInput,
  PortabilityInspectionReview,
  PortabilityMethodEligibility,
  PortabilityOperationId,
  PortabilityReviewEntry,
  PortabilityReviewId,
  PortabilityTransferId,
  PortabilityWarmUpCommitOptions,
  PortabilityWarmUpEntryPreference,
  PortabilityWarmUpReviewSummary,
  T3_ACCOUNTS_FORMAT_VERSION,
  T3_ACCOUNTS_MAGIC,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  assertNoForbiddenSecretFields,
  decodePortabilityPublicStrict,
} from "./providerPortability.ts";

const DIGEST_A = "a".repeat(64);
const DIGEST_B = "b".repeat(64);
const SALT_B64 = "c2FsdC1ieXRlcy0xMjM0NTY=";
const IV_B64 = "aXYtMTItYnl0ZXMtMTI=";
const TAG_B64 = "YXV0aC10YWctMTYtYnl0ZXM=";

const decodeArchiveHeaderUnknown = Schema.decodeUnknownSync(PortabilityArchiveHeader);
const decodeMethodEligibility = Schema.decodeSync(PortabilityMethodEligibility);
const decodeAccountEligibility = Schema.decodeSync(PortabilityAccountEligibility);
const decodeExportSelection = Schema.decodeSync(PortabilityExportAccountSelection);
const decodeExportRequest = Schema.decodeSync(PortabilityExportRequest);
const decodeWarmUpPreference = Schema.decodeSync(PortabilityWarmUpEntryPreference);
const decodeReviewEntry = Schema.decodeSync(PortabilityReviewEntry);
const decodeWarmUpReviewSummary = Schema.decodeSync(PortabilityWarmUpReviewSummary);
const decodeCommitEntryDecision = Schema.decodeSync(PortabilityCommitEntryDecision);
const decodeWarmUpCommitOptions = Schema.decodeSync(PortabilityWarmUpCommitOptions);
const decodeLinkedGrant = Schema.decodeSync(LinkedProviderAccountGrant);
const decodeLinkedGrantUnknown = Schema.decodeUnknownSync(LinkedProviderAccountGrant);
const decodeExecutionDisclosure = Schema.decodeSync(LinkedExecutionLocationDisclosure);
const decodeExecutionDisclosureUnknown = Schema.decodeUnknownSync(
  LinkedExecutionLocationDisclosure,
);
const decodeLocalRunAuth = Schema.decodeSync(LinkedLocalModelRunAuthorization);
const decodeLocalRunAuthUnknown = Schema.decodeUnknownSync(LinkedLocalModelRunAuthorization);
const decodeExportStatusUnknown = Schema.decodeUnknownSync(PortabilityExportStatusResult);
const decodeExportSecretRequest = Schema.decodeSync(PortabilityExportSecretRequest);
const decodeInspectSecretInput = Schema.decodeSync(PortabilityInspectSecretInput);
const decodeInspectSecretInputUnknown = Schema.decodeUnknownSync(PortabilityInspectSecretInput);
const decodeHandoffConfirmUnknown = Schema.decodeUnknownSync(PortabilityHandoffConfirmInput);

const strictEligibility = decodePortabilityPublicStrict(PortabilityEligibilityListResult);
const strictExportStatus = decodePortabilityPublicStrict(PortabilityExportStatusResult);
const strictReview = decodePortabilityPublicStrict(PortabilityInspectionReview);
const strictOutcome = decodePortabilityPublicStrict(PortabilityCommitResult);
const strictGrant = decodePortabilityPublicStrict(LinkedProviderAccountGrant);

const validHeader = {
  magic: T3_ACCOUNTS_MAGIC,
  version: T3_ACCOUNTS_FORMAT_VERSION,
  kdf: {
    algorithm: "scrypt" as const,
    costN: 32_768,
    blockSizeR: 8,
    parallelizationP: 1,
    keyLengthBytes: 32 as const,
    salt: SALT_B64,
  },
  aead: {
    algorithm: "aes-256-gcm" as const,
    iv: IV_B64,
    authTag: TAG_B64,
  },
  ciphertextLength: 1024,
};

function roundTrip<
  S extends Schema.Top & { readonly DecodingServices: never; readonly EncodingServices: never },
>(schema: S, input: unknown): S["Type"] {
  const decode = Schema.decodeUnknownSync(schema);
  const encode = Schema.encodeSync(schema);
  const decoded = decode(input, PORTABILITY_STRICT_PARSE_OPTIONS);
  const encoded = encode(decoded);
  return decode(encoded, PORTABILITY_STRICT_PARSE_OPTIONS);
}

describe("providerPortability contracts", () => {
  describe("archive framing, version checks, and bounds", () => {
    it("round-trips a valid archive header and envelope", () => {
      const header = roundTrip(PortabilityArchiveHeader, validHeader);
      expect(header.version).toBe(1);
      expect(header.magic).toBe("T3ACCOUNTS");

      const envelope = roundTrip(PortabilityArchiveEnvelope, {
        header: validHeader,
        ciphertext: "ZW5jcnlwdGVkLXBheWxvYWQ=",
      });
      expect(envelope.header.ciphertextLength).toBe(1024);
    });

    it("rejects version mismatches, unknown archive versions, bad magic, and unbounded KDF/payload sizes", () => {
      expect(() =>
        decodeArchiveHeaderUnknown(
          { ...validHeader, version: 2 },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      ).toThrow();
      expect(() =>
        decodeArchiveHeaderUnknown(
          { ...validHeader, version: 0 },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      ).toThrow();
      expect(() =>
        decodeArchiveHeaderUnknown(
          { ...validHeader, version: "1" },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      ).toThrow();
      expect(() =>
        decodeArchiveHeaderUnknown(
          { ...validHeader, magic: "OTHER" },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      ).toThrow();
      expect(() =>
        decodeArchiveHeaderUnknown(
          { ...validHeader, ciphertextLength: T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1 },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      ).toThrow();
      expect(() =>
        decodeArchiveHeaderUnknown(
          {
            ...validHeader,
            kdf: { ...validHeader.kdf, costN: 20_000 },
          },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      ).toThrow();
      expect(() =>
        decodeArchiveHeaderUnknown(
          {
            ...validHeader,
            kdf: { ...validHeader.kdf, salt: "short" },
          },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      ).toThrow();
      expect(() =>
        decodeArchiveHeaderUnknown(
          {
            ...validHeader,
            kdf: { ...validHeader.kdf, costN: 131_072, blockSizeR: 16, parallelizationP: 4 },
          },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      ).toThrow();
      expect(() =>
        decodeArchiveHeaderUnknown(
          { ...validHeader, displayName: "Should Not Be In Public Header" },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      ).toThrow();
    });
  });

  describe("omitted optional fields decode cleanly with conservative defaults", () => {
    it("applies conservative defaults across eligibility, selection, review, commit, and linked schemas", () => {
      const method = decodeMethodEligibility({
        methodId: "api-key",
        methodName: "API Key",
        credentialOwner: "t3",
        disposition: "independent_reusable",
      });
      expect(method).toEqual({
        methodId: "api-key",
        methodName: "API Key",
        credentialOwner: "t3",
        disposition: "independent_reusable",
        canExportConfig: true,
        canExportCredential: false,
        canExportSecretReference: false,
        requiresSingleOwnerHandoff: false,
        supportedExecutionModes: [],
        reasons: [],
        fallbackAlternatives: [],
      });

      const account = decodeAccountEligibility({
        instanceId: "codex",
        driver: "codex",
        displayName: "Codex",
        disposition: "config_only",
      });
      expect(account.canExportConfig).toBe(true);
      expect(account.canExportCredential).toBe(false);
      expect(account.canExportSecretReference).toBe(false);
      expect(account.canIncludeWarmUp).toBe(false);
      expect(account.hasEndpointReviewItem).toBe(false);
      expect(account.hasVaultReference).toBe(false);
      expect(account.supportedExecutionModes).toEqual([]);
      expect(account.methods).toEqual([]);

      const selection = decodeExportSelection({
        instanceId: "codex",
      });
      expect(selection).toEqual({
        instanceId: "codex",
        includeSettings: true,
        includeCredential: false,
        includeSecretReferences: false,
        includeFullSession: false,
        includeResolvedVaultSecrets: false,
        includeWarmUpPreference: false,
        includeLinkedHint: false,
      });

      const exportReq = decodeExportRequest({
        selections: [{ instanceId: "codex" }],
      });
      expect(exportReq.includeWarmUpPrompt).toBe(false);
      expect(exportReq.acknowledgePasswordLossWarning).toBe(false);
      expect(exportReq.acknowledgeRotatingSessionWarning).toBe(false);

      const warmUpPref = decodeWarmUpPreference({
        model: "gpt-5",
      });
      expect(warmUpPref).toEqual({
        model: "gpt-5",
        selected: false,
        warmOnStart: false,
        warmEvery5h: false,
      });

      const reviewEntry = decodeReviewEntry({
        archiveLocalId: "entry-1",
        driver: "codex",
        displayName: "Codex",
        disposition: "config_only",
        compatibility: "compatible",
        conflictStatus: "none",
      });
      expect(reviewEntry.defaultResolution).toBe("skip");
      expect(reviewEntry.allowedResolutions).toEqual(["skip"]);
      expect(reviewEntry.hasCredential).toBe(false);
      expect(reviewEntry.hasWarmUpPreference).toBe(false);

      const warmUpSummary = decodeWarmUpReviewSummary({});
      expect(warmUpSummary).toEqual({
        hasSharedPrompt: false,
        sharedPromptDiffersFromDestination: false,
        entryCount: 0,
        replaceSharedPromptDefault: false,
        enableAutomationDefault: false,
      });

      const commitDecision = decodeCommitEntryDecision({
        archiveLocalId: "entry-1",
        resolution: "skip",
      });
      expect(commitDecision.allowDisabledConfigOnly).toBe(false);
      expect(commitDecision.includeWarmUpPreference).toBe(false);
      expect(commitDecision.approvedEndpointOrigins).toEqual([]);
      expect(commitDecision.approvedVaultReferences).toEqual([]);

      const warmUpCommit = decodeWarmUpCommitOptions({});
      expect(warmUpCommit).toEqual({
        mapPreferences: false,
        enableAutomation: false,
        replaceSharedPrompt: false,
      });

      const grant = decodeLinkedGrant({
        grantId: "grant-1",
        hostEnvironmentId: "env-host",
        hostInstanceId: "claude-work",
        driver: "claudeCode",
        consumer: { environmentId: "env-laptop" },
        bindingGeneration: 1,
        allowedExecutionModes: ["host", "local_host_auth"],
        scopes: ["orchestration:operate"],
        status: "active",
        grantedAt: "2026-12-26T10:00:00.000Z",
        expiresAt: null,
      });
      expect(grant.allowOnwardDelegation).toBe(false);

      const disclosure = decodeExecutionDisclosure({
        grantId: "grant-1",
        selectedMode: "local_host_auth",
        availableModes: ["host", "local_host_auth"],
        hostEnvironmentId: "env-host",
        executionEnvironmentId: "env-laptop",
        checkoutLocation: "consumer_workspace",
        modelExchangeFlowDescription: "Prompts and tool results travel via the host router.",
      });
      expect(disclosure.credentialsRemainOnHost).toBe(true);
      expect(disclosure.alternatives).toEqual([]);

      const localRunAuth = decodeLocalRunAuth({
        grantId: "grant-1",
        hostEnvironmentId: "env-host",
        consumerEnvironmentId: "env-laptop",
        hostInstanceId: "claude-work",
        bindingGeneration: 1,
        runId: "run-1",
        threadId: "thread-1",
        driver: "claudeCode",
        approvedModel: "claude-sonnet-4-5",
        executionMode: "local_host_auth",
        maxStreamingBytes: 1_048_576,
        issuedAt: "2026-12-26T10:00:00.000Z",
        expiresAt: "2026-12-26T11:00:00.000Z",
      });
      expect(localRunAuth.allowArbitraryUrls).toBe(false);
      expect(localRunAuth.allowHeaderForwarding).toBe(false);
      expect(localRunAuth.cancelled).toBe(false);
    });
  });

  describe("secret-redaction invariant and strict decoding", () => {
    const publicEligibilityPayload = {
      environmentId: "env-1",
      accounts: [
        {
          instanceId: "codex",
          driver: "codex",
          displayName: "Codex",
          disposition: "independent_reusable",
        },
      ],
    };

    const publicExportStatusPayload = {
      operationId: "op-1",
      environmentId: "env-1",
      formatVersion: 1,
      archiveDigest: DIGEST_A,
      exportedAt: "2026-12-26T10:00:00.000Z",
      byteLength: 512,
      entryCount: 1,
      entries: [
        {
          archiveLocalId: "entry-1",
          sourceInstanceId: "codex",
          driver: "codex",
          displayName: "Codex",
          includedSettings: true,
          includedCredential: true,
          disposition: "independent_reusable",
        },
      ],
      containsCredentials: true,
    };

    const publicReviewPayload = {
      reviewId: "rev-1",
      formatVersion: 1,
      binding: {
        sessionId: "sess-1",
        destinationEnvironmentId: "env-2",
        archiveDigest: DIGEST_A,
        instanceRevisions: { codex: 3 },
      },
      inspectedAt: "2026-12-26T10:00:00.000Z",
      expiresAt: "2026-12-26T10:15:00.000Z",
      entries: [
        {
          archiveLocalId: "entry-1",
          driver: "codex",
          displayName: "Codex",
          disposition: "independent_reusable",
          compatibility: "compatible",
          conflictStatus: "none",
        },
      ],
      status: "active",
    };

    const publicOutcomePayload = {
      operationId: "op-1",
      reviewId: "rev-1",
      environmentId: "env-2",
      committedAt: "2026-12-26T10:01:00.000Z",
      outcomes: [
        {
          archiveLocalId: "entry-1",
          driver: "codex",
          status: "imported",
          resolution: "import_as_new",
          committedInstanceId: "codex-imported",
        },
      ],
    };

    const publicGrantPayload = {
      grantId: "grant-1",
      hostEnvironmentId: "env-host",
      hostInstanceId: "claude-work",
      driver: "claudeCode",
      consumer: { environmentId: "env-laptop" },
      bindingGeneration: 1,
      allowedExecutionModes: ["host"],
      scopes: ["orchestration:operate"],
      status: "active",
      grantedAt: "2026-12-26T10:00:00.000Z",
      expiresAt: null,
    };

    it("rejects forbidden secret keys under strict decoding and strips them from default projections", () => {
      for (const secretKey of FORBIDDEN_PORTABILITY_SECRET_KEYS) {
        expect(() =>
          strictEligibility({ ...publicEligibilityPayload, [secretKey]: "leaked-value" }),
        ).toThrow();
        expect(() =>
          strictExportStatus({ ...publicExportStatusPayload, [secretKey]: "leaked-value" }),
        ).toThrow();
        expect(() =>
          strictReview({
            ...publicReviewPayload,
            entries: [{ ...publicReviewPayload.entries[0]!, [secretKey]: "leaked-value" }],
          }),
        ).toThrow();
        expect(() =>
          strictOutcome({
            ...publicOutcomePayload,
            outcomes: [{ ...publicOutcomePayload.outcomes[0]!, [secretKey]: "leaked-value" }],
          }),
        ).toThrow();
        expect(() => strictGrant({ ...publicGrantPayload, [secretKey]: "leaked-value" })).toThrow();

        // Default struct decode must also strip unknown secret fields so they never leak.
        const strippedExport = decodeExportStatusUnknown({
          ...publicExportStatusPayload,
          [secretKey]: "leaked-value",
        });
        expect(Object.hasOwn(strippedExport, secretKey)).toBe(false);
      }

      // Nested forbidden secret field inside an archive payload's portableOptions record is also rejected.
      expect(() =>
        assertNoForbiddenSecretFields({
          settings: { portableOptions: { apiKey: "sk-live-123" } },
        }),
      ).toThrow();
    });

    it("redacts passwords in interactive secret-bearing request schemas and enforces security invariants", () => {
      const exportSecret = decodeExportSecretRequest({
        selections: [{ instanceId: "codex", includeCredential: true }],
        password: "correct-horse-battery",
      });
      expect(JSON.stringify(exportSecret)).not.toContain("correct-horse-battery");
      expect(Redacted.value(exportSecret.password)).toBe("correct-horse-battery");

      const inspectSecret = decodeInspectSecretInput({
        archiveBytesBase64: "ZW5jcnlwdGVk",
        password: "correct-horse-battery",
      });
      expect(JSON.stringify(inspectSecret)).not.toContain("correct-horse-battery");
      expect(Redacted.value(inspectSecret.password)).toBe("correct-horse-battery");

      expect(() =>
        decodeInspectSecretInputUnknown({
          archiveBytesBase64: "ZW5jcnlwdGVk",
          password: "short",
        }),
      ).toThrow();

      expect(() =>
        decodeLinkedGrantUnknown({
          ...publicGrantPayload,
          allowOnwardDelegation: true,
        }),
      ).toThrow();

      expect(() =>
        decodeLocalRunAuthUnknown({
          grantId: "grant-1",
          hostEnvironmentId: "env-host",
          consumerEnvironmentId: "env-laptop",
          hostInstanceId: "claude-work",
          bindingGeneration: 1,
          runId: "run-1",
          threadId: "thread-1",
          driver: "claudeCode",
          approvedModel: "claude-sonnet-4-5",
          executionMode: "local_host_auth",
          maxStreamingBytes: 65_536,
          allowArbitraryUrls: true,
          issuedAt: "2026-12-26T10:00:00.000Z",
          expiresAt: "2026-12-26T11:00:00.000Z",
        }),
      ).toThrow();

      expect(() =>
        decodeLocalRunAuthUnknown({
          grantId: "grant-1",
          hostEnvironmentId: "env-host",
          consumerEnvironmentId: "env-laptop",
          hostInstanceId: "claude-work",
          bindingGeneration: 1,
          runId: "run-1",
          threadId: "thread-1",
          driver: "claudeCode",
          approvedModel: "claude-sonnet-4-5",
          executionMode: "local_host_auth",
          maxStreamingBytes: 65_536,
          allowHeaderForwarding: true,
          issuedAt: "2026-12-26T10:00:00.000Z",
          expiresAt: "2026-12-26T11:00:00.000Z",
        }),
      ).toThrow();

      expect(() =>
        decodeExecutionDisclosureUnknown({
          grantId: "grant-1",
          selectedMode: "host",
          availableModes: ["host"],
          hostEnvironmentId: "env-host",
          executionEnvironmentId: "env-host",
          checkoutLocation: "host_workspace",
          modelExchangeFlowDescription: "Runs on host.",
          credentialsRemainOnHost: false,
        }),
      ).toThrow();

      expect(() =>
        decodeHandoffConfirmUnknown({
          transferId: "xfer-1",
          confirmationDigest: DIGEST_B,
          acceptedSourceImpact: false,
          decision: "confirm",
        }),
      ).toThrow();
    });
  });

  describe("round-trip encoding and decoding across all schema families", () => {
    it("round-trips eligibility descriptors", () => {
      const result = roundTrip(PortabilityEligibilityListResult, {
        environmentId: "env-1",
        accounts: [
          {
            instanceId: "codex-api",
            driver: "codex",
            displayName: "Codex API",
            authMethodId: "api-key",
            disposition: "independent_reusable",
            canExportConfig: true,
            canExportCredential: true,
            canExportSecretReference: false,
            canIncludeWarmUp: true,
            supportedExecutionModes: ["host"],
            reasons: [
              {
                code: "reusable_credential_supported",
                message: "API key can be restored independently.",
                severity: "info",
              },
            ],
            fallbackAlternatives: [
              {
                kind: "link_account",
                label: "Link host account instead",
                supportedExecutionModes: ["host"],
              },
            ],
            methods: [
              {
                methodId: "api-key",
                methodName: "API Key",
                credentialOwner: "t3",
                disposition: "independent_reusable",
                canExportConfig: true,
                canExportCredential: true,
              },
              {
                methodId: "chatgpt",
                methodName: "ChatGPT Sign-in",
                credentialOwner: "provider",
                disposition: "single_owner_handoff",
                canExportConfig: true,
                canExportCredential: false,
                requiresSingleOwnerHandoff: true,
              },
            ],
            identityHint: { accountEmail: "user@example.com" },
          },
        ],
      });
      expect(result.accounts[0]?.methods).toHaveLength(2);
    });

    it("round-trips decrypted archive payload entries without warm-up timers or history", () => {
      const payload = roundTrip(PortabilityArchivePayload, {
        version: 1,
        exportedAt: "2026-12-26T10:00:00.000Z",
        sourceEnvironmentHint: {
          environmentId: "env-src",
          label: "Workstation",
          os: "linux",
        },
        entries: [
          {
            archiveLocalId: PortabilityArchiveLocalId.make("acc-1"),
            driver: "claudeCode",
            sourceInstanceIdHint: "claude-work",
            authMethodId: "api-key",
            credentialOwner: "t3",
            settings: {
              displayName: "Claude Router",
              enabled: true,
              defaultModel: "claude-sonnet-4-5",
              modelOptions: [{ id: "thinking", value: true }],
              endpoint: { origin: "https://router.example.com", kind: "router" },
              portableOptions: { backend: "anthropic" },
            },
            identityHint: { accountEmail: "dev@example.com" },
            credential: {
              kind: "reusable_secret",
              fields: { apiKey: "sk-synthetic-test" },
            },
            warmUpPreference: {
              model: "claude-sonnet-4-5",
              selected: true,
              warmOnStart: true,
              warmEvery5h: false,
              sortOrder: 0,
            },
          },
          {
            archiveLocalId: PortabilityArchiveLocalId.make("acc-2"),
            driver: "opencode",
            credentialOwner: "vault",
            settings: { displayName: "OpenCode Vault", enabled: true },
            credential: {
              kind: "external_reference",
              reference: { provider: "onepassword", reference: "op://Dev/OpenCode/key" },
              targetField: "apiKey",
              envVarName: "OPENCODE_API_KEY",
            },
            secretReferences: [
              {
                reference: { provider: "onepassword", reference: "op://Dev/OpenCode/key" },
                targetField: "apiKey",
                envVarName: "OPENCODE_API_KEY",
              },
            ],
            linkedAccountHint: {
              hostEnvironmentId: "env-src",
              hostLabel: "Workstation",
              accountHint: "dev@example.com",
              sourceInstanceId: "opencode",
              suggestedModes: ["host", "local_host_auth"],
            },
          },
        ],
        warmUp: { sharedPrompt: "ping" },
      });
      expect(payload.entries).toHaveLength(2);
      expect(payload.warmUp?.sharedPrompt).toBe("ping");
    });

    it("round-trips inspection review, commit input, all outcome statuses, and errors", () => {
      const review = roundTrip(PortabilityInspectionReview, {
        reviewId: PortabilityReviewId.make("rev-123"),
        formatVersion: 1,
        binding: {
          sessionId: "sess-abc",
          destinationEnvironmentId: "env-dest",
          archiveDigest: ArchiveDigest.make(DIGEST_A),
          instanceRevisions: { "claude-work": 4 },
          destinationSettingsRevision: 12,
        },
        inspectedAt: "2026-12-26T10:00:00.000Z",
        expiresAt: "2026-12-26T10:15:00.000Z",
        entries: [
          {
            archiveLocalId: "acc-1",
            driver: "claudeCode",
            displayName: "Claude Router",
            disposition: "independent_reusable",
            compatibility: "compatible_with_setup",
            conflictStatus: "display_name_collision",
            defaultResolution: "skip",
            allowedResolutions: ["skip", "import_as_new", "replace"],
            suggestedTargetInstanceId: "claude-work",
            suggestedNewInstanceId: "claude-work-2",
            suggestedDisplayName: "Claude Router (2)",
            hasCredential: true,
            hasWarmUpPreference: true,
            unavailableModels: ["claude-legacy"],
            endpointReviewItems: [
              {
                endpointOrigin: "https://router.example.com",
                kind: "router",
                requiresExplicitApproval: true,
                approved: false,
                warning: "External router will receive model prompts.",
              },
            ],
            vaultReviewItems: [
              {
                secretProvider: "onepassword",
                referencePath: "op://Dev/OpenCode/key",
                targetField: "apiKey",
                availableOnDestination: false,
                requiresExplicitBinding: true,
                approved: false,
              },
            ],
          },
        ],
        warmUp: {
          hasSharedPrompt: true,
          sharedPromptDiffersFromDestination: true,
          entryCount: 1,
        },
        status: "active",
      });
      expect(review.entries[0]?.endpointReviewItems).toHaveLength(1);

      const commitInput = roundTrip(PortabilityCommitInput, {
        operationId: PortabilityOperationId.make("op-123"),
        reviewId: "rev-123",
        expectedBinding: {
          sessionId: "sess-abc",
          destinationEnvironmentId: "env-dest",
          archiveDigest: DIGEST_A,
          instanceRevisions: { "claude-work": 4 },
        },
        decisions: [
          {
            archiveLocalId: "acc-1",
            resolution: "import_as_new",
            targetInstanceId: "claude-work-2",
            displayName: "Claude Router (2)",
            approvedEndpointOrigins: ["https://router.example.com"],
            includeWarmUpPreference: true,
          },
        ],
        warmUp: {
          mapPreferences: true,
          enableAutomation: false,
          replaceSharedPrompt: false,
        },
      });
      expect(commitInput.decisions).toHaveLength(1);

      const allOutcomeStatuses = PortabilityEntryOutcomeStatus.literals;
      const commitResult = roundTrip(PortabilityCommitResult, {
        operationId: "op-123",
        reviewId: "rev-123",
        environmentId: "env-dest",
        replayedFromIdempotency: true,
        committedAt: "2026-12-26T10:02:00.000Z",
        outcomes: allOutcomeStatuses.map((status, index) => ({
          archiveLocalId: `acc-${index}`,
          driver: "codex",
          status,
          resolution:
            status === "replaced" ? "replace" : status === "skipped" ? "skip" : "import_as_new",
          ...(status === "failed"
            ? {
                error: {
                  code: "validation_failed",
                  message: "Credential rejected by provider check.",
                  retryable: true,
                },
              }
            : {}),
        })),
        warmUpSummary: {
          mappedEntries: [
            {
              archiveLocalId: "acc-0",
              committedInstanceId: "claude-work-2",
              model: "claude-sonnet-4-5",
              selected: false,
              warmOnStart: false,
              warmEvery5h: false,
            },
          ],
          skippedCount: 1,
          sharedPromptUpdated: false,
          automationEnabled: false,
        },
      });
      expect(commitResult.outcomes.map((outcome) => outcome.status)).toEqual([
        ...allOutcomeStatuses,
      ]);

      const err = new PortabilityError({
        reason: "stale_review",
        message: "Destination account changed after review.",
        retryable: true,
      });
      expect(err.reason).toBe("stale_review");
    });

    it("round-trips linked grants, references, execution disclosure, local run auth, and handoff confirmation", () => {
      const allGrantStatuses = LinkedAccountGrantStatus.literals;
      const list = roundTrip(LinkedAccountsListResult, {
        environmentId: "env-host",
        hostedGrants: allGrantStatuses.map((status, index) => ({
          grantId: LinkedAccountGrantId.make(`grant-${index}`),
          hostEnvironmentId: "env-host",
          hostLabel: "VPS Host",
          hostInstanceId: "claude-work",
          driver: "claudeCode",
          accountHint: "dev@example.com",
          consumer: { environmentId: "env-laptop", label: "MacBook" },
          bindingGeneration: index + 1,
          allowedExecutionModes: ["host", "local_host_auth"],
          scopes: ["orchestration:operate"],
          maxRuntimeMode: "auto",
          status,
          grantedAt: "2026-12-26T10:00:00.000Z",
          expiresAt: null,
        })),
        linkedReferences: [
          roundTrip(LinkedProviderAccountReference, {
            grantId: "grant-0",
            hostEnvironmentId: "env-host",
            hostLabel: "VPS Host",
            hostInstanceId: "claude-work",
            consumerInstanceId: "linked-vps-claude",
            driver: "claudeCode",
            displayName: "Claude (VPS)",
            accountHint: "dev@example.com",
            bindingGeneration: 1,
            allowedExecutionModes: ["host", "local_host_auth"],
            preferredExecutionMode: "local_host_auth",
            status: "active",
            lastVerifiedAt: "2026-12-26T10:05:00.000Z",
          }),
        ],
      });
      expect(list.hostedGrants).toHaveLength(allGrantStatuses.length);

      const disclosure = roundTrip(LinkedExecutionLocationDisclosure, {
        grantId: "grant-0",
        selectedMode: "local_host_auth",
        availableModes: ["host", "local_host_auth"],
        hostEnvironmentId: "env-host",
        hostLabel: "VPS Host",
        executionEnvironmentId: "env-laptop",
        executionEnvironmentLabel: "MacBook",
        checkoutLocation: "consumer_workspace",
        projectId: "proj-1",
        workspacePath: "/home/dev/repo",
        modelExchangeFlowDescription:
          "Files and tools execute on MacBook; approved model calls route through VPS Host.",
      });
      expect(disclosure.credentialsRemainOnHost).toBe(true);

      const localRun = roundTrip(LinkedLocalModelRunAuthorization, {
        grantId: "grant-0",
        hostEnvironmentId: "env-host",
        consumerEnvironmentId: "env-laptop",
        hostInstanceId: "claude-work",
        bindingGeneration: 1,
        runId: "run-1",
        threadId: "thread-1",
        turnId: "turn-1",
        driver: "claudeCode",
        authMethodId: "api-key",
        approvedModel: "claude-sonnet-4-5",
        executionMode: "local_host_auth",
        hostConfiguredEndpointOrigin: "https://api.anthropic.com",
        maxStreamingBytes: 4_194_304,
        issuedAt: "2026-12-26T10:00:00.000Z",
        expiresAt: "2026-12-26T11:00:00.000Z",
      });
      expect(localRun.allowArbitraryUrls).toBe(false);
      expect(localRun.allowHeaderForwarding).toBe(false);

      const handoffReview = roundTrip(PortabilityHandoffReview, {
        transferId: PortabilityTransferId.make("xfer-1"),
        sourceEnvironmentId: "env-src",
        destinationEnvironmentId: "env-dest",
        sourceInstanceId: "codex",
        destinationInstanceId: "codex-dest",
        driver: "codex",
        authMethodId: "chatgpt",
        identityHint: { accountEmail: "user@example.com" },
        sourceImpact: {
          impactKind: "source_session_invalidated",
          summary: "Signing in on destination invalidates the single-owner source session.",
          sourceInstanceId: "codex",
          sourceEnvironmentId: "env-src",
          requiresSourceReauthAfterTransfer: true,
        },
        confirmationDigest: DIGEST_B,
        expiresAt: "2026-12-26T10:15:00.000Z",
      });
      expect(handoffReview.sourceImpact.requiresSourceReauthAfterTransfer).toBe(true);

      const handoffConfirm = roundTrip(PortabilityHandoffConfirmInput, {
        transferId: "xfer-1",
        confirmationDigest: DIGEST_B,
        acceptedSourceImpact: true,
        decision: "confirm",
      });
      expect(handoffConfirm.decision).toBe("confirm");

      const handoffOutcome = roundTrip(PortabilityHandoffOutcome, {
        transferId: "xfer-1",
        status: "cancelled",
        sourceInstanceId: "codex",
        destinationInstanceId: "codex-dest",
        sourceImpactApplied: false,
        destinationVerified: false,
        completedAt: "2026-12-26T10:03:00.000Z",
        fallbackAlternatives: [
          {
            kind: "link_account",
            label: "Link source account instead",
            supportedExecutionModes: ["host"],
          },
        ],
      });
      expect(handoffOutcome.status).toBe("cancelled");
    });
  });
});
