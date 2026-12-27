import { expect, it } from "@effect/vitest";
import {
  AuthOrchestrationOperateScope,
  AuthOrchestrationReadScope,
  AuthProvidersManageScope,
} from "@t3tools/contracts/auth";
import {
  EnvironmentId,
  EventId,
  IsoDateTime,
  MessageId,
  PositiveInt,
  ProjectId,
  RunId,
  ThreadId,
} from "@t3tools/contracts/baseSchemas";
import type { OrchestrationV2DomainEvent } from "@t3tools/contracts/orchestrationV2";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  ArchiveDigest,
  LinkedAccountGrantId,
  PortabilityTransferId,
  assertNoForbiddenSecretFields,
  type LinkedProviderAccountGrant,
} from "@t3tools/contracts/providerPortability";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";
import * as McpSchema from "effect/ai/McpSchema";
import * as McpServer from "effect/ai/McpServer";

import * as McpToolkitSupport from "../../../../testkit/McpToolkitSupport.ts";
import * as EventSink from "../../../orchestration-v2/EventSink.ts";
import * as ProjectStore from "../../../orchestration-v2/ProjectStore.ts";
import * as AutomationPortabilityService from "../../../provider/portability/automationPortabilityService.ts";
import type { LinkedHostGrantVerification } from "../../../provider/portability/linkedHostExecutionRouter.ts";
import { advertisedJsonSchema } from "../../advertisedJsonSchema.ts";
import * as McpHttpServer from "../../McpHttpServer.ts";
import * as McpInvocationContext from "../../McpInvocationContext.ts";
import * as McpToolAccess from "../../McpToolAccess.ts";
import { idleThreadProjection, liveThreadShell } from "../../McpToolAccess.testkit.ts";
import { PortabilityHandlers, PortabilityToolkit } from "./index.ts";

const environmentId = EnvironmentId.make("environment:portability");
const hostEnvironmentId = EnvironmentId.make("environment:portability-host");
const threadId = ThreadId.make("thread:portability");
const projectId = ProjectId.make("project:portability");
const runId = RunId.make("run:portability");
const hostInstanceId = ProviderInstanceId.make("inst-host-claude");
const consumerInstanceId = ProviderInstanceId.make("inst-consumer-claude");
const grantId = LinkedAccountGrantId.make("grant-portability-1");
const driver = ProviderDriverKind.make("claudeAgent");

const testMcpClient = McpSchema.McpServerClient.of({
  clientId: 1,
  clientCapabilities: {},
  clientInfo: { name: "mcp-portability-test", version: "1.0.0" },
  protocolVersion: "2025-06-18",
  initializePayload: {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "mcp-portability-test", version: "1.0.0" },
  },
  getClient: Effect.die("unused"),
});

const makeGrant = (
  overrides?: Partial<LinkedProviderAccountGrant>,
): LinkedProviderAccountGrant => ({
  grantId,
  hostEnvironmentId,
  hostLabel: "Primary VPS",
  hostInstanceId,
  driver,
  accountHint: "dev@example.com",
  consumer: {
    environmentId,
    label: "Workstation",
    peerLinkSubject: "peer-workstation",
  },
  bindingGeneration: PositiveInt.make(3),
  allowedExecutionModes: ["host", "local_host_auth"],
  scopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
  maxRuntimeMode: "full-access",
  status: "active",
  allowOnwardDelegation: false,
  grantedAt: IsoDateTime.make("1970-01-01T00:00:00.000Z"),
  expiresAt: null,
  ...overrides,
});

const seedState = Layer.effectDiscard(
  Effect.gen(function* () {
    const projectStore = yield* ProjectStore.ProjectStoreV2;
    yield* projectStore.apply({
      sequence: 1,
      eventId: EventId.make("seed:project:portability"),
      aggregateKind: "project",
      aggregateId: projectId,
      occurredAt: "2026-10-18T00:00:00.000Z",
      commandId: null,
      causationEventId: null,
      correlationId: null,
      metadata: {},
      type: "project.created",
      payload: {
        projectId,
        title: "Portability",
        workspaceRoot: "/workspace/portability",
        defaultModelSelection: null,
        scripts: [],
        createdAt: "2026-10-18T00:00:00.000Z",
        updatedAt: "2026-10-18T00:00:00.000Z",
      },
    });
    const eventSink = yield* EventSink.EventSinkV2;
    const shell = { ...liveThreadShell(threadId), projectId };
    const events: ReadonlyArray<OrchestrationV2DomainEvent> = [
      {
        id: EventId.make("seed:thread:portability"),
        type: "thread.created",
        threadId,
        occurredAt: DateTime.makeUnsafe(0),
        payload: idleThreadProjection(shell).thread,
      },
      {
        id: EventId.make("seed:run:portability"),
        type: "run.created",
        threadId,
        runId,
        occurredAt: DateTime.makeUnsafe(0),
        payload: {
          id: runId,
          threadId,
          ordinal: 1,
          providerInstanceId: ProviderInstanceId.make("codex"),
          modelSelection: { instanceId: ProviderInstanceId.make("codex"), model: "gpt-5" },
          providerThreadId: null,
          userMessageId: MessageId.make("msg:portability:1"),
          rootNodeId: null,
          activeAttemptId: null,
          status: "running",
          requestedAt: DateTime.makeUnsafe(0),
          startedAt: null,
          completedAt: null,
          checkpointId: null,
          contextHandoffId: null,
        },
      },
    ];
    yield* eventSink.write({ events });
  }),
);

interface LayerOverrides {
  readonly verification?: Option.Option<LinkedHostGrantVerification>;
  readonly scopeOverrides?: Partial<McpInvocationContext.McpInvocationScope>;
}

const makeLayer = (overrides: LayerOverrides = {}) => {
  const layerBase = McpToolkitSupport.makeMcpTestBaseLayer({
    prefix: "t3-mcp-portability-",
    name: "mcp-portability",
    environmentDescriptor: {
      environmentId,
      label: "Workstation",
      platform: { os: "linux", arch: "x64" },
      serverVersion: "0.0.0",
      capabilities: { repositoryIdentity: false },
    },
  });
  const layerSupport = seedState.pipe(Layer.provideMerge(layerBase));

  const portsLayer = Layer.succeed(AutomationPortabilityService.AutomationPortabilityPorts, {
    listEligibility: () =>
      Effect.succeed({
        environmentId,
        accounts: [
          {
            instanceId: consumerInstanceId,
            driver,
            displayName: "Claude Account",
            authMethodId: "oauth",
            disposition: "config_only",
            canExportConfig: true,
            canExportCredential: false,
            canExportSecretReference: false,
            canIncludeWarmUp: false,
            supportedExecutionModes: ["host"],
            reasons: [],
            fallbackAlternatives: [],
            methods: [],
            hasEndpointReviewItem: false,
            hasVaultReference: false,
          },
        ],
      }),
    listLinkedAccounts: () =>
      Effect.succeed({
        environmentId,
        hostedGrants: [],
        linkedReferences: [
          {
            grantId,
            hostEnvironmentId,
            hostLabel: "Primary VPS",
            hostInstanceId,
            consumerInstanceId,
            driver,
            displayName: "Claude on Primary VPS",
            accountHint: "dev@example.com",
            bindingGeneration: PositiveInt.make(3),
            allowedExecutionModes: ["host", "local_host_auth"],
            preferredExecutionMode: "host",
            status: "active",
          },
        ],
      }),
    discloseExecutionLocation: () =>
      Effect.succeed({
        grantId,
        selectedMode: "host",
        availableModes: ["host", "local_host_auth"],
        hostEnvironmentId,
        hostLabel: "Primary VPS",
        executionEnvironmentId: hostEnvironmentId,
        executionEnvironmentLabel: "Primary VPS",
        checkoutLocation: "host_workspace",
        projectId,
        workspacePath: "/srv/workspace/portability",
        modelExchangeFlowDescription: "Runs on Primary VPS host; credentials remain on host.",
        credentialsRemainOnHost: true,
        alternatives: [],
      }),
    verifyHostGrant: () =>
      Effect.succeed(
        overrides.verification !== undefined
          ? overrides.verification
          : Option.some({
              grant: makeGrant(),
              hostOnline: true,
              hostPolicyScopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
              peerScopes: [
                AuthOrchestrationReadScope,
                AuthOrchestrationOperateScope,
                AuthProvidersManageScope,
              ],
              hostMaxRuntimeMode: "full-access",
              localHostAuthSupported: true,
            }),
      ),
    prepareHandoff: (input) =>
      Effect.succeed({
        transferId: PortabilityTransferId.make("transfer-mcp-1"),
        sourceEnvironmentId: input.sourceEnvironmentId,
        destinationEnvironmentId: input.destinationEnvironmentId,
        sourceInstanceId: input.sourceInstanceId,
        ...(input.destinationInstanceId !== undefined
          ? { destinationInstanceId: input.destinationInstanceId }
          : {}),
        driver,
        authMethodId: input.authMethodId,
        sourceImpact: {
          impactKind: "source_session_invalidated",
          summary: "Source session will be invalidated on transfer.",
          sourceInstanceId: input.sourceInstanceId,
          sourceEnvironmentId: input.sourceEnvironmentId,
          requiresSourceReauthAfterTransfer: true,
        },
        confirmationDigest: ArchiveDigest.make("b".repeat(64)),
        expiresAt: IsoDateTime.make("1970-01-01T01:00:00.000Z"),
        alternatives: [],
      }),
  });

  const invocationScope: McpInvocationContext.McpInvocationScope = {
    environmentId,
    requestNamespace: "provider:portability",
    thread: {
      threadId,
      providerSessionId: "provider:portability",
      providerInstanceId: ProviderInstanceId.make("codex"),
    },
    client: undefined,
    capabilities: new Set(["orchestration" as const]),
    issuedAt: 0,
    ...overrides.scopeOverrides,
  };

  return {
    invocationScope,
    layerMcpServer: McpHttpServer.layerPortabilityToolkit.pipe(
      Layer.provideMerge(McpHttpServer.layerInProcessMcpServer),
      Layer.provide(portsLayer),
      Layer.provideMerge(layerSupport),
      Layer.provideMerge(Layer.succeed(McpInvocationContext.McpInvocationContext, invocationScope)),
    ),
    layerToolkit: McpToolAccess.HandlersLayer.layer(PortabilityHandlers.layer).pipe(
      Layer.provideMerge(AutomationPortabilityService.layer.pipe(Layer.provide(portsLayer))),
      Layer.provideMerge(layerSupport),
      Layer.provideMerge(Layer.succeed(McpInvocationContext.McpInvocationContext, invocationScope)),
    ),
  };
};

it.effect(
  "serves redacted portability status, linked accounts, review initiation, and execution checks through McpHttpServer",
  () => {
    const { layerMcpServer, invocationScope } = makeLayer();
    return Effect.gen(function* () {
      const server = yield* McpServer.McpServer;
      const callTool = (name: string, args: Record<string, unknown>) =>
        server.callTool({ name, arguments: args }).pipe(
          Effect.provideService(McpInvocationContext.McpInvocationContext, invocationScope),
          Effect.provideService(McpSchema.McpServerClient, testMcpClient),
          Effect.map((result) => JSON.parse((result.content[0] as { text: string }).text)),
        );

      const status = yield* callTool("t3_portability_status", {});
      assertNoForbiddenSecretFields(status);
      expect(status).toMatchObject({
        environmentId,
        accounts: [{ instanceId: consumerInstanceId }],
      });

      const linked = yield* callTool("t3_portability_linked_accounts", {});
      assertNoForbiddenSecretFields(linked);
      expect(linked).toMatchObject({ environmentId, linkedReferences: [{ grantId }] });

      const review = yield* callTool("t3_portability_request_review", {
        reviewKind: "import_archive",
        reason: "Restore profile",
      });
      expect(review).toMatchObject({
        status: "user_action_required",
        settingsSection: "Settings > Providers",
        interactiveConfirmationRequired: true,
        allowsAutomatedCommit: false,
      });

      const handoff = yield* callTool("t3_portability_prepare_handoff", {
        sourceEnvironmentId: environmentId,
        destinationEnvironmentId: hostEnvironmentId,
        sourceInstanceId: consumerInstanceId,
        destinationInstanceId: hostInstanceId,
        authMethodId: "chatgpt-oauth",
      });
      expect(handoff).toMatchObject({
        status: "user_action_required",
        settingsSection: "Settings > Providers",
        interactiveConfirmationRequired: true,
        allowsAutomatedConfirm: false,
      });

      const disclosure = yield* callTool("t3_portability_disclose_execution", {
        grantId,
        selectedMode: "host",
      });
      expect(disclosure).toMatchObject({
        grantId,
        credentialsRemainOnHost: true,
      });

      const permitted = yield* callTool("t3_portability_check_execution", {
        grantId,
        executionMode: "local_host_auth",
        hostEnvironmentId,
        hostInstanceId,
        expectedBindingGeneration: 3,
      });
      expect(permitted).toMatchObject({
        permitted: true,
        credentialsRemainOnHost: true,
        silentAccountSwitchOccurred: false,
      });
    }).pipe(Effect.provide(layerMcpServer));
  },
);

it.effect("denies revoked grants, read-only clients, and linked-caller mutations cleanly", () =>
  Effect.gen(function* () {
    const revokedCheck = yield* Effect.gen(function* () {
      const toolkit = yield* PortabilityToolkit;
      return yield* toolkit
        .handle("t3_portability_check_execution", {
          grantId,
          executionMode: "host",
          hostEnvironmentId,
          hostInstanceId,
          expectedBindingGeneration: PositiveInt.make(3),
        })
        .pipe(Stream.unwrap, Stream.runCollect);
    }).pipe(
      Effect.provide(
        makeLayer({
          verification: Option.some({
            grant: makeGrant({ status: "revoked" }),
            hostOnline: true,
          }),
        }).layerToolkit,
      ),
    );
    expect(revokedCheck.at(-1)?.result).toMatchObject({
      code: "capability_denied",
    });

    const readOnlyReview = yield* Effect.gen(function* () {
      const toolkit = yield* PortabilityToolkit;
      return yield* toolkit
        .handle("t3_portability_request_review", {
          reviewKind: "export_archive",
        })
        .pipe(Stream.unwrap, Stream.runCollect);
    }).pipe(
      Effect.provide(
        makeLayer({
          scopeOverrides: {
            thread: undefined,
            client: {
              sessionId: "client-ro",
              label: "Read-only client",
              access: "read-only",
            },
          },
        }).layerToolkit,
      ),
    );
    expect(readOnlyReview.at(-1)?.result).toMatchObject({
      code: "capability_denied",
    });

    const fullAccessLinkedReview = yield* Effect.gen(function* () {
      const toolkit = yield* PortabilityToolkit;
      return yield* toolkit
        .handle("t3_portability_request_review", {
          reviewKind: "import_archive",
        })
        .pipe(Stream.unwrap, Stream.runCollect);
    }).pipe(
      Effect.provide(
        makeLayer({
          scopeOverrides: {
            thread: undefined,
            client: {
              sessionId: "client-linked",
              label: "Linked peer",
              access: "full-access",
              linked: true,
            },
          },
        }).layerToolkit,
      ),
    );
    expect(fullAccessLinkedReview.at(-1)?.result).toMatchObject({
      code: "capability_denied",
      message: expect.stringContaining("Linked peer callers cannot initiate private review"),
    });

    const fencedLinkedReview = yield* Effect.gen(function* () {
      const toolkit = yield* PortabilityToolkit;
      return yield* toolkit
        .handle("t3_portability_request_review", {
          reviewKind: "import_archive",
        })
        .pipe(Stream.unwrap, Stream.runCollect);
    }).pipe(
      Effect.provide(
        makeLayer({
          scopeOverrides: {
            thread: undefined,
            client: {
              sessionId: "client-linked-fenced",
              label: "Linked fenced peer",
              access: "auto",
              linked: true,
            },
          },
        }).layerToolkit,
      ),
    );
    expect(fencedLinkedReview.at(-1)?.result).toMatchObject({
      code: "capability_denied",
      message: expect.stringContaining("initiate provider account portability reviews"),
    });
  }),
);

it("advertises clean object JSON schemas with string-only enums for all portability tools", () => {
  for (const tool of Object.values(PortabilityToolkit.tools)) {
    const schema = advertisedJsonSchema(tool) as {
      type?: unknown;
      properties?: Record<string, unknown>;
    };
    expect(schema.type, tool.name).toBe("object");
    expect(schema.properties, tool.name).toBeDefined();
    expect(JSON.stringify(schema), tool.name).not.toContain('"type":"null"');
  }
});
