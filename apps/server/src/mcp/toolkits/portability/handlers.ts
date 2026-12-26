import { mcpClientScopes, type AuthEnvironmentScope } from "@t3tools/contracts/auth";
import { AuthSessionId } from "@t3tools/contracts/baseSchemas";
import { OrchestratorMcpFailure } from "@t3tools/contracts/orchestratorMcp";
import type { PortabilityError } from "@t3tools/contracts/providerPortability";
import * as Effect from "effect/Effect";

import * as AutomationPortabilityService from "../../../provider/portability/automationPortabilityService.ts";
import { sanitizePortabilityErrorMessage } from "../../../provider/portability/credentialPortability.ts";
import * as McpToolAccess from "../../McpToolAccess.ts";
import { readCaller, type Caller } from "../../threadAccess.ts";
import { PortabilityToolkit } from "./tools.ts";

const mcpCallerScopes = ({ scope, limits }: Caller): ReadonlyArray<AuthEnvironmentScope> =>
  AutomationPortabilityService.scopesForAutomationModes({
    runtimeMode: limits.runtimeMode,
    interactionMode: limits.interactionMode,
    readOnly: scope.client?.access === "read-only",
  });

const toAutomationCaller = (
  caller: Caller,
): AutomationPortabilityService.AutomationCallerContext => ({
  callerKind: "mcp_client",
  environmentId: caller.scope.environmentId,
  ...(caller.scope.client !== undefined
    ? {
        sessionId: AuthSessionId.make(caller.scope.client.sessionId),
        subject: `mcp-client:${caller.scope.client.sessionId}`,
        ...(caller.scope.client.linked === true
          ? {
              isLinkedPeer: true,
              peerScopes: mcpClientScopes(caller.scope.client.access),
            }
          : {}),
      }
    : {
        subject: `mcp-client:${caller.scope.requestNamespace}`,
      }),
  ...(caller.scope.thread !== undefined ? { threadId: caller.scope.thread.threadId } : {}),
  scopes: mcpCallerScopes(caller),
});

const mapPortabilityFailure = (error: PortabilityError): OrchestratorMcpFailure => {
  const code =
    error.reason === "unauthorized" ||
    error.reason === "grant_revoked" ||
    error.reason === "grant_expired" ||
    error.reason === "identity_changed"
      ? "capability_denied"
      : error.reason === "host_offline" ||
          error.reason === "handoff_unavailable" ||
          error.reason === "storage" ||
          error.reason === "limit_exceeded"
        ? "orchestration_error"
        : "invalid_request";

  return new OrchestratorMcpFailure({
    code,
    message: sanitizePortabilityErrorMessage(
      error.message,
      [],
      "The portability operation could not be completed.",
    ),
  });
};

const resolveAutomationCaller = readCaller().pipe(Effect.map(toAutomationCaller));

export const layer = McpToolAccess.toLayer(PortabilityToolkit, {
  t3_portability_status: McpToolAccess.reads(() =>
    Effect.gen(function* () {
      const caller = yield* resolveAutomationCaller;
      const service = yield* AutomationPortabilityService.AutomationPortabilityService;
      return yield* service
        .getAccountPortabilityStatus(caller)
        .pipe(Effect.mapError(mapPortabilityFailure));
    }),
  ),
  t3_portability_linked_accounts: McpToolAccess.reads(() =>
    Effect.gen(function* () {
      const caller = yield* resolveAutomationCaller;
      const service = yield* AutomationPortabilityService.AutomationPortabilityService;
      return yield* service
        .listLinkedAccountStatus(caller)
        .pipe(Effect.mapError(mapPortabilityFailure));
    }),
  ),
  t3_portability_request_review: McpToolAccess.writes(
    (input) =>
      Effect.gen(function* () {
        const caller = yield* resolveAutomationCaller;
        const service = yield* AutomationPortabilityService.AutomationPortabilityService;
        return yield* service
          .requestPrivateReview(caller, input)
          .pipe(Effect.mapError(mapPortabilityFailure));
      }),
    { linkedCallers: { refused: "initiate provider account portability reviews" } },
  ),
  t3_portability_prepare_handoff: McpToolAccess.writes(
    (input) =>
      Effect.gen(function* () {
        const caller = yield* resolveAutomationCaller;
        const service = yield* AutomationPortabilityService.AutomationPortabilityService;
        return yield* service
          .prepareHandoffRequest(caller, input)
          .pipe(Effect.mapError(mapPortabilityFailure));
      }),
    { linkedCallers: { refused: "prepare single-owner provider account handoffs" } },
  ),
  t3_portability_disclose_execution: McpToolAccess.reads((input) =>
    Effect.gen(function* () {
      const caller = yield* resolveAutomationCaller;
      const service = yield* AutomationPortabilityService.AutomationPortabilityService;
      return yield* service
        .discloseExecutionLocation(caller, input)
        .pipe(Effect.mapError(mapPortabilityFailure));
    }),
  ),
  t3_portability_check_execution: McpToolAccess.reads((input) =>
    Effect.gen(function* () {
      const caller = yield* resolveAutomationCaller;
      const service = yield* AutomationPortabilityService.AutomationPortabilityService;
      return yield* service
        .checkPermittedExecution(caller, input)
        .pipe(Effect.mapError(mapPortabilityFailure));
    }),
  ),
});
