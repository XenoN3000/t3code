import {
  OrchestratorMcpEnvironmentTarget,
  OrchestratorMcpFailure,
} from "@t3tools/contracts/orchestratorMcp";
import {
  LinkedAccountsListResult,
  LinkedExecutionLocationDisclosure,
  PortabilityEligibilityListResult,
  PortabilityHandoffPrepareInput,
} from "@t3tools/contracts/providerPortability";
import * as Schema from "effect/Schema";
import * as Tool from "effect/ai/Tool";
import * as Toolkit from "effect/ai/Toolkit";

import * as AutomationPortabilityService from "../../../provider/portability/automationPortabilityService.ts";
import * as ThreadManagementService from "../../../orchestration-v2/ThreadManagementService.ts";
import * as McpInvocationContext from "../../McpInvocationContext.ts";

const shared = {
  failure: OrchestratorMcpFailure,
  failureMode: "return" as const,
  dependencies: [
    McpInvocationContext.McpInvocationContext,
    ThreadManagementService.ThreadManagementService,
    AutomationPortabilityService.AutomationPortabilityService,
  ],
};

const PortabilityStatusTool = Tool.make("t3_portability_status", {
  ...shared,
  description:
    "Read strictly redacted provider account portability eligibility for this environment. Never returns credentials, passwords, or archive bytes.",
  parameters: Schema.Struct({
    environmentId: OrchestratorMcpEnvironmentTarget,
  }),
  success: PortabilityEligibilityListResult,
})
  .annotate(Tool.Title, "Read portability status")
  .annotate(Tool.Readonly, true)
  .annotate(Tool.Destructive, false)
  .annotate(Tool.Idempotent, true);

const PortabilityLinkedAccountsTool = Tool.make("t3_portability_linked_accounts", {
  ...shared,
  description:
    "List strictly redacted hosted linked-account grants and consumer references for this environment.",
  parameters: Schema.Struct({
    environmentId: OrchestratorMcpEnvironmentTarget,
  }),
  success: LinkedAccountsListResult,
})
  .annotate(Tool.Title, "List linked accounts")
  .annotate(Tool.Readonly, true)
  .annotate(Tool.Destructive, false)
  .annotate(Tool.Idempotent, true);

const PortabilityRequestReviewTool = Tool.make("t3_portability_request_review", {
  ...shared,
  description:
    "Initiate a redacted private review request telling the interactive user to open Settings > Providers. Returns user_action_required; never accepts passwords, archive bytes, or approval handles, and never commits imports.",
  parameters: Schema.Struct({
    environmentId: OrchestratorMcpEnvironmentTarget,
    ...AutomationPortabilityService.AutomationPrivateReviewRequest.fields,
  }),
  success: AutomationPortabilityService.AutomationPrivateReviewIntent,
})
  .annotate(Tool.Title, "Request private portability review")
  .annotate(Tool.Readonly, false)
  .annotate(Tool.Destructive, false)
  .annotate(Tool.Idempotent, false);

const PortabilityPrepareHandoffTool = Tool.make("t3_portability_prepare_handoff", {
  ...shared,
  description:
    "Prepare a redacted single-owner account handoff review that still requires private interactive user confirmation in Settings > Providers. Cannot confirm transfers.",
  parameters: Schema.Struct({
    environmentId: OrchestratorMcpEnvironmentTarget,
    ...PortabilityHandoffPrepareInput.fields,
  }),
  success: AutomationPortabilityService.AutomationHandoffPrepareResult,
})
  .annotate(Tool.Title, "Prepare single-owner handoff")
  .annotate(Tool.Readonly, false)
  .annotate(Tool.Destructive, false)
  .annotate(Tool.Idempotent, false);

const PortabilityDiscloseExecutionTool = Tool.make("t3_portability_disclose_execution", {
  ...shared,
  description:
    "Inspect whether a linked account runs on the host or locally with host authorization. Denies revoked, expired, offline, or stale grants with user action required and never silently switches accounts.",
  parameters: Schema.Struct({
    environmentId: OrchestratorMcpEnvironmentTarget,
    ...AutomationPortabilityService.AutomationDiscloseExecutionInput.fields,
  }),
  success: LinkedExecutionLocationDisclosure,
})
  .annotate(Tool.Title, "Disclose linked execution location")
  .annotate(Tool.Readonly, true)
  .annotate(Tool.Destructive, false)
  .annotate(Tool.Idempotent, true);

const PortabilityCheckExecutionTool = Tool.make("t3_portability_check_execution", {
  ...shared,
  description:
    "Verify whether an automated run may execute against a linked account grant under active grant, revocation, expiry, binding generation, scope, and runtime mode limits. Never silently switches accounts.",
  parameters: Schema.Struct({
    environmentId: OrchestratorMcpEnvironmentTarget,
    ...AutomationPortabilityService.AutomationCheckPermittedExecutionInput.fields,
  }),
  success: AutomationPortabilityService.AutomationPermittedExecutionResult,
})
  .annotate(Tool.Title, "Check permitted linked execution")
  .annotate(Tool.Readonly, true)
  .annotate(Tool.Destructive, false)
  .annotate(Tool.Idempotent, true);

export const PortabilityToolkit = Toolkit.make(
  PortabilityStatusTool,
  PortabilityLinkedAccountsTool,
  PortabilityRequestReviewTool,
  PortabilityPrepareHandoffTool,
  PortabilityDiscloseExecutionTool,
  PortabilityCheckExecutionTool,
);
