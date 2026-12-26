import { describe, expect, it } from "@effect/vitest";
import { EnvironmentId, ProjectId } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  LinkedAccountGrantId,
  type LinkedExecutionLocationDisclosure,
  type LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import type { ServerConfig } from "@t3tools/contracts/server";
import { DEFAULT_SERVER_SETTINGS } from "@t3tools/contracts/settings";

import {
  formatExecutionDisclosureLines,
  formatExecutionModeLabel,
  resolveExecutionLocationForSelection,
  resolvePickerAccountOrigin,
} from "./executionLocationDisclosure.ts";

const envConsumer = EnvironmentId.make("env-consumer");
const envHost = EnvironmentId.make("env-host");
const linkedInstanceId = ProviderInstanceId.make("codex-linked-1");
const localInstanceId = ProviderInstanceId.make("claude-local-1");
const grantId = LinkedAccountGrantId.make("grant-1");
const projectId = ProjectId.make("proj-1");

function makeConfig(portabilityEnabled: boolean): ServerConfig {
  return {
    settings: DEFAULT_SERVER_SETTINGS,
    featureFlags: { providerPortability: portabilityEnabled },
    providers: [
      {
        instanceId: localInstanceId,
        driver: ProviderDriverKind.make("claudeAgent"),
        displayName: "Local Claude",
        enabled: true,
        installed: true,
        auth: { status: "authenticated" },
        models: [],
      },
      {
        instanceId: linkedInstanceId,
        driver: ProviderDriverKind.make("codex"),
        displayName: "Linked Codex",
        enabled: true,
        installed: true,
        auth: { status: "authenticated" },
        models: [],
      },
    ],
  } as unknown as ServerConfig;
}

const linkedRef: LinkedProviderAccountReference = {
  grantId,
  hostEnvironmentId: envHost,
  hostLabel: "Mac Studio",
  hostInstanceId: ProviderInstanceId.make("codex-host"),
  consumerInstanceId: linkedInstanceId,
  driver: ProviderDriverKind.make("codex"),
  displayName: "Work Codex",
  accountHint: "dev@example.com",
  bindingGeneration: 1,
  allowedExecutionModes: ["host", "local_host_auth"],
  preferredExecutionMode: "host",
  status: "active",
};

describe("executionLocationDisclosure", () => {
  it("gates origin and execution disclosure on providerPortability feature flag", () => {
    const disabledConfig = makeConfig(false);
    expect(
      resolvePickerAccountOrigin({
        config: disabledConfig,
        instanceId: linkedInstanceId,
        linkedReferences: [linkedRef],
      }),
    ).toBeNull();
    expect(
      resolveExecutionLocationForSelection({
        config: disabledConfig,
        instanceId: linkedInstanceId,
        consumerEnvironmentId: envConsumer,
        linkedReferences: [linkedRef],
      }),
    ).toBeNull();
  });

  it("distinguishes independent and linked accounts and reflects host offline state", () => {
    const config = makeConfig(true);
    const independent = resolvePickerAccountOrigin({
      config,
      instanceId: localInstanceId,
      environmentLabel: "Laptop",
      linkedReferences: [linkedRef],
    });
    expect(independent).toMatchObject({
      kind: "independent",
      canExport: true,
      credentialsRemainOnHost: false,
      isSelectableInPicker: true,
    });

    const onlineLinked = resolvePickerAccountOrigin({
      config,
      instanceId: linkedInstanceId,
      linkedReferences: [linkedRef],
      onlineHostIds: new Set([envHost]),
    });
    expect(onlineLinked).toMatchObject({
      kind: "linked",
      canExport: false,
      credentialsRemainOnHost: true,
      isSelectableInPicker: true,
      hostLabel: "Mac Studio",
    });

    const offlineLinked = resolvePickerAccountOrigin({
      config,
      instanceId: linkedInstanceId,
      linkedReferences: [linkedRef],
      onlineHostIds: new Set([envConsumer]),
    });
    expect(offlineLinked).toMatchObject({
      kind: "linked",
      isSelectableInPicker: false,
      linkedStatus: { status: "host_offline", tone: "warning" },
    });
  });

  it("resolves host and local-host-auth execution disclosures and honors authoritative server disclosure", () => {
    const config = makeConfig(true);
    const localSummary = resolveExecutionLocationForSelection({
      config,
      instanceId: linkedInstanceId,
      consumerEnvironmentId: envConsumer,
      consumerLabel: "iPad",
      projectId,
      linkedReferences: [linkedRef],
      selectedMode: "local_host_auth",
      onlineHostIds: new Set([envHost]),
    });
    expect(localSummary).toMatchObject({
      selectedMode: "local_host_auth",
      executionEnvironmentId: envConsumer,
      executionEnvironmentLabel: "iPad",
      checkoutLocation: "consumer_workspace",
      credentialsRemainOnHost: true,
      available: true,
    });

    const lines = formatExecutionDisclosureLines(localSummary!, "/repo/t3code");
    expect(lines.checkoutLine).toContain("/repo/t3code");
    expect(lines.unavailableReason).toBeNull();
    expect(formatExecutionModeLabel("host")).not.toBe(formatExecutionModeLabel("local_host_auth"));

    const serverDisclosure: LinkedExecutionLocationDisclosure = {
      grantId,
      selectedMode: "host",
      availableModes: ["host", "local_host_auth"],
      hostEnvironmentId: envHost,
      hostLabel: "Mac Studio",
      executionEnvironmentId: envHost,
      executionEnvironmentLabel: "Mac Studio",
      checkoutLocation: "host_workspace",
      modelExchangeFlowDescription: "Runs directly on Mac Studio.",
      credentialsRemainOnHost: true,
      unavailableReason: "No checkout on Mac Studio.",
      alternatives: [{ kind: "link_account", label: "Use local workspace with host auth" }],
    };

    const serverSummary = resolveExecutionLocationForSelection({
      config,
      instanceId: linkedInstanceId,
      consumerEnvironmentId: envConsumer,
      consumerLabel: "iPad",
      linkedReferences: [linkedRef],
      serverDisclosure,
    });
    expect(serverSummary).toMatchObject({
      available: false,
      unavailableReason: "No checkout on Mac Studio.",
      checkoutLocation: "host_workspace",
      alternatives: [{ kind: "link_account", label: "Use local workspace with host auth" }],
    });
  });
});
