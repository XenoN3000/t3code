import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import type {
  LinkedAccountGrantId,
  LinkedExecutionMode,
  LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import { describe, expect, it } from "vite-plus/test";

import { buildPickerExecutionLocation, buildPickerOriginEntry } from "./providerPortabilityPicker";

const ENV_CONSUMER = "env-mobile-consumer" as EnvironmentId;
const ENV_HOST = "env-desktop-host" as EnvironmentId;

const LINKED_REF: LinkedProviderAccountReference = {
  grantId: "grant-picker-1" as LinkedAccountGrantId,
  hostEnvironmentId: ENV_HOST,
  hostLabel: "Studio Mac",
  hostInstanceId: "claude-host" as ProviderInstanceId,
  consumerInstanceId: "claude-linked" as ProviderInstanceId,
  driver: "claudeAgent" as ProviderDriverKind,
  displayName: "Claude (Studio)",
  bindingGeneration: 1,
  allowedExecutionModes: ["host" as LinkedExecutionMode],
  status: "active",
};

const PROVIDER_INDEPENDENT = {
  instanceId: "codex-local" as ProviderInstanceId,
  driver: "codex" as ProviderDriverKind,
  displayName: "Codex Local",
  enabled: true,
  installed: true,
  auth: { status: "authenticated" as const },
};

const PROVIDER_LINKED = {
  instanceId: "claude-linked" as ProviderInstanceId,
  driver: "claudeAgent" as ProviderDriverKind,
  displayName: "Claude (Studio)",
  enabled: true,
  installed: true,
  auth: { status: "authenticated" as const },
};

describe("providerPortabilityPicker", () => {
  it("returns null when feature flag is off", () => {
    expect(
      buildPickerOriginEntry({
        enabled: false,
        provider: PROVIDER_LINKED,
        linkedReferences: [LINKED_REF],
      }),
    ).toBeNull();

    expect(
      buildPickerExecutionLocation({
        enabled: false,
        consumerEnvironmentId: ENV_CONSUMER,
        instanceId: PROVIDER_LINKED.instanceId,
        linkedReferences: [LINKED_REF],
      }),
    ).toBeNull();
  });

  it("formats Independent vs Linked origin badges when enabled", () => {
    const independent = buildPickerOriginEntry({
      enabled: true,
      provider: PROVIDER_INDEPENDENT,
      environmentLabel: "iPad",
      linkedReferences: [LINKED_REF],
    });
    expect(independent?.kind).toBe("independent");
    expect(independent?.badgeLabel).toBe("Independent");

    const linked = buildPickerOriginEntry({
      enabled: true,
      provider: PROVIDER_LINKED,
      linkedReferences: [LINKED_REF],
      onlineHostIds: new Set([ENV_HOST]),
    });
    expect(linked?.kind).toBe("linked");
    expect(linked?.badgeLabel).toContain("Studio Mac");
    expect(linked?.credentialsRemainOnHost).toBe(true);
  });

  it("summarizes execution location and unavailable reasons before launch", () => {
    const onlineDisclosure = buildPickerExecutionLocation({
      enabled: true,
      consumerEnvironmentId: ENV_CONSUMER,
      consumerLabel: "iPhone",
      instanceId: PROVIDER_LINKED.instanceId,
      linkedReferences: [LINKED_REF],
      onlineHostIds: new Set([ENV_HOST]),
      hostHasCheckout: true,
    });
    expect(onlineDisclosure).not.toBeNull();
    expect(onlineDisclosure?.available).toBe(true);
    expect(onlineDisclosure?.hostLabel).toBe("Studio Mac");
    expect(onlineDisclosure?.credentialsRemainOnHost).toBe(true);

    const offlineDisclosure = buildPickerExecutionLocation({
      enabled: true,
      consumerEnvironmentId: ENV_CONSUMER,
      consumerLabel: "iPhone",
      instanceId: PROVIDER_LINKED.instanceId,
      linkedReferences: [LINKED_REF],
      onlineHostIds: new Set(),
    });
    expect(offlineDisclosure?.available).toBe(false);
    expect(offlineDisclosure?.unavailableReason).toBeTruthy();
  });
});
