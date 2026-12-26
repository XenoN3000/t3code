import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  LinkedAccountGrantId,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  type LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import type { ServerConfig } from "@t3tools/contracts/server";
import { describe, expect, it, vi } from "vite-plus/test";

import { deriveProviderInstanceEntries } from "../providerInstances";
import { resolvePortabilityShortcutTargetEnvironmentId } from "../shortcuts/providerPortabilityCommands";
import {
  ensureT3AccountsExtension,
  isProviderPortabilityEnabled,
  readBrowserArchiveFile,
  resolvePickerAccountPresentation,
  resolvePickerExecutionLocation,
  saveArchiveToClient,
} from "./providerPortability";

const ENV_LOCAL = EnvironmentId.make("env-local");
const ENV_HOST = EnvironmentId.make("env-host");
const INSTANCE_CODEX = ProviderInstanceId.make("codex");
const INSTANCE_LINKED = ProviderInstanceId.make("linked-claude");
const GRANT_1 = LinkedAccountGrantId.make("grant-1");

function makeLinkedReference(
  overrides: Partial<LinkedProviderAccountReference> = {},
): LinkedProviderAccountReference {
  return {
    grantId: GRANT_1,
    hostEnvironmentId: ENV_HOST,
    hostLabel: "Studio Mac",
    hostInstanceId: ProviderInstanceId.make("claude"),
    consumerInstanceId: INSTANCE_LINKED,
    driver: ProviderDriverKind.make("claudeAgent"),
    displayName: "Claude (Studio)",
    accountHint: "dev@example.com",
    bindingGeneration: 1,
    allowedExecutionModes: ["host", "local_host_auth"],
    preferredExecutionMode: "host",
    status: "active",
    ...overrides,
  };
}

describe("web providerPortability state helpers", () => {
  it("gates softly on featureFlags.providerPortability", () => {
    expect(isProviderPortabilityEnabled(null)).toBe(false);
    expect(isProviderPortabilityEnabled(undefined)).toBe(false);
    expect(
      isProviderPortabilityEnabled({ featureFlags: undefined } as unknown as Pick<
        ServerConfig,
        "featureFlags"
      >),
    ).toBe(false);
    expect(
      isProviderPortabilityEnabled({
        featureFlags: { providerPortability: false },
      } as unknown as Pick<ServerConfig, "featureFlags">),
    ).toBe(false);
    expect(
      isProviderPortabilityEnabled({
        featureFlags: { providerPortability: true },
      } as unknown as Pick<ServerConfig, "featureFlags">),
    ).toBe(true);
  });

  it("resolves target environment for shortcuts and command palette", () => {
    const enabledConfig = {
      featureFlags: { providerPortability: true },
    } as unknown as Pick<ServerConfig, "featureFlags">;
    const disabledConfig = {
      featureFlags: { providerPortability: false },
    } as unknown as Pick<ServerConfig, "featureFlags">;

    expect(
      resolvePortabilityShortcutTargetEnvironmentId(ENV_LOCAL, [
        { environmentId: ENV_LOCAL, connected: false, serverConfig: enabledConfig },
        { environmentId: ENV_HOST, connected: true, serverConfig: enabledConfig },
      ]),
    ).toBe(ENV_HOST);

    expect(
      resolvePortabilityShortcutTargetEnvironmentId(ENV_LOCAL, [
        { environmentId: ENV_LOCAL, connected: true, serverConfig: disabledConfig },
        { environmentId: ENV_HOST, connected: true, serverConfig: enabledConfig },
      ]),
    ).toBe(ENV_HOST);

    expect(
      resolvePortabilityShortcutTargetEnvironmentId(ENV_LOCAL, [
        { environmentId: ENV_LOCAL, connected: true, serverConfig: enabledConfig },
        { environmentId: ENV_HOST, connected: true, serverConfig: enabledConfig },
      ]),
    ).toBe(ENV_LOCAL);
  });

  it("presents linked account origin, execution modes, and offline unavailability", () => {
    const [independentEntry, linkedEntry] = deriveProviderInstanceEntries([
      {
        instanceId: INSTANCE_CODEX,
        driver: ProviderDriverKind.make("codex"),
        enabled: true,
        installed: true,
        version: null,
        status: "ready",
        auth: { status: "authenticated" },
        checkedAt: "2026-01-01T00:00:00.000Z",
        models: [],
        slashCommands: [],
        skills: [],
      },
      {
        instanceId: INSTANCE_LINKED,
        driver: ProviderDriverKind.make("claudeAgent"),
        enabled: true,
        installed: true,
        version: null,
        status: "ready",
        auth: { status: "authenticated" },
        checkedAt: "2026-01-01T00:00:00.000Z",
        models: [],
        slashCommands: [],
        skills: [],
      },
    ]);

    const reference = makeLinkedReference();
    const independent = resolvePickerAccountPresentation({
      entry: independentEntry!,
      linkedReferences: [reference],
      environmentLabel: "Laptop",
      onlineHostIds: new Set([ENV_HOST]),
    });
    expect(independent.account.kind).toBe("independent");
    expect(independent.account.canExport).toBe(true);
    expect(independent.reference).toBeNull();

    const onlineLinked = resolvePickerAccountPresentation({
      entry: linkedEntry!,
      linkedReferences: [reference],
      environmentLabel: "Laptop",
      onlineHostIds: new Set([ENV_HOST]),
    });
    expect(onlineLinked.account.kind).toBe("linked");
    expect(onlineLinked.account.isSelectableInPicker).toBe(true);
    expect(onlineLinked.account.credentialsRemainOnHost).toBe(true);

    const offlineLinked = resolvePickerAccountPresentation({
      entry: linkedEntry!,
      linkedReferences: [reference],
      environmentLabel: "Laptop",
      onlineHostIds: new Set(),
    });
    expect(offlineLinked.account.isSelectableInPicker).toBe(false);
    expect(offlineLinked.account.linkedStatus?.status).toBe("host_offline");

    const localHostAuthLocation = resolvePickerExecutionLocation({
      reference,
      consumerEnvironmentId: ENV_LOCAL,
      consumerLabel: "Laptop",
      selectedMode: "local_host_auth",
      onlineHostIds: new Set([ENV_HOST]),
    });
    expect(localHostAuthLocation.available).toBe(true);
    expect(localHostAuthLocation.checkoutLocation).toBe("consumer_workspace");
    expect(localHostAuthLocation.credentialsRemainOnHost).toBe(true);
  });

  it("enforces archive size bounds and handles desktop save cancellation cleanly", async () => {
    expect(ensureT3AccountsExtension("work")).toBe("work.t3accounts");
    expect(ensureT3AccountsExtension("work.t3accounts")).toBe("work.t3accounts");

    const oversizedBytes = new Uint8Array(T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1);
    await expect(saveArchiveToClient({ bytes: oversizedBytes })).rejects.toThrow(/8 MiB/);

    const oversizedFile = {
      name: "huge.t3accounts",
      size: T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1,
      arrayBuffer: async () => new ArrayBuffer(0),
    } as unknown as File;
    await expect(readBrowserArchiveFile(oversizedFile)).rejects.toThrow(/8 MiB/);

    const saveFile = vi.fn(async () => null);
    vi.stubGlobal("window", {
      desktopBridge: {
        saveFile,
        pickProviderAccountsFile: vi.fn(async () => null),
      },
    });
    try {
      const canceled = await saveArchiveToClient({
        bytes: new Uint8Array([1, 2, 3]),
        defaultFileName: "team-accounts",
      });
      expect(canceled).toEqual({ saved: false, canceled: true });
      expect(saveFile).toHaveBeenCalledWith({
        defaultFileName: "team-accounts.t3accounts",
        bytes: new Uint8Array([1, 2, 3]),
      });
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
