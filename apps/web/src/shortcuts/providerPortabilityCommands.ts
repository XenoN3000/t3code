import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { KeybindingShortcut } from "@t3tools/contracts/keybindings";
import type { ServerConfig } from "@t3tools/contracts/server";
import { createKeybindingShortcutMatcher } from "@t3tools/shared/keybindings";
import { getKeyboardLayoutMap } from "@t3tools/shared/keyboardLayout";
import type { AnyRouter } from "@tanstack/react-router";

import { dispatchCommandPalette } from "../commandPaletteStore";
import { formatShortcutLabel } from "../keybindings";
import { isEditableFocused } from "../lib/editableFocus";
import { eventDocument } from "../lib/ownerWindow";
import { isTerminalFocused } from "../lib/terminalFocus";
import { appAtomRegistry } from "../rpc/atomRegistry";
import { environmentCatalog } from "../connection/catalog";
import { environmentPresentations } from "../state/presentation";
import { primaryEnvironmentIdAtom } from "../state/primaryEnvironment";
import {
  isProviderPortabilityEnabled,
  portabilityCommands,
  requestPortabilityDialogIntent,
  type PortabilityDialogIntent,
} from "../state/providerPortability";
import { serverEnvironment } from "../state/server";
import { resolveThreadRouteTarget } from "../threadRoutes";
import { isInsideKeybindingCapture, registerCommands } from "./dispatcher";

export const PROVIDER_PORTABILITY_SHORTCUTS: Readonly<
  Record<PortabilityDialogIntent, KeybindingShortcut>
> = {
  export: {
    key: "e",
    metaKey: false,
    ctrlKey: false,
    shiftKey: true,
    altKey: true,
    modKey: true,
  },
  import: {
    key: "i",
    metaKey: false,
    ctrlKey: false,
    shiftKey: true,
    altKey: true,
    modKey: true,
  },
  link: {
    key: "l",
    metaKey: false,
    ctrlKey: false,
    shiftKey: true,
    altKey: true,
    modKey: true,
  },
};

export function formatPortabilityShortcutLabel(
  intent: PortabilityDialogIntent,
  platform = typeof navigator === "undefined" ? "" : navigator.platform,
): string {
  return formatShortcutLabel(PROVIDER_PORTABILITY_SHORTCUTS[intent], platform);
}

export function canRunPortabilityDialogIntent(
  environmentId: EnvironmentId,
  intent: PortabilityDialogIntent,
): boolean {
  switch (intent) {
    case "export":
      return appAtomRegistry.get(portabilityCommands.exportArchive.permissionAtom(environmentId));
    case "import":
      return (
        appAtomRegistry.get(portabilityCommands.inspectArchive.permissionAtom(environmentId)) &&
        appAtomRegistry.get(portabilityCommands.commitImport.permissionAtom(environmentId))
      );
    case "link":
      return (
        appAtomRegistry.get(portabilityCommands.requestLinkedGrant.permissionAtom(environmentId)) ||
        appAtomRegistry.get(portabilityCommands.decideLinkedGrant.permissionAtom(environmentId))
      );
  }
}

export function resolvePortabilityShortcutTargetEnvironmentId(
  preferredEnvironmentId: EnvironmentId | null,
  entries: ReadonlyArray<{
    readonly environmentId: EnvironmentId;
    readonly connected: boolean;
    readonly serverConfig: Pick<ServerConfig, "featureFlags"> | null;
  }>,
): EnvironmentId | null {
  if (preferredEnvironmentId !== null) {
    const preferred = entries.find((entry) => entry.environmentId === preferredEnvironmentId);
    if (preferred && preferred.connected && isProviderPortabilityEnabled(preferred.serverConfig)) {
      return preferred.environmentId;
    }
  }
  const fallback = entries.find(
    (entry) => entry.connected && isProviderPortabilityEnabled(entry.serverConfig),
  );
  return fallback?.environmentId ?? null;
}

function readPreferredEnvironmentId(router: AnyRouter): EnvironmentId | null {
  const latestMatch = router.state.matches.at(-1);
  const search = latestMatch?.search as
    | { readonly machine?: unknown; readonly environmentId?: unknown }
    | undefined;
  if (typeof search?.machine === "string" && search.machine.trim().length > 0) {
    return search.machine as EnvironmentId;
  }
  if (typeof search?.environmentId === "string" && search.environmentId.trim().length > 0) {
    return search.environmentId as EnvironmentId;
  }
  const threadTarget = resolveThreadRouteTarget(latestMatch?.params ?? {});
  if (threadTarget?.kind === "server") {
    return threadTarget.threadRef.environmentId;
  }
  return appAtomRegistry.get(primaryEnvironmentIdAtom);
}

function readEnvironmentEntries(): ReadonlyArray<{
  readonly environmentId: EnvironmentId;
  readonly connected: boolean;
  readonly serverConfig: Pick<ServerConfig, "featureFlags"> | null;
}> {
  const catalog = appAtomRegistry.get(environmentCatalog.catalogValueAtom);
  const presentations = appAtomRegistry.get(environmentPresentations.presentationsAtom);
  return Array.from(catalog.entries.keys(), (environmentId) => {
    const presentation = presentations.get(environmentId);
    const serverConfig = appAtomRegistry.get(serverEnvironment.configValueAtom(environmentId));
    return {
      environmentId,
      connected: presentation?.connection.phase === "connected",
      serverConfig,
    };
  });
}

function matchPortabilityIntent(event: KeyboardEvent): PortabilityDialogIntent | null {
  const platform = typeof navigator === "undefined" ? "" : navigator.platform;
  const matcher = createKeybindingShortcutMatcher(event, platform, getKeyboardLayoutMap());
  for (const intent of ["export", "import", "link"] as const) {
    if (matcher.matches(PROVIDER_PORTABILITY_SHORTCUTS[intent])) {
      return intent;
    }
  }
  return null;
}

export function installProviderPortabilityCommands(router: AnyRouter): () => void {
  return registerCommands(
    {},
    {
      capture: true,
      when: (event) => {
        if (event.isComposing || event.keyCode === 229 || event.repeat) return false;
        if (isInsideKeybindingCapture(event.target)) return false;
        const doc = eventDocument(event);
        return !isTerminalFocused(doc) && !isEditableFocused(event.target);
      },
      onKeyDown: (event) => {
        const intent = matchPortabilityIntent(event);
        if (intent === null) return false;
        const targetEnvId = resolvePortabilityShortcutTargetEnvironmentId(
          readPreferredEnvironmentId(router),
          readEnvironmentEntries(),
        );
        if (targetEnvId === null || !canRunPortabilityDialogIntent(targetEnvId, intent)) {
          return false;
        }
        event.preventDefault();
        event.stopPropagation();
        dispatchCommandPalette({ _tag: "SetOpen", open: false });
        requestPortabilityDialogIntent(intent, targetEnvId);
        void router.navigate({
          to: "/settings/providers",
          search: {
            environmentId: targetEnvId,
          },
        });
        return true;
      },
    },
  );
}
