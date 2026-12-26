import {
  formatIndependentAccountForPicker,
  formatLinkedAccountForPicker,
  summarizeExecutionLocation,
  type ExecutionLocationSummary,
  type FormattedProviderAccountEntry,
} from "@t3tools/client-runtime/provider-portability";
import type { EnvironmentId, ProjectId } from "@t3tools/contracts/baseSchemas";
import type { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import type {
  LinkedExecutionMode,
  LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import type { ServerProvider } from "@t3tools/contracts/server";
import { mSource, type M } from "gt-react-native";

export function findLinkedAccountForInstance(
  linkedReferences: ReadonlyArray<LinkedProviderAccountReference>,
  instanceId: ProviderInstanceId | string,
): LinkedProviderAccountReference | null {
  return linkedReferences.find((ref) => ref.consumerInstanceId === instanceId) ?? null;
}

export function buildPickerOriginEntry(input: {
  readonly enabled: boolean;
  readonly provider: Pick<
    ServerProvider,
    "instanceId" | "driver" | "displayName" | "enabled" | "installed" | "auth"
  >;
  readonly environmentLabel?: string | undefined;
  readonly linkedReferences: ReadonlyArray<LinkedProviderAccountReference>;
  readonly onlineHostIds?: ReadonlySet<EnvironmentId> | undefined;
  readonly resolve?: M;
}): FormattedProviderAccountEntry | null {
  if (!input.enabled) {
    return null;
  }
  const resolve = input.resolve ?? mSource;
  const linked = findLinkedAccountForInstance(input.linkedReferences, input.provider.instanceId);
  if (linked !== null) {
    const hostOnline =
      input.onlineHostIds === undefined ? true : input.onlineHostIds.has(linked.hostEnvironmentId);
    return formatLinkedAccountForPicker(linked, { hostOnline }, resolve);
  }
  return formatIndependentAccountForPicker(
    input.provider,
    { environmentLabel: input.environmentLabel },
    resolve,
  );
}

export function buildPickerExecutionLocation(input: {
  readonly enabled: boolean;
  readonly consumerEnvironmentId: EnvironmentId;
  readonly consumerLabel?: string | undefined;
  readonly instanceId: ProviderInstanceId | string;
  readonly linkedReferences: ReadonlyArray<LinkedProviderAccountReference>;
  readonly selectedMode?: LinkedExecutionMode | undefined;
  readonly onlineHostIds?: ReadonlySet<EnvironmentId> | undefined;
  readonly hostHasCheckout?: boolean | undefined;
  readonly localHostAuthSupported?: boolean | undefined;
  readonly projectId?: ProjectId | undefined;
  readonly workspacePath?: string | undefined;
  readonly resolve?: M;
}): ExecutionLocationSummary | null {
  if (!input.enabled) {
    return null;
  }
  const linked = findLinkedAccountForInstance(input.linkedReferences, input.instanceId);
  if (linked === null) {
    return null;
  }
  const hostOnline =
    input.onlineHostIds === undefined ? true : input.onlineHostIds.has(linked.hostEnvironmentId);
  return summarizeExecutionLocation(
    {
      reference: linked,
      consumerEnvironmentId: input.consumerEnvironmentId,
      consumerLabel: input.consumerLabel,
      selectedMode: input.selectedMode,
      hostOnline,
      hostHasCheckout: input.hostHasCheckout,
      localHostAuthSupported: input.localHostAuthSupported,
      projectId: input.projectId,
      workspacePath: input.workspacePath,
    },
    input.resolve ?? mSource,
  );
}
