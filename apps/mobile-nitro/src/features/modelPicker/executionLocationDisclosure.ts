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
  LinkedExecutionLocationDisclosure,
  LinkedExecutionMode,
  LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import type { ServerConfig } from "@t3tools/contracts/server";
import { msg } from "gt-i18n";

import { m as mNow, type MessageResolver } from "../../i18n/messages.ts";
import { isProviderPortabilityEnabled } from "../../state/providerPortabilityState.ts";

export type DisclosureServerConfig =
  | (Pick<ServerConfig, "featureFlags"> & {
      readonly providers?: ServerConfig["providers"] | undefined;
    })
  | null
  | undefined;

export interface ResolveAccountOriginInput {
  readonly config: DisclosureServerConfig;
  readonly instanceId: ProviderInstanceId;
  readonly environmentLabel?: string | undefined;
  readonly linkedReferences: ReadonlyArray<LinkedProviderAccountReference>;
  readonly onlineHostIds?: ReadonlySet<EnvironmentId> | undefined;
}

export function resolvePickerAccountOrigin(
  input: ResolveAccountOriginInput,
  resolve: MessageResolver = mNow,
): FormattedProviderAccountEntry | null {
  if (!isProviderPortabilityEnabled(input.config)) {
    return null;
  }
  const linked = input.linkedReferences.find(
    (reference) => reference.consumerInstanceId === input.instanceId,
  );
  if (linked !== undefined) {
    return formatLinkedAccountForPicker(
      linked,
      {
        hostOnline:
          input.onlineHostIds === undefined
            ? undefined
            : input.onlineHostIds.has(linked.hostEnvironmentId),
      },
      resolve,
    );
  }
  const provider = input.config?.providers?.find(
    (candidate) => candidate.instanceId === input.instanceId,
  );
  if (provider === undefined) {
    return null;
  }
  return formatIndependentAccountForPicker(
    provider,
    { environmentLabel: input.environmentLabel },
    resolve,
  );
}

export interface ResolveExecutionLocationInput {
  readonly config: DisclosureServerConfig;
  readonly instanceId: ProviderInstanceId | undefined;
  readonly consumerEnvironmentId: EnvironmentId;
  readonly consumerLabel?: string | undefined;
  readonly projectId?: ProjectId | null | undefined;
  readonly workspacePath?: string | undefined;
  readonly linkedReferences: ReadonlyArray<LinkedProviderAccountReference>;
  readonly selectedMode?: LinkedExecutionMode | undefined;
  readonly onlineHostIds?: ReadonlySet<EnvironmentId> | undefined;
  readonly hostHasCheckout?: boolean | undefined;
  readonly localHostAuthSupported?: boolean | undefined;
  readonly serverDisclosure?: LinkedExecutionLocationDisclosure | null | undefined;
}

export function resolveExecutionLocationForSelection(
  input: ResolveExecutionLocationInput,
  resolve: MessageResolver = mNow,
): ExecutionLocationSummary | null {
  if (!isProviderPortabilityEnabled(input.config) || input.instanceId === undefined) {
    return null;
  }
  const reference = input.linkedReferences.find(
    (candidate) => candidate.consumerInstanceId === input.instanceId,
  );
  if (reference === undefined) {
    return null;
  }
  if (input.serverDisclosure != null && input.serverDisclosure.grantId === reference.grantId) {
    return summarizeExecutionLocation(
      {
        disclosure: input.serverDisclosure,
        hostLabel: reference.hostLabel,
        executionEnvironmentLabel:
          input.serverDisclosure.selectedMode === "host"
            ? (reference.hostLabel ?? input.serverDisclosure.executionEnvironmentLabel)
            : (input.consumerLabel ?? input.serverDisclosure.executionEnvironmentLabel),
      },
      resolve,
    );
  }
  return summarizeExecutionLocation(
    {
      reference,
      consumerEnvironmentId: input.consumerEnvironmentId,
      ...(input.consumerLabel === undefined ? {} : { consumerLabel: input.consumerLabel }),
      ...(input.selectedMode === undefined ? {} : { selectedMode: input.selectedMode }),
      hostOnline:
        input.onlineHostIds === undefined
          ? undefined
          : input.onlineHostIds.has(reference.hostEnvironmentId),
      hostHasCheckout: input.hostHasCheckout,
      localHostAuthSupported: input.localHostAuthSupported,
      ...(input.projectId == null ? {} : { projectId: input.projectId }),
      ...(input.workspacePath === undefined ? {} : { workspacePath: input.workspacePath }),
    },
    resolve,
  );
}

export function formatExecutionModeLabel(
  mode: LinkedExecutionMode,
  resolve: MessageResolver = mNow,
): string {
  return mode === "host"
    ? resolve(msg("Run on host machine"))
    : resolve(msg("Run locally with host auth"));
}

export interface ExecutionLocationDisclosureLines {
  readonly title: string;
  readonly hostLine: string;
  readonly checkoutLine: string;
  readonly dataFlowLine: string;
  readonly credentialsLine: string;
  readonly unavailableReason: string | null;
}

export function formatExecutionDisclosureLines(
  summary: ExecutionLocationSummary,
  workspacePath?: string,
  resolve: MessageResolver = mNow,
): ExecutionLocationDisclosureLines {
  const checkoutLine =
    workspacePath !== undefined && workspacePath.trim().length > 0
      ? `${summary.checkoutLabel} (${workspacePath.trim()})`
      : summary.checkoutLabel;
  return {
    title:
      summary.selectedMode === "host"
        ? resolve(msg`Executes on ${{ host: summary.hostLabel }}`)
        : resolve(msg`Executes on ${{ env: summary.executionEnvironmentLabel }}`),
    hostLine: resolve(msg`Host account: ${{ host: summary.hostLabel }}`),
    checkoutLine,
    dataFlowLine: summary.modelDataFlowSummary,
    credentialsLine: resolve(msg`Credentials remain on ${{ host: summary.hostLabel }}.`),
    unavailableReason: summary.unavailableReason,
  };
}
