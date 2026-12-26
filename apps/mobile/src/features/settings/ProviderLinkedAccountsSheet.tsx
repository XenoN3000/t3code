import {
  assessLinkedAccountsCompatibility,
  formatLinkedAccountStatus,
  formatLinkedUnlinkOutcome,
} from "@t3tools/client-runtime/provider-portability";
import type { ProvidersEnvironment } from "@t3tools/client-runtime/providers-matrix";
import { runAtomCommand } from "@t3tools/client-runtime/state/runtime";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type {
  LinkedExecutionMode,
  LinkedProviderAccountGrant,
  LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import { useGT, useMessages } from "gt-react-native";
import { useMemo, useState } from "react";

import { AppText as Text } from "../../components/ui/AppText";
import * as Dialog from "../../components/ui/Dialog";
import { ListActionRow } from "../../components/ui/ListActionRow";
import { ListChoiceRow } from "../../components/ui/ListChoiceRow";
import { ListSection } from "../../components/ui/ListSection";
import { Sheet } from "../../components/ui/Sheet";
import { SheetFormScrollView } from "../../components/ui/SheetFormScrollView";
import { appAtomRegistry } from "../../state/atom-registry";
import {
  applyOfflineUnlinkInState,
  portabilityCommands,
  useLinkedAccountsController,
} from "../../state/providerPortability";

export function ProviderLinkedAccountsSheet(props: {
  readonly environments: ReadonlyArray<ProvidersEnvironment>;
  readonly initialEnvironmentId?: EnvironmentId;
  readonly onClose: () => void;
}) {
  const gt = useGT();
  const m = useMessages();
  const [open, setOpen] = useState(true);
  const [selectedEnvId, setSelectedEnvId] = useState<EnvironmentId>(
    props.initialEnvironmentId ?? props.environments[0]!.environmentId,
  );
  const environment =
    props.environments.find((env) => env.environmentId === selectedEnvId) ?? props.environments[0]!;
  const onlineHostIds = useMemo(
    () => new Set(props.environments.filter((env) => env.online).map((env) => env.environmentId)),
    [props.environments],
  );
  const { snapshot, loading, error, refresh } = useLinkedAccountsController(
    environment.environmentId,
    onlineHostIds,
  );
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const compat = assessLinkedAccountsCompatibility(
    environment.config?.environment.capabilities as Readonly<Record<string, unknown>> | undefined,
    m,
  );

  const handleUnlink = async (reference: LinkedProviderAccountReference) => {
    setBusyId(reference.grantId);
    setActionError(null);
    try {
      const hostOnline = onlineHostIds.has(reference.hostEnvironmentId);
      if (!hostOnline) {
        applyOfflineUnlinkInState(environment.environmentId, reference.grantId);
        const summary = formatLinkedUnlinkOutcome(
          {
            grantId: reference.grantId,
            unlinked: true,
            status: "pending_host_revocation",
          },
          reference.hostLabel,
          m,
        );
        Dialog.alert(summary.badge, summary.detail);
        return;
      }
      const exit = await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.unlinkLinkedAccount,
        {
          environmentId: environment.environmentId,
          input: { grantId: reference.grantId, offline: false },
        },
        { reportFailure: false },
      );
      if (exit._tag !== "Success") {
        setActionError(gt`Could not unlink account.`);
        return;
      }
      const summary = formatLinkedUnlinkOutcome(exit.value, reference.hostLabel, m);
      Dialog.alert(summary.badge, summary.detail);
      await refresh();
    } finally {
      setBusyId(null);
    }
  };

  const handleDecideGrant = async (
    grant: LinkedProviderAccountGrant,
    decision: "approve" | "reject",
    allowedExecutionModes?: ReadonlyArray<LinkedExecutionMode>,
  ) => {
    setBusyId(grant.grantId);
    setActionError(null);
    try {
      const modes = allowedExecutionModes ?? grant.allowedExecutionModes;
      const exit = await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.decideLinkedGrant,
        {
          environmentId: environment.environmentId,
          input: {
            grantId: grant.grantId,
            approved: decision === "approve",
            approvedExecutionModes: decision === "approve" ? [...modes] : [],
            approvedScopes: decision === "approve" ? [...grant.scopes] : [],
          },
        },
        { reportFailure: false },
      );
      if (exit._tag !== "Success") {
        setActionError(gt`Could not update grant decision.`);
        return;
      }
      await refresh();
    } finally {
      setBusyId(null);
    }
  };

  const handleRevokeGrant = async (grant: LinkedProviderAccountGrant) => {
    setBusyId(grant.grantId);
    setActionError(null);
    try {
      const exit = await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.revokeLinkedGrant,
        {
          environmentId: environment.environmentId,
          input: { grantId: grant.grantId },
        },
        { reportFailure: false },
      );
      if (exit._tag !== "Success") {
        setActionError(gt`Could not revoke grant.`);
        return;
      }
      await refresh();
    } finally {
      setBusyId(null);
    }
  };

  const linkedReferences = snapshot?.linkedReferences ?? [];
  const hostedGrants = snapshot?.hostedGrants ?? [];

  return (
    <Sheet
      title={gt`Linked accounts & grants`}
      open={open}
      fullHeight
      onCloseRequest={() => setOpen(false)}
      onClose={props.onClose}
    >
      <SheetFormScrollView>
        {props.environments.length > 1 ? (
          <ListSection title={gt`Environment`} separated>
            {props.environments.map((env) => (
              <ListChoiceRow
                key={env.environmentId}
                label={env.label}
                selected={env.environmentId === environment.environmentId}
                onPress={() => setSelectedEnvId(env.environmentId)}
              />
            ))}
          </ListSection>
        ) : null}

        {!compat.supported && compat.unavailableReason ? (
          <ListSection title={gt`Compatibility`} footer={compat.fallbackMessage ?? undefined}>
            <Text className="px-4 py-3 text-sm text-foreground-muted">
              {compat.unavailableReason}
            </Text>
          </ListSection>
        ) : null}

        <ListSection
          title={gt`Linked accounts`}
          problem={actionError ?? error ?? undefined}
          separated
        >
          {linkedReferences.length === 0 ? (
            <Text className="px-4 py-3 text-sm text-foreground-muted">
              {loading ? gt`Loading…` : gt`No linked accounts on this environment.`}
            </Text>
          ) : (
            linkedReferences.map((reference) => {
              const presentation = formatLinkedAccountStatus(reference, m);
              return (
                <ListActionRow
                  key={reference.grantId}
                  label={`${reference.displayName} · ${presentation.badge}`}
                  description={presentation.detail}
                  loading={busyId === reference.grantId}
                  disabled={busyId !== null}
                  onPress={() =>
                    Dialog.alert(
                      gt`Unlink ${{ name: reference.displayName }}?`,
                      presentation.detail,
                      [
                        { text: gt`Cancel`, style: "cancel" },
                        {
                          text: gt`Unlink`,
                          style: "destructive",
                          onPress: () => void handleUnlink(reference),
                        },
                      ],
                      { cancelable: true },
                    )
                  }
                />
              );
            })
          )}
          <ListActionRow
            label={gt`Reconcile & refresh`}
            loading={loading}
            onPress={() => void refresh()}
          />
        </ListSection>

        <ListSection
          title={gt`Hosted grants`}
          footer={gt`Grants never allow onward delegation.`}
          separated
        >
          {hostedGrants.length === 0 ? (
            <Text className="px-4 py-3 text-sm text-foreground-muted">
              {gt`No hosted grants on this environment.`}
            </Text>
          ) : (
            hostedGrants.map((grant) => (
              <ListActionRow
                key={grant.grantId}
                label={`${grant.consumer.label} (${grant.status})`}
                description={`${grant.driver} · ${grant.allowedExecutionModes.join(", ")}`}
                loading={busyId === grant.grantId}
                disabled={busyId !== null}
                onPress={() => {
                  if (grant.status === "pending") {
                    const partialMode = grant.allowedExecutionModes[0] ?? "host";
                    Dialog.alert(
                      gt`Grant request from ${{ label: grant.consumer.label }}`,
                      gt`Approve without onward delegation, or reject this request.`,
                      [
                        { text: gt`Cancel`, style: "cancel" },
                        {
                          text: gt`Approve (${{ mode: partialMode }})`,
                          onPress: () => void handleDecideGrant(grant, "approve", [partialMode]),
                        },
                        {
                          text: gt`Reject`,
                          style: "destructive",
                          onPress: () => void handleDecideGrant(grant, "reject"),
                        },
                      ],
                      { cancelable: true },
                    );
                  } else if (grant.status === "active") {
                    Dialog.alert(
                      gt`Revoke grant for ${{ label: grant.consumer.label }}?`,
                      gt`The consumer environment will lose access on next sync.`,
                      [
                        { text: gt`Cancel`, style: "cancel" },
                        {
                          text: gt`Revoke`,
                          style: "destructive",
                          onPress: () => void handleRevokeGrant(grant),
                        },
                      ],
                      { cancelable: true },
                    );
                  }
                }}
              />
            ))
          )}
        </ListSection>
      </SheetFormScrollView>
    </Sheet>
  );
}
