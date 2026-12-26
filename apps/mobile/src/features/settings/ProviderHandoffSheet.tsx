import { useAtomValue } from "@effect/atom-react";
import {
  assessProviderPortabilityCompatibility,
  buildHandoffConfirmInput,
  canConfirmHandoff,
  createEnvironmentHandoffState,
  handoffReducer,
  supportsSingleOwnerHandoff,
} from "@t3tools/client-runtime/provider-portability";
import type { ProvidersEnvironment } from "@t3tools/client-runtime/providers-matrix";
import { runAtomCommand } from "@t3tools/client-runtime/state/runtime";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import { useGT, useMessages } from "gt-react-native";
import { useReducer, useState } from "react";

import { AppText as Text } from "../../components/ui/AppText";
import { ListActionRow } from "../../components/ui/ListActionRow";
import { ListChoiceRow } from "../../components/ui/ListChoiceRow";
import { ListSection } from "../../components/ui/ListSection";
import { ListToggleRow } from "../../components/ui/ListToggleRow";
import { Sheet } from "../../components/ui/Sheet";
import { SheetFormScrollView } from "../../components/ui/SheetFormScrollView";
import { appAtomRegistry } from "../../state/atom-registry";
import { portabilityCommands } from "../../state/providerPortability";

export function ProviderHandoffSheet(props: {
  readonly environments: ReadonlyArray<ProvidersEnvironment>;
  readonly initialSourceEnvironmentId?: EnvironmentId;
  readonly initialInstanceId?: ProviderInstanceId;
  readonly onClose: () => void;
}) {
  const gt = useGT();
  const m = useMessages();
  const [open, setOpen] = useState(true);
  const [sourceEnvId, setSourceEnvId] = useState<EnvironmentId>(
    props.initialSourceEnvironmentId ?? props.environments[0]!.environmentId,
  );
  const [destinationEnvId, setDestinationEnvId] = useState<EnvironmentId>(
    props.environments.find((env) => env.environmentId !== sourceEnvId)?.environmentId ??
      props.environments[0]!.environmentId,
  );
  const sourceEnv =
    props.environments.find((env) => env.environmentId === sourceEnvId) ?? props.environments[0]!;
  const destinationEnv =
    props.environments.find((env) => env.environmentId === destinationEnvId) ??
    props.environments[0]!;

  const sourceAccounts = sourceEnv.providers;
  const [instanceId, setInstanceId] = useState<ProviderInstanceId | null>(
    props.initialInstanceId ?? sourceAccounts[0]?.instanceId ?? null,
  );
  const [state, dispatch] = useReducer(
    handoffReducer,
    sourceEnv.environmentId,
    createEnvironmentHandoffState,
  );
  const [preparing, setPreparing] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canConfirmPerm = useAtomValue(
    portabilityCommands.confirmHandoff.permissionAtom(sourceEnv.environmentId),
  );
  const sourceSupported = supportsSingleOwnerHandoff(
    sourceEnv.config?.environment.capabilities as Readonly<Record<string, unknown>> | undefined,
  );
  const destSupported = supportsSingleOwnerHandoff(
    destinationEnv.config?.environment.capabilities as
      | Readonly<Record<string, unknown>>
      | undefined,
  );
  const compat = assessProviderPortabilityCompatibility(
    sourceEnv.config?.environment.capabilities as Readonly<Record<string, unknown>> | undefined,
    m,
  );
  const handoffAvailable = sourceSupported && destSupported && sourceEnvId !== destinationEnvId;

  const handlePrepare = async () => {
    if (!instanceId || preparing || !handoffAvailable) return;
    const selectedAccount = sourceAccounts.find((account) => account.instanceId === instanceId);
    const prepareInput = {
      sourceEnvironmentId: sourceEnv.environmentId,
      destinationEnvironmentId: destinationEnv.environmentId,
      sourceInstanceId: instanceId,
      authMethodId: selectedAccount?.auth.type ?? "default",
    };
    setPreparing(true);
    setError(null);
    dispatch({
      type: "start_prepare",
      environmentId: sourceEnv.environmentId,
      input: prepareInput,
    });
    try {
      const exit = await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.prepareHandoff,
        {
          environmentId: sourceEnv.environmentId,
          input: prepareInput,
        },
        { reportFailure: false },
      );
      if (exit._tag !== "Success") {
        const message = gt`Could not prepare single-owner handoff.`;
        setError(message);
        dispatch({
          type: "fail_handoff",
          environmentId: sourceEnv.environmentId,
          error: { code: "prepare_failed", message, retryable: true },
        });
        return;
      }
      dispatch({
        type: "hydrate_handoff_review",
        environmentId: sourceEnv.environmentId,
        review: exit.value,
      });
    } finally {
      setPreparing(false);
    }
  };

  const handleDecision = async (decision: "confirm" | "cancel") => {
    if (confirming || !state.review) return;
    const built = buildHandoffConfirmInput(state, decision, undefined, m);
    if (!built.ok) {
      setError(built.message);
      return;
    }
    setConfirming(true);
    setError(null);
    dispatch({
      type: "mark_confirming",
      environmentId: sourceEnv.environmentId,
    });
    try {
      const exit = await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.confirmHandoff,
        { environmentId: sourceEnv.environmentId, input: built.input },
        { reportFailure: false },
      );
      if (exit._tag !== "Success") {
        const message = gt`Handoff confirmation failed.`;
        setError(message);
        dispatch({
          type: "fail_handoff",
          environmentId: sourceEnv.environmentId,
          error: { code: "confirm_failed", message, retryable: true },
        });
        return;
      }
      dispatch({
        type: "record_handoff_outcome",
        environmentId: sourceEnv.environmentId,
        outcome: exit.value,
      });
    } finally {
      setConfirming(false);
    }
  };

  return (
    <Sheet
      title={gt`Single-owner handoff`}
      open={open}
      fullHeight
      dismissDisabled={preparing || confirming}
      onCloseRequest={() => setOpen(false)}
      onClose={props.onClose}
      confirm={
        state.review && !state.outcome
          ? {
              label: gt`Confirm handoff`,
              loading: confirming,
              disabled: confirming || !canConfirmPerm || !canConfirmHandoff(state),
              onPress: () => void handleDecision("confirm"),
            }
          : undefined
      }
    >
      <SheetFormScrollView>
        {!handoffAvailable ? (
          <ListSection
            title={gt`Unavailable`}
            footer={
              compat.fallbackMessage ??
              gt`Single-owner handoff requires two online environments that support handoff.`
            }
          >
            <Text className="px-4 py-3 text-sm text-foreground-muted">
              {sourceEnvId === destinationEnvId
                ? gt`Select two different environments to hand off a single-owner account.`
                : (compat.unavailableReason ??
                  gt`One or both selected environments do not support single-owner handoff.`)}
            </Text>
          </ListSection>
        ) : null}

        {!state.review && !state.outcome ? (
          <>
            <ListSection title={gt`Source environment`} separated>
              {props.environments.map((env) => (
                <ListChoiceRow
                  key={env.environmentId}
                  label={env.label}
                  selected={env.environmentId === sourceEnvId}
                  disabled={preparing}
                  onPress={() => setSourceEnvId(env.environmentId)}
                />
              ))}
            </ListSection>

            <ListSection title={gt`Destination environment`} separated>
              {props.environments.map((env) => (
                <ListChoiceRow
                  key={env.environmentId}
                  label={env.label}
                  selected={env.environmentId === destinationEnvId}
                  disabled={preparing || env.environmentId === sourceEnvId}
                  onPress={() => setDestinationEnvId(env.environmentId)}
                />
              ))}
            </ListSection>

            <ListSection title={gt`Account`} problem={error ?? undefined} separated>
              {sourceAccounts.map((account) => (
                <ListChoiceRow
                  key={account.instanceId}
                  label={account.displayName ?? account.instanceId}
                  description={account.driver}
                  selected={account.instanceId === instanceId}
                  disabled={preparing}
                  onPress={() => setInstanceId(account.instanceId)}
                />
              ))}
              <ListActionRow
                label={gt`Prepare handoff`}
                loading={preparing}
                disabled={!handoffAvailable || !instanceId || preparing}
                onPress={() => void handlePrepare()}
              />
            </ListSection>
          </>
        ) : null}

        {state.review && !state.outcome ? (
          <ListSection
            title={gt`Confirm transfer`}
            problem={error ?? undefined}
            footer={gt`Transfer ID: ${{ transferId: state.review.transferId }} · Expires ${{ expiresAt: state.review.expiresAt }}`}
            separated
          >
            <Text className="px-4 py-3 text-sm text-foreground">
              {state.review.sourceImpact.summary}
            </Text>
            <ListToggleRow
              label={gt`I accept the impact on the source environment`}
              value={state.acceptedSourceImpact}
              disabled={confirming}
              onValueChange={(accepted) =>
                dispatch({
                  type: "set_accepted_source_impact",
                  environmentId: sourceEnv.environmentId,
                  accepted,
                })
              }
            />
            <ListActionRow
              label={gt`Cancel handoff`}
              tone="danger"
              disabled={confirming}
              onPress={() => void handleDecision("cancel")}
            />
          </ListSection>
        ) : null}

        {state.outcome ? (
          <ListSection title={gt`Handoff result`} separated>
            <Text className="px-4 py-3 text-sm text-foreground">
              {gt`Status: ${{ status: state.outcome.status }}`}
            </Text>
            {state.outcome.error ? (
              <Text className="px-4 pb-3 text-sm text-foreground-muted">
                {state.outcome.error.message}
              </Text>
            ) : null}
          </ListSection>
        ) : null}
      </SheetFormScrollView>
    </Sheet>
  );
}
