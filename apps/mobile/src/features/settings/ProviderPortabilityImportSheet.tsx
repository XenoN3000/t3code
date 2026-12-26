import { useAtomValue } from "@effect/atom-react";
import {
  buildMixedRetryCommitInput,
  buildPortabilityCommitInput,
  createEnvironmentImportReviewState,
  extractUnresolvedEntries,
  importReviewReducer,
  isUnresolvedCommitOutcome,
  validateReviewForCommit,
} from "@t3tools/client-runtime/provider-portability";
import type { ProvidersEnvironment } from "@t3tools/client-runtime/providers-matrix";
import { runAtomCommand } from "@t3tools/client-runtime/state/runtime";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type {
  PortabilityCommitResult,
  PortabilityDuplicateResolution,
  PortabilityOperationId,
} from "@t3tools/contracts/providerPortability";
import * as Redacted from "effect/Redacted";
import { useGT, useMessages } from "gt-react-native";
import { useReducer, useState } from "react";

import { AppText as Text } from "../../components/ui/AppText";
import { ListActionRow } from "../../components/ui/ListActionRow";
import { ListChoiceRow } from "../../components/ui/ListChoiceRow";
import { ListInputRow } from "../../components/ui/ListInputRow";
import { ListSection } from "../../components/ui/ListSection";
import { ListToggleRow } from "../../components/ui/ListToggleRow";
import { Sheet } from "../../components/ui/Sheet";
import { SheetFormScrollView } from "../../components/ui/SheetFormScrollView";
import { uuidv4 } from "../../lib/uuid";
import { appAtomRegistry } from "../../state/atom-registry";
import { portabilityCommands } from "../../state/providerPortability";
import {
  bytesToBase64,
  pickPortabilityArchiveFile,
  type PickedPortabilityArchive,
} from "./portabilityFiles";

const CONFLICT_ACTIONS: ReadonlyArray<PortabilityDuplicateResolution> = [
  "skip",
  "import_as_new",
  "replace",
];

export function ProviderPortabilityImportSheet(props: {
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
  const canCommit = useAtomValue(
    portabilityCommands.commitImport.permissionAtom(environment.environmentId),
  );

  const [reviewState, dispatch] = useReducer(
    importReviewReducer,
    environment.environmentId,
    createEnvironmentImportReviewState,
  );
  const [pickedFile, setPickedFile] = useState<PickedPortabilityArchive | null>(null);
  const [password, setPassword] = useState("");
  const [inspecting, setInspecting] = useState(false);
  const [committing, setCommitting] = useState(false);
  const [commitResult, setCommitResult] = useState<PortabilityCommitResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handlePickFile = async () => {
    setError(null);
    try {
      const file = await pickPortabilityArchiveFile();
      if (file) {
        setPickedFile(file);
        setCommitResult(null);
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : gt`Could not read selected file.`);
    }
  };

  const handleInspect = async () => {
    if (!pickedFile || !password || inspecting) return;
    setInspecting(true);
    setError(null);
    try {
      const exit = await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.inspectArchive,
        {
          environmentId: environment.environmentId,
          input: {
            archiveBytesBase64: bytesToBase64(pickedFile.bytes),
            password: Redacted.make(password),
          },
        },
        { reportFailure: false },
      );
      if (exit._tag !== "Success") {
        setError(gt`Could not decrypt or inspect this .t3accounts archive.`);
        return;
      }
      dispatch({
        type: "hydrate_review",
        environmentId: environment.environmentId,
        review: exit.value,
      });
      setPassword("");
    } finally {
      setInspecting(false);
    }
  };

  const handleCommit = async () => {
    if (committing || !canCommit || !reviewState.review) return;
    const context = { currentEnvironmentId: environment.environmentId };
    const validation = validateReviewForCommit(reviewState, context, m);
    if (!validation.valid) {
      setError(validation.message || gt`Review contains unresolved issues.`);
      return;
    }
    const built = buildPortabilityCommitInput(
      reviewState,
      {
        operationId: `mobile-import-${uuidv4()}` as PortabilityOperationId,
        context,
      },
      m,
    );
    if (!built.ok) {
      setError(built.message || gt`Review contains unresolved issues.`);
      return;
    }
    setCommitting(true);
    setError(null);
    try {
      const exit = await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.commitImport,
        { environmentId: environment.environmentId, input: built.commitInput },
        { reportFailure: false },
      );
      if (exit._tag !== "Success") {
        setError(gt`Import commit failed.`);
        return;
      }
      setCommitResult(exit.value);
      dispatch({
        type: "record_commit_result",
        environmentId: environment.environmentId,
        result: exit.value,
      });
    } finally {
      setCommitting(false);
    }
  };

  const handleRetryUnresolved = async () => {
    if (!commitResult || committing) return;
    const built = buildMixedRetryCommitInput(
      reviewState,
      commitResult,
      {
        operationId: `mobile-retry-${uuidv4()}` as PortabilityOperationId,
        context: { currentEnvironmentId: environment.environmentId },
      },
      m,
    );
    if (!built.ok) {
      setError(built.message || gt`No unresolved entries remain to retry.`);
      return;
    }
    setCommitting(true);
    setError(null);
    try {
      const exit = await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.commitImport,
        { environmentId: environment.environmentId, input: built.commitInput },
        { reportFailure: false },
      );
      if (exit._tag !== "Success") {
        setError(gt`Retry failed.`);
        return;
      }
      setCommitResult(exit.value);
      dispatch({
        type: "record_commit_result",
        environmentId: environment.environmentId,
        result: exit.value,
      });
    } finally {
      setCommitting(false);
    }
  };

  const handleCancelReview = async () => {
    if (reviewState.review) {
      await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.cancelReview,
        {
          environmentId: environment.environmentId,
          input: { reviewId: reviewState.review.reviewId },
        },
        { reportFailure: false },
      );
    }
    setOpen(false);
  };

  const unresolvedEntries = commitResult ? extractUnresolvedEntries(commitResult) : [];

  return (
    <Sheet
      title={gt`Import provider accounts`}
      open={open}
      fullHeight
      dismissDisabled={inspecting || committing}
      onCloseRequest={() => void handleCancelReview()}
      onClose={props.onClose}
      confirm={
        reviewState.review && !commitResult
          ? {
              label: gt`Import`,
              loading: committing,
              disabled: committing || !canCommit,
              onPress: () => void handleCommit(),
            }
          : undefined
      }
    >
      <SheetFormScrollView>
        {props.environments.length > 1 && !reviewState.review ? (
          <ListSection title={gt`Target environment`} separated>
            {props.environments.map((env) => (
              <ListChoiceRow
                key={env.environmentId}
                label={env.label}
                selected={env.environmentId === environment.environmentId}
                disabled={inspecting || committing}
                onPress={() => setSelectedEnvId(env.environmentId)}
              />
            ))}
          </ListSection>
        ) : null}

        {!reviewState.review ? (
          <ListSection title={gt`Encrypted archive`} problem={error ?? undefined} separated>
            <ListActionRow
              label={pickedFile ? pickedFile.name : gt`Choose .t3accounts file`}
              description={
                pickedFile
                  ? gt`${{ bytes: pickedFile.bytes.byteLength }} bytes ready`
                  : gt`Select an encrypted .t3accounts file (max 8 MiB)`
              }
              disabled={inspecting}
              onPress={() => void handlePickFile()}
            />
            <ListInputRow
              label={gt`Password`}
              secret
              value={password}
              placeholder={gt`Enter archive password`}
              disabled={inspecting}
              onChangeText={setPassword}
            />
            <ListActionRow
              label={gt`Inspect archive`}
              loading={inspecting}
              disabled={!pickedFile || password.length === 0 || inspecting}
              onPress={() => void handleInspect()}
            />
          </ListSection>
        ) : null}

        {reviewState.review && !commitResult ? (
          <>
            <ListSection
              title={gt`Review (${{ count: reviewState.review.entries.length }})`}
              problem={error ?? undefined}
              separated
            >
              {reviewState.review.entries.map((entry) => {
                const draft = reviewState.decisionsByLocalId[entry.archiveLocalId];
                const conflictAction = draft?.resolution ?? entry.defaultResolution;
                const warnings: string[] = [];
                if (entry.compatibility !== "compatible") {
                  warnings.push(gt`Compatibility: ${{ compatibility: entry.compatibility }}`);
                }
                if (entry.unavailableModels.length > 0) {
                  warnings.push(
                    gt`Unknown models: ${{ models: entry.unavailableModels.join(", ") }}`,
                  );
                }
                if (entry.endpointReviewItems.length > 0) {
                  warnings.push(
                    gt`Endpoints: ${{ endpoints: entry.endpointReviewItems.map((item) => item.endpointOrigin).join(", ") }}`,
                  );
                }
                if (entry.vaultReviewItems.length > 0) {
                  warnings.push(gt`Vault/secret warnings present`);
                }
                return (
                  <ListSection
                    key={entry.archiveLocalId}
                    title={entry.displayName}
                    footer={warnings.length > 0 ? warnings.join(" · ") : entry.driver}
                    separated
                  >
                    {entry.conflictStatus !== "none" ? (
                      CONFLICT_ACTIONS.filter((action) =>
                        entry.allowedResolutions.includes(action),
                      ).map((action) => (
                        <ListChoiceRow
                          key={action}
                          label={
                            action === "skip"
                              ? gt`Skip existing`
                              : action === "import_as_new"
                                ? gt`Import as new`
                                : gt`Replace existing`
                          }
                          selected={conflictAction === action}
                          disabled={committing}
                          onPress={() =>
                            dispatch({
                              type: "set_entry_resolution",
                              environmentId: environment.environmentId,
                              archiveLocalId: entry.archiveLocalId,
                              resolution: action,
                            })
                          }
                        />
                      ))
                    ) : (
                      <Text className="px-4 py-2 text-sm text-foreground-muted">
                        {gt`Ready to import (${{ disposition: entry.disposition }})`}
                      </Text>
                    )}
                  </ListSection>
                );
              })}
            </ListSection>

            <ListSection
              title={gt`Warm-up`}
              footer={gt`Warm-up checks are off by default so imported accounts are not probed automatically.`}
              separated
            >
              <ListToggleRow
                label={gt`Enable warm-up checks`}
                value={reviewState.warmUpOptions.enableAutomation}
                disabled={committing}
                onValueChange={(value) =>
                  dispatch({
                    type: "set_warm_up_options",
                    environmentId: environment.environmentId,
                    patch: { enableAutomation: value },
                  })
                }
              />
            </ListSection>
          </>
        ) : null}

        {commitResult ? (
          <ListSection title={gt`Import outcome`} problem={error ?? undefined} separated>
            {commitResult.outcomes.map((outcome) => (
              <ListActionRow
                key={outcome.archiveLocalId}
                label={outcome.archiveLocalId}
                description={
                  isUnresolvedCommitOutcome(outcome)
                    ? gt`Unresolved (${{ status: outcome.status }})`
                    : gt`Imported (${{ status: outcome.status }})`
                }
                disabled
                onPress={() => {}}
              />
            ))}
            {unresolvedEntries.length > 0 ? (
              <ListActionRow
                label={gt`Retry unresolved only (${{ count: unresolvedEntries.length }})`}
                loading={committing}
                disabled={committing}
                onPress={() => void handleRetryUnresolved()}
              />
            ) : null}
          </ListSection>
        ) : null}
      </SheetFormScrollView>
    </Sheet>
  );
}
