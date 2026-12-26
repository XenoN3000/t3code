import type { ProvidersEnvironment } from "@t3tools/client-runtime/providers-matrix";
import { useGT } from "gt-react-native";
import { useState } from "react";

import { ListActionRow } from "../../components/ui/ListActionRow";
import { isProviderPortabilityEnabled } from "../../state/providerPortability";
import { SettingsSection } from "./components/SettingsSection";
import { ProviderHandoffSheet } from "./ProviderHandoffSheet";
import { ProviderLinkedAccountsSheet } from "./ProviderLinkedAccountsSheet";
import { ProviderPortabilityExportSheet } from "./ProviderPortabilityExportSheet";
import { ProviderPortabilityImportSheet } from "./ProviderPortabilityImportSheet";

type ActivePortabilitySheet = "export" | "import" | "linked" | "handoff" | null;

export function ProviderPortabilitySection(props: {
  readonly online: ReadonlyArray<ProvidersEnvironment>;
}) {
  const gt = useGT();
  const [activeSheet, setActiveSheet] = useState<ActivePortabilitySheet>(null);
  const enabledEnvironments = props.online.filter((env) =>
    isProviderPortabilityEnabled(env.config),
  );
  if (enabledEnvironments.length === 0) {
    return null;
  }

  return (
    <>
      <SettingsSection
        title={gt`Account portability`}
        separated
        footer={gt`Export encrypted .t3accounts bundles, import accounts, or manage linked host grants.`}
      >
        <ListActionRow
          icon="square.and.arrow.up"
          label={gt`Export accounts`}
          onPress={() => setActiveSheet("export")}
        />
        <ListActionRow
          icon="tray.and.arrow.down"
          label={gt`Import accounts`}
          onPress={() => setActiveSheet("import")}
        />
        <ListActionRow
          icon="link"
          label={gt`Linked accounts & grants`}
          onPress={() => setActiveSheet("linked")}
        />
        {enabledEnvironments.length > 1 ? (
          <ListActionRow
            icon="arrow.left.arrow.right"
            label={gt`Single-owner handoff`}
            onPress={() => setActiveSheet("handoff")}
          />
        ) : null}
      </SettingsSection>

      {activeSheet === "export" ? (
        <ProviderPortabilityExportSheet
          environments={enabledEnvironments}
          onClose={() => setActiveSheet(null)}
        />
      ) : null}
      {activeSheet === "import" ? (
        <ProviderPortabilityImportSheet
          environments={enabledEnvironments}
          onClose={() => setActiveSheet(null)}
        />
      ) : null}
      {activeSheet === "linked" ? (
        <ProviderLinkedAccountsSheet
          environments={enabledEnvironments}
          onClose={() => setActiveSheet(null)}
        />
      ) : null}
      {activeSheet === "handoff" ? (
        <ProviderHandoffSheet
          environments={enabledEnvironments}
          onClose={() => setActiveSheet(null)}
        />
      ) : null}
    </>
  );
}
