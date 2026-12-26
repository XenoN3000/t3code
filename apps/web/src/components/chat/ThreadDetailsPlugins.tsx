import { useAtomValue } from "@effect/atom-react";
import { scopeThreadRef } from "@t3tools/client-runtime/environment";
import { collectEnabledPluginPanels } from "@t3tools/client-runtime/plugins";
import type { EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";
import { useGT } from "gt-react";
import { memo } from "react";

import { cn } from "../../lib/utils";
import { useRightPanelStore } from "../../rightPanelStore";
import { serverEnvironment } from "../../state/server";
import { PluginPanelIcon } from "../plugins/PluginPanelIcon";
import { ThreadDetailsControl } from "./ThreadDetailsControl";
import { ThreadDetailsSection } from "./ThreadDetailsSection";
import {
  THREAD_DETAILS_PANEL_ICON_CLASS,
  THREAD_DETAILS_PANEL_LABEL_CLASS,
} from "./threadDetailsPanelStyles";

export interface ThreadDetailsPluginsProps {
  readonly environmentId: EnvironmentId;
  readonly threadId: ThreadId;
}

export const ThreadDetailsPlugins = memo(function ThreadDetailsPlugins(
  props: ThreadDetailsPluginsProps,
) {
  const gt = useGT();
  const plugins = useAtomValue(serverEnvironment.pluginsValueAtom(props.environmentId));
  const panels = collectEnabledPluginPanels(plugins, "right-panel");

  if (panels.length === 0) return null;

  const threadRef = scopeThreadRef(props.environmentId, props.threadId);

  return (
    <ThreadDetailsSection
      headingId="thread-details-plugins-heading"
      title={gt`Plugins`}
      separated={false}
    >
      <div className="flex flex-col gap-0.5" data-thread-details-compact-rows>
        {panels.map((panel) => (
          <ThreadDetailsControl
            key={`${panel.pluginId}:${panel.id}`}
            size="xs"
            variant="ghost"
            part="row"
            panel
            onClick={() =>
              useRightPanelStore.getState().openPluginPanel(threadRef, {
                environmentId: props.environmentId,
                pluginId: panel.pluginId,
                panelId: panel.id,
                title: panel.title,
              })
            }
          >
            <PluginPanelIcon
              environmentId={props.environmentId}
              pluginId={panel.pluginId}
              iconRelativePath={panel.iconRelativePath}
              className={THREAD_DETAILS_PANEL_ICON_CLASS}
            />
            <span className={cn("min-w-0 truncate", THREAD_DETAILS_PANEL_LABEL_CLASS)}>
              {panel.title}
            </span>
          </ThreadDetailsControl>
        ))}
      </div>
    </ThreadDetailsSection>
  );
});
