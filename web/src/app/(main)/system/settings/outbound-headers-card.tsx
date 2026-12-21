"use client";

import * as React from "react";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ListPlusIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type { Settings } from "@/lib/types";

import {
  initialOutboundHeadersState,
  outboundHeadersPatch,
  outboundHeadersReducer,
} from "./_state/outbound-headers.reducer";

const MAX_HEADERS = 50;

type Props = {
  settings?: Settings;
  loaded: boolean;
};

/** Settings card for process-wide custom request headers. */
export function OutboundHeadersCard({ settings, loaded }: Props) {
  const queryClient = useQueryClient();
  const [draft, dispatch] = React.useReducer(outboundHeadersReducer, initialOutboundHeadersState);
  const [seeded, setSeeded] = React.useState(false);
  const nextKey = React.useRef(0);

  React.useEffect(() => {
    if (seeded || !loaded || !settings) return;
    dispatch({ type: "loaded", settings });
    setSeeded(true);
  }, [seeded, loaded, settings]);

  const save = useMutation({
    mutationFn: () => api.setSettings(outboundHeadersPatch(draft)),
    onSuccess: (saved) => {
      dispatch({ type: "loaded", settings: saved });
      void writeQueryData(queryClient, queryKeys.settings(), saved);
      toast.success(t("Saved custom request headers"));
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  const ready = loaded && seeded;
  const saving = save.isPending;
  const hasBlankName = draft.rows.some((row) => !row.name.trim());
  const addRow = () => {
    dispatch({ type: "rowAdded", key: `new-${nextKey.current++}` });
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6" data-testid="outbound-headers-settings">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ListPlusIcon className="size-4" />
          {t("Custom request headers")}
        </CardTitle>
        <CardDescription>
          {t(
            "Add one or more HTTP headers to every outbound request made by ARTEX's clients: LLM calls, web search, WebFetch, MCP, notifications, custom HTTP tools, replay, probes and target requests. The master switch disables all of them; each row has its own switch.",
          )}
          <br />
          {t(
            "Headers override same-named request headers. Values are encrypted at rest and never returned, so leave a value blank to keep the stored one.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="outbound-headers-enabled" className="text-sm font-normal text-muted-foreground">
            {t("Enable all custom headers")} · {draft.enabled ? t("Enabled") : t("Disabled")}
          </Label>
          <Switch
            id="outbound-headers-enabled"
            checked={draft.enabled}
            disabled={!ready || saving}
            onCheckedChange={(enabled) => dispatch({ type: "masterChanged", enabled })}
          />
        </div>
        <p className="text-muted-foreground text-xs">
          {t("Rows with the switch off keep their stored value and are not sent.")}
        </p>

        {draft.rows.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No custom headers configured.")}</p>
        ) : (
          <div className="flex flex-col gap-2">
            {draft.rows.map((row, index) => (
              <div key={row.key} className="border-border/60 bg-muted/20 flex flex-col gap-2 rounded-md border p-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Switch
                      aria-label={`${t("Enabled")}: ${row.name || index + 1}`}
                      checked={row.enabled}
                      disabled={!ready || saving}
                      onCheckedChange={(enabled) => dispatch({ type: "rowChanged", key: row.key, patch: { enabled } })}
                    />
                    <span className="text-muted-foreground text-xs">{row.enabled ? t("Enabled") : t("Disabled")}</span>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={t("Remove header")}
                    title={t("Remove header")}
                    disabled={!ready || saving}
                    onClick={() => dispatch({ type: "rowRemoved", key: row.key })}
                  >
                    <Trash2Icon />
                  </Button>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <Input
                    aria-label={t("Header name")}
                    placeholder={t("Header name")}
                    autoComplete="off"
                    spellCheck={false}
                    className="font-mono text-xs"
                    value={row.name}
                    disabled={!ready || saving}
                    onChange={(e) => dispatch({ type: "rowChanged", key: row.key, patch: { name: e.target.value } })}
                  />
                  <div className="flex items-center gap-2">
                    <Input
                      aria-label={t("Header value")}
                      type="password"
                      autoComplete="off"
                      placeholder={row.hasStoredValue ? t("Stored value (leave blank to keep)") : t("Header value")}
                      className="font-mono text-xs"
                      value={row.value}
                      disabled={!ready || saving}
                      onChange={(e) => dispatch({ type: "rowChanged", key: row.key, patch: { value: e.target.value } })}
                    />
                    {row.hasStoredValue && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        title={t("Clear stored value")}
                        disabled={!ready || saving}
                        onClick={() => dispatch({ type: "rowCleared", key: row.key })}
                      >
                        {t("Clear")}
                      </Button>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {hasBlankName && (
          <p className="text-destructive text-xs" role="alert">
            {t("Every custom header needs a name")}
          </p>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            onClick={addRow}
            disabled={!ready || saving || draft.rows.length >= MAX_HEADERS}
          >
            <PlusIcon data-icon="inline-start" />
            {t("Add header")}
          </Button>
          <Button
            type="button"
            onClick={() => save.mutate()}
            disabled={!ready || saving || !draft.dirty || hasBlankName}
          >
            {saving ? t("Saving…") : t("Save")}
          </Button>
          {draft.dirty && !saving && <span className="text-muted-foreground text-xs">{t("Unsaved changes")}</span>}
        </div>
      </CardContent>
    </Card>
  );
}
