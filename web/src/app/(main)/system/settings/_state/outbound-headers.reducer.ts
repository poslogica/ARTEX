import type { OutboundCustomHeader, OutboundCustomHeaderInput } from "@/lib/types";

/** The fields of Settings this card edits. */
export type OutboundHeadersSettings = {
  outbound_custom_headers_enabled?: boolean;
  outbound_custom_headers?: OutboundCustomHeader[];
};

export type OutboundHeaderRow = {
  /** Stable React key; the API id is empty for a row that has not been saved. */
  key: string;
  id: string;
  name: string;
  /** The visible value shown in the editor; saved back on every save. */
  value: string;
  enabled: boolean;
};

export type OutboundHeadersState = {
  enabled: boolean;
  rows: OutboundHeaderRow[];
  dirty: boolean;
};

export type OutboundHeadersAction =
  | { type: "loaded"; settings: OutboundHeadersSettings }
  | { type: "masterChanged"; enabled: boolean }
  | { type: "rowAdded"; key: string }
  | { type: "rowChanged"; key: string; patch: { name?: string; value?: string; enabled?: boolean } }
  | { type: "rowCleared"; key: string }
  | { type: "rowRemoved"; key: string };

export const initialOutboundHeadersState: OutboundHeadersState = { enabled: false, rows: [], dirty: false };

function fromSettings(settings: OutboundHeadersSettings): OutboundHeadersState {
  return {
    enabled: !!settings.outbound_custom_headers_enabled,
    rows: (settings.outbound_custom_headers ?? []).map((h, i) => ({
      key: h.id || `saved-${i}`,
      id: h.id,
      name: h.name,
      value: h.value ?? "",
      enabled: h.enabled,
    })),
    dirty: false,
  };
}

export function outboundHeadersReducer(
  state: OutboundHeadersState,
  action: OutboundHeadersAction,
): OutboundHeadersState {
  switch (action.type) {
    case "loaded":
      return fromSettings(action.settings);
    case "masterChanged":
      return action.enabled === state.enabled ? state : { ...state, enabled: action.enabled, dirty: true };
    case "rowAdded": {
      const row: OutboundHeaderRow = {
        key: action.key,
        id: "",
        name: "",
        value: "",
        enabled: true,
      };
      return { ...state, rows: [...state.rows, row], dirty: true };
    }
    case "rowChanged": {
      let changed = false;
      const rows = state.rows.map((row) => {
        if (row.key !== action.key) return row;
        const next = { ...row };
        let rowChanged = false;
        if (action.patch.name !== undefined && action.patch.name !== row.name) {
          next.name = action.patch.name;
          rowChanged = true;
        }
        if (action.patch.enabled !== undefined && action.patch.enabled !== row.enabled) {
          next.enabled = action.patch.enabled;
          rowChanged = true;
        }
        if (action.patch.value !== undefined && action.patch.value !== row.value) {
          next.value = action.patch.value;
          rowChanged = true;
        }
        if (!rowChanged) return row;
        changed = true;
        return next;
      });
      if (!changed) return state;
      return { ...state, rows, dirty: true };
    }
    case "rowCleared": {
      let changed = false;
      const rows = state.rows.map((row) => {
        if (row.key !== action.key || row.value === "") return row;
        changed = true;
        return { ...row, value: "" };
      });
      return changed ? { ...state, rows, dirty: true } : state;
    }
    case "rowRemoved": {
      const rows = state.rows.filter((row) => row.key !== action.key);
      return rows.length === state.rows.length ? state : { ...state, rows, dirty: true };
    }
  }
}

/**
 * Build the PUT /api/settings payload. Every row sends the value currently
 * shown in the editor so clearing or replacing the text field takes effect.
 */
export function outboundHeadersPatch(state: OutboundHeadersState): {
  outbound_custom_headers_enabled: boolean;
  outbound_custom_headers: OutboundCustomHeaderInput[];
} {
  return {
    outbound_custom_headers_enabled: state.enabled,
    outbound_custom_headers: state.rows.map((row) => {
      const out: OutboundCustomHeaderInput = {
        name: row.name.trim(),
        value: row.value,
        enabled: row.enabled,
      };
      if (row.id) out.id = row.id;
      return out;
    }),
  };
}
