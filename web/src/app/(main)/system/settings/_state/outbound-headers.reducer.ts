import type { OutboundCustomHeader, OutboundCustomHeaderInput } from "@/lib/types";

/** The write-only fields of Settings this card edits. */
export type OutboundHeadersSettings = {
  outbound_custom_headers_enabled?: boolean;
  outbound_custom_headers?: OutboundCustomHeader[];
};

export type OutboundHeaderRow = {
  /** Stable React key; the API id is empty for a row that has not been saved. */
  key: string;
  id: string;
  name: string;
  /** The newly typed value. Empty means "leave the stored value alone". */
  value: string;
  enabled: boolean;
  /** GET returned value_set: the row has a value that is not shown here. */
  hasStoredValue: boolean;
  /** An explicit Clear sends value:"" instead of omitting the value. */
  clearValue: boolean;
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
      value: "",
      enabled: h.enabled,
      hasStoredValue: h.value_set,
      clearValue: false,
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
        hasStoredValue: false,
        clearValue: false,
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
        if (action.patch.value !== undefined) {
          // Typing a new value replaces a pending Clear. Typing nothing back
          // makes the value "unchanged" again (the stored one is kept).
          next.value = action.patch.value;
          next.clearValue = false;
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
      let found = false;
      const rows = state.rows.map((row) => {
        if (row.key !== action.key) return row;
        found = true;
        return { ...row, value: "", hasStoredValue: false, clearValue: true };
      });
      return found ? { ...state, rows, dirty: true } : state;
    }
    case "rowRemoved": {
      const rows = state.rows.filter((row) => row.key !== action.key);
      return rows.length === state.rows.length ? state : { ...state, rows, dirty: true };
    }
  }
}

/**
 * Build the PUT /api/settings payload. Values are only sent when the operator
 * typed a replacement or explicitly cleared a stored one; an untouched stored
 * value is omitted and the server keeps it.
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
        enabled: row.enabled,
      };
      if (row.id) out.id = row.id;
      if (row.clearValue) out.value = "";
      else if (row.value !== "") out.value = row.value;
      return out;
    }),
  };
}
