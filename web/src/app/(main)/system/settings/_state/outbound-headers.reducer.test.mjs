import {
  initialOutboundHeadersState,
  outboundHeadersPatch,
  outboundHeadersReducer,
} from "./outbound-headers.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const loadedSettings = {
  outbound_custom_headers_enabled: true,
  outbound_custom_headers: [
    { id: "tenant", name: "X-Tenant-ID", enabled: true, value_set: true },
    { id: "off", name: "X-Off", enabled: false, value_set: false },
  ],
};

const loaded = outboundHeadersReducer(initialOutboundHeadersState, {
  type: "loaded",
  settings: loadedSettings,
});

test("loading seeds rows with blank inputs, stored-value flags and no dirty state", () => {
  assert.equal(loaded.enabled, true);
  assert.equal(loaded.dirty, false);
  assert.equal(loaded.rows.length, 2);
  assert.equal(loaded.rows[0].value, "");
  assert.equal(loaded.rows[0].hasStoredValue, true);
  assert.equal(loaded.rows[0].enabled, true);
  assert.equal(loaded.rows[0].id, "tenant");
  assert.equal(loaded.rows[1].enabled, false);
  assert.equal(loaded.rows[1].hasStoredValue, false);
});

test("saving loaded rows omits untouched stored values and keeps all ids", () => {
  const patch = outboundHeadersPatch(loaded);
  assert.equal(patch.outbound_custom_headers_enabled, true);
  assert.deepEqual(patch.outbound_custom_headers, [
    { id: "tenant", name: "X-Tenant-ID", enabled: true },
    { id: "off", name: "X-Off", enabled: false },
  ]);
  assert.equal(Object.hasOwn(patch.outbound_custom_headers[0], "value"), false);
  assert.equal(Object.hasOwn(patch.outbound_custom_headers[1], "value"), false);
});

test("master and per-row switches are independent and dirty the draft", () => {
  const allOff = outboundHeadersReducer(loaded, { type: "masterChanged", enabled: false });
  assert.equal(allOff.enabled, false);
  assert.equal(allOff.dirty, true);
  assert.equal(allOff.rows[0].enabled, true);
  assert.equal(outboundHeadersPatch(allOff).outbound_custom_headers_enabled, false);

  const rowOff = outboundHeadersReducer(loaded, {
    type: "rowChanged",
    key: "tenant",
    patch: { enabled: false },
  });
  assert.equal(rowOff.enabled, true);
  assert.equal(rowOff.rows[0].enabled, false);
  assert.equal(rowOff.dirty, true);
  assert.equal(outboundHeadersPatch(rowOff).outbound_custom_headers_enabled, true);
});

test("editing name or typing a replacement keeps the id and sends the new value", () => {
  const renamed = outboundHeadersReducer(loaded, {
    type: "rowChanged",
    key: "tenant",
    patch: { name: "X-Renamed" },
  });
  const typed = outboundHeadersReducer(renamed, {
    type: "rowChanged",
    key: "tenant",
    patch: { value: "new-secret" },
  });
  const patch = outboundHeadersPatch(typed);
  assert.deepEqual(patch.outbound_custom_headers[0], {
    id: "tenant",
    name: "X-Renamed",
    enabled: true,
    value: "new-secret",
  });
  assert.equal(patch.outbound_custom_headers[1].value, undefined);
  assert.equal(Object.hasOwn(patch.outbound_custom_headers[1], "value"), false);
});

test("clearing the input after typing restores 'keep stored' instead of clearing", () => {
  const typed = outboundHeadersReducer(loaded, {
    type: "rowChanged",
    key: "tenant",
    patch: { value: "temporary" },
  });
  const erased = outboundHeadersReducer(typed, {
    type: "rowChanged",
    key: "tenant",
    patch: { value: "" },
  });
  assert.equal(erased.rows[0].hasStoredValue, true);
  assert.equal(erased.rows[0].value, "");
  assert.equal(erased.rows[0].clearValue, false);
  assert.equal(Object.hasOwn(outboundHeadersPatch(erased).outbound_custom_headers[0], "value"), false);
});

test("Clear sends an explicit empty value and a later typing replaces the clear", () => {
  const cleared = outboundHeadersReducer(loaded, { type: "rowCleared", key: "tenant" });
  assert.equal(cleared.rows[0].hasStoredValue, false);
  assert.equal(cleared.rows[0].clearValue, true);
  assert.equal(outboundHeadersPatch(cleared).outbound_custom_headers[0].value, "");

  const retyped = outboundHeadersReducer(cleared, {
    type: "rowChanged",
    key: "tenant",
    patch: { value: "replacement" },
  });
  assert.equal(retyped.rows[0].clearValue, false);
  assert.equal(outboundHeadersPatch(retyped).outbound_custom_headers[0].value, "replacement");
});

test("adding, removing and saving rows updates the exact wholesale payload", () => {
  const added = outboundHeadersReducer(loaded, { type: "rowAdded", key: "new-0" });
  assert.equal(added.rows.length, 3);
  assert.equal(added.rows[2].enabled, true);
  assert.equal(added.dirty, true);
  assert.deepEqual(outboundHeadersPatch(added).outbound_custom_headers[2], { name: "", enabled: true });

  const named = outboundHeadersReducer(added, {
    type: "rowChanged",
    key: "new-0",
    patch: { name: "X-New" },
  });
  assert.deepEqual(outboundHeadersPatch(named).outbound_custom_headers[2], {
    name: "X-New",
    enabled: true,
  });

  const removed = outboundHeadersReducer(named, { type: "rowRemoved", key: "tenant" });
  assert.deepEqual(
    outboundHeadersPatch(removed).outbound_custom_headers.map((h) => h.name),
    ["X-Off", "X-New"],
  );

  const saved = outboundHeadersReducer(removed, {
    type: "loaded",
    settings: {
      outbound_custom_headers_enabled: true,
      outbound_custom_headers: [
        { id: "off", name: "X-Off", enabled: false, value_set: false },
        { id: "generated", name: "X-New", enabled: true, value_set: true },
      ],
    },
  });
  assert.equal(saved.dirty, false);
  assert.equal(saved.rows[1].id, "generated");
  assert.equal(saved.rows[1].value, "");
  assert.equal(saved.rows[1].hasStoredValue, true);
  assert.equal(outboundHeadersPatch(saved).outbound_custom_headers[1].value, undefined);
});

test("unknown rows and no-op switches return the same state", () => {
  assert.equal(
    outboundHeadersReducer(loaded, { type: "rowChanged", key: "missing", patch: { enabled: false } }),
    loaded,
  );
  assert.equal(outboundHeadersReducer(loaded, { type: "rowRemoved", key: "missing" }), loaded);
  assert.equal(outboundHeadersReducer(loaded, { type: "rowCleared", key: "missing" }), loaded);
  assert.equal(outboundHeadersReducer(loaded, { type: "masterChanged", enabled: true }), loaded);
});
