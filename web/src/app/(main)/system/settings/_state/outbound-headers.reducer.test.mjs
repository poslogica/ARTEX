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
    { id: "tenant", name: "X-Tenant-ID", value: "tenant-secret", enabled: true, value_set: true },
    { id: "off", name: "X-Off", value: "", enabled: false, value_set: false },
  ],
};

const loaded = outboundHeadersReducer(initialOutboundHeadersState, {
  type: "loaded",
  settings: loadedSettings,
});

test("loading seeds each row with its visible stored value and no dirty state", () => {
  assert.equal(loaded.enabled, true);
  assert.equal(loaded.dirty, false);
  assert.equal(loaded.rows.length, 2);
  assert.equal(loaded.rows[0].value, "tenant-secret");
  assert.equal(loaded.rows[0].enabled, true);
  assert.equal(loaded.rows[0].id, "tenant");
  assert.equal(loaded.rows[1].value, "");
  assert.equal(loaded.rows[1].enabled, false);
});

test("saving loaded rows sends the values shown in the editor and keeps all ids", () => {
  const patch = outboundHeadersPatch(loaded);
  assert.equal(patch.outbound_custom_headers_enabled, true);
  assert.deepEqual(patch.outbound_custom_headers, [
    { id: "tenant", name: "X-Tenant-ID", value: "tenant-secret", enabled: true },
    { id: "off", name: "X-Off", value: "", enabled: false },
  ]);
});

test("master and per-row switches are independent and preserve visible values", () => {
  const allOff = outboundHeadersReducer(loaded, { type: "masterChanged", enabled: false });
  assert.equal(allOff.enabled, false);
  assert.equal(allOff.dirty, true);
  assert.equal(allOff.rows[0].enabled, true);
  assert.equal(outboundHeadersPatch(allOff).outbound_custom_headers_enabled, false);
  assert.equal(outboundHeadersPatch(allOff).outbound_custom_headers[0].value, "tenant-secret");

  const rowOff = outboundHeadersReducer(loaded, {
    type: "rowChanged",
    key: "tenant",
    patch: { enabled: false },
  });
  assert.equal(rowOff.enabled, true);
  assert.equal(rowOff.rows[0].enabled, false);
  assert.equal(rowOff.rows[0].value, "tenant-secret");
  assert.equal(rowOff.dirty, true);
  assert.equal(outboundHeadersPatch(rowOff).outbound_custom_headers[0].value, "tenant-secret");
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
  assert.equal(patch.outbound_custom_headers[1].value, "");
});

test("deleting the visible value sends an explicit empty value so the row is cleared", () => {
  const erased = outboundHeadersReducer(loaded, {
    type: "rowChanged",
    key: "tenant",
    patch: { value: "" },
  });
  assert.equal(erased.rows[0].value, "");
  assert.equal(erased.dirty, true);
  assert.equal(outboundHeadersPatch(erased).outbound_custom_headers[0].value, "");
});

test("Clear empties the visible value and a later typing replaces it", () => {
  const cleared = outboundHeadersReducer(loaded, { type: "rowCleared", key: "tenant" });
  assert.equal(cleared.rows[0].value, "");
  assert.equal(outboundHeadersPatch(cleared).outbound_custom_headers[0].value, "");
  assert.equal(outboundHeadersReducer(cleared, { type: "rowCleared", key: "tenant" }), cleared);

  const retyped = outboundHeadersReducer(cleared, {
    type: "rowChanged",
    key: "tenant",
    patch: { value: "replacement" },
  });
  assert.equal(retyped.rows[0].value, "replacement");
  assert.equal(outboundHeadersPatch(retyped).outbound_custom_headers[0].value, "replacement");
});

test("adding, removing and saving rows updates the exact wholesale payload", () => {
  const added = outboundHeadersReducer(loaded, { type: "rowAdded", key: "new-0" });
  assert.equal(added.rows.length, 3);
  assert.equal(added.rows[2].enabled, true);
  assert.equal(added.dirty, true);
  assert.deepEqual(outboundHeadersPatch(added).outbound_custom_headers[2], { name: "", value: "", enabled: true });

  const named = outboundHeadersReducer(added, {
    type: "rowChanged",
    key: "new-0",
    patch: { name: "X-New" },
  });
  assert.deepEqual(outboundHeadersPatch(named).outbound_custom_headers[2], {
    name: "X-New",
    value: "",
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
        { id: "off", name: "X-Off", value: "", enabled: false, value_set: false },
        { id: "generated", name: "X-New", value: "generated-value", enabled: true, value_set: true },
      ],
    },
  });
  assert.equal(saved.dirty, false);
  assert.equal(saved.rows[1].id, "generated");
  assert.equal(saved.rows[1].value, "generated-value");
  assert.equal(outboundHeadersPatch(saved).outbound_custom_headers[1].value, "generated-value");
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
