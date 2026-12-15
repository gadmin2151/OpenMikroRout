import test from "node:test";
import assert from "node:assert/strict";
import {
  handleSecurityAction,
  renderSecurity,
} from "../../app/static/security-ui.js";
import {
  renderUpdates,
  handleUpdatesAction,
} from "../../app/static/updates-ui.js";
import { isReadAction } from "../../app/static/access-ui.js";
import {
  refreshConnections,
  resetConnections,
} from "../../app/static/connections-ui.js";

const e = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (char) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        char
      ],
  );
const ctx = {
  e,
  icon: () => "",
  currentUser: {
    id: "one",
    username: "<admin>",
    role: "read",
    totp_enabled: false,
  },
  canWrite: () => false,
  state: { version: "0.3.0" },
};

test("read accounts can manage their own factor but cannot reset others or start updates", () => {
  for (const action of [
    "security-enroll",
    "security-setup",
    "security-confirm",
    "security-disable",
    "connections-filter",
    "query-builder-clear",
  ])
    assert.equal(isReadAction(action), true, action);
  for (const action of [
    "user-totp-reset",
    "user-totp-reset-confirm",
    "updates-check",
    "updates-open",
    "updates-apply",
  ])
    assert.equal(isReadAction(action), false, action);
});

test("security page defaults to disabled and never interpolates account markup or private fields", () => {
  const html = renderSecurity({
    ...ctx,
    securityStatus: {
      enabled: false,
      secret: "MUST-NOT-APPEAR",
      recovery_codes: ["MUST-NOT-APPEAR"],
    },
  });
  assert.match(html, /2FA выключена/);
  assert.match(html, /Включить 2FA/);
  assert.match(html, /&lt;admin&gt;/);
  assert.ok(!html.includes("<admin>") && !html.includes("MUST-NOT-APPEAR"));
  const active = renderSecurity({
    ...ctx,
    securityStatus: { enabled: true, recovery_codes_remaining: 7 },
  });
  assert.match(active, /2FA включена/);
  assert.match(active, /<b>7<\/b>/);
});

test("late authenticator responses stay in their original session and dialog", async () => {
  const original = globalThis.FormData;
  globalThis.FormData = class {
    get() {
      return "";
    }
  };
  try {
    for (const action of ["security-setup", "security-confirm"]) {
      for (const change of ["session", "closed", "replaced", "current"]) {
        let generation = 1;
        let active = true;
        let shown = 0;
        let refreshed = 0;
        let statusReads = 0;
        const button = { dataset: { action } };
        const enrollment = { innerHTML: "" };
        const dialog = {
          open: true,
          contains: (node) => node === button && active,
          querySelectorAll: () => [],
          querySelector: (selector) =>
            selector === "#security-enrollment"
              ? enrollment
              : { reportValidity: () => true, focus: () => {} },
        };
        await handleSecurityAction(button, {
          ...ctx,
          dialog,
          generation,
          getGeneration: () => generation,
          run: (fn) => fn(),
          refreshCurrentUser: () => refreshed++,
          refreshSecurity: () => statusReads++,
          dialogFrame: () => shown++,
          api: async () => {
            if (change === "session") generation++;
            if (change === "closed") dialog.open = false;
            if (change === "replaced") active = false;
            return { secret: "example", recovery_codes: ["example"] };
          },
        });
        assert.equal(
          Boolean(enrollment.innerHTML),
          action === "security-setup" && change === "current",
        );
        assert.equal(
          shown,
          Number(action === "security-confirm" && change === "current"),
        );
        assert.equal(
          refreshed,
          Number(action === "security-confirm" && change !== "session"),
        );
        assert.equal(statusReads, refreshed);
      }
    }
  } finally {
    globalThis.FormData = original;
  }
});

test("forged update actions are rejected before any request or dialog", async () => {
  let calls = 0;
  assert.match(renderUpdates(ctx), /доступны пользователям full/);
  await assert.rejects(
    handleUpdatesAction(
      { dataset: { action: "updates-apply" } },
      { ...ctx, api: () => calls++ },
    ),
    /full/,
  );
  assert.equal(calls, 0);
});

test("incoming monitor escapes packet-derived content and drops data when the session changes", async () => {
  const original = globalThis.document;
  const target = { innerHTML: "" };
  globalThis.document = { querySelector: () => target };
  let generation = 1;
  const monitor = {
    ...ctx,
    generation: 1,
    getGeneration: () => generation,
    isCurrentView: () => true,
    api: async () => ({
      available: true,
      demo: false,
      timestamp: 1700000000,
      total: 1,
      matched: 1,
      partial: false,
      items: [
        {
          protocol: "tcp",
          source: '<img src=x onerror="bad">',
          destination: "203.0.113.1",
          source_port: 10000,
          destination_port: 3389,
          state: "SYN_SENT",
          interface: "eth0",
          packets: null,
          bytes: null,
          expires_in: 30,
        },
      ],
    }),
  };
  try {
    await refreshConnections(monitor);
    assert.match(target.innerHTML, /&lt;img/);
    assert.ok(!target.innerHTML.includes("<img"));
    resetConnections();
    target.innerHTML = "";
    generation++;
    await refreshConnections(monitor);
    assert.equal(target.innerHTML, "");
  } finally {
    resetConnections();
    globalThis.document = original;
  }
});
