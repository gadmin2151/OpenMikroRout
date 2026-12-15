import test from "node:test";
import assert from "node:assert/strict";
import {
  renderBackups,
  handleBackupAction,
  handleBackupInput,
  resetBackups,
} from "../../app/static/backups-ui.js";
import { isReadAction } from "../../app/static/access-ui.js";
import { setLanguage } from "../../app/static/i18n.js";

const escape = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
function context() {
  return {
    state: { revision: 0, auth_enabled: true },
    e: escape,
    icon: () => "",
    canWrite: () => true,
    generation: 1,
    getGeneration: () => 1,
    run: async (fn) => fn(),
    render: () => {},
  };
}

test("read users may export public configuration but cannot create backups or stage imports", async () => {
  const ctx = { ...context(), canWrite: () => false };
  const html = renderBackups(ctx);
  assert.match(html, /data-action="backup-export-rsc"[^>]*>Экспорт \.rsc/);
  assert.match(html, /data-action="backup-create-open" disabled/);
  for (const action of [
    "backup-create-open",
    "backup-inspect",
    "backup-stage-open",
    "backup-stage",
  ])
    await assert.rejects(
      handleBackupAction({ dataset: { action } }, ctx),
      /full/,
    );
  assert.equal(isReadAction("backup-export-rsc"), true);
  assert.equal(isReadAction("backup-export-json"), true);
  assert.equal(isReadAction("backup-create"), false);
});

function inspectFixture() {
  const pass = { value: "" };
  const file = {
    name: "test.rsc",
    size: 100,
    text: async () => "# OpenMikroRout RSC 1",
  };
  const form = {
    reportValidity: () => true,
    dataset: { revision: "0" },
    querySelector: (selector) =>
      selector === '[name="file"]'
        ? {
            files: [file],
          }
        : pass,
  };
  return {
    querySelector: (selector) =>
      selector === "#backup-import-form" ? form : null,
  };
}

test("changing an import forgets its archive password and invalidates preview", async () => {
  const previous = globalThis.document;
  const form = inspectFixture().querySelector("#backup-import-form");
  const pass = form.querySelector('[name="archive_password"]');
  let removed = false;
  globalThis.document = {
    querySelector: (selector) =>
      selector === ".backup-preview"
        ? { remove: () => (removed = true) }
        : form,
  };
  try {
    pass.value = "obsolete";
    handleBackupInput({ target: { name: "file", closest: () => form } });
    assert.equal(pass.value, "");
    assert.equal(removed, true);
    pass.value = "unused";
    let submitted;
    await handleBackupAction(
      { dataset: { action: "backup-inspect" } },
      {
        ...context(),
        api: async (_, options) => {
          submitted = JSON.parse(options.body);
          return {};
        },
      },
    );
    assert.equal(submitted.kind, "rsc");
    assert.ok(!Object.hasOwn(submitted, "archive_password"));
    assert.equal(pass.value, "");
  } finally {
    globalThis.document = previous;
    resetBackups();
  }
});

test("replacing a file during reading or inspection cannot stage stale data", async () => {
  const previous = globalThis.document;
  try {
    for (const when of ["read", "inspect"]) {
      const form = inspectFixture().querySelector("#backup-import-form");
      let selected = {
        name: "sample.json",
        size: 2,
        text: async () => {
          if (when === "read") selected = {};
          return "{}";
        },
      };
      form.querySelector = (selector) =>
        selector === '[name="file"]' ? { files: [selected] } : { value: "" };
      globalThis.document = { querySelector: () => form };
      let calls = 0;
      await handleBackupAction(
        { dataset: { action: "backup-inspect" } },
        {
          ...context(),
          render: () => assert.fail("stale preview"),
          api: async () => {
            calls++;
            selected = {};
            return {};
          },
        },
      );
      assert.equal(calls, Number(when === "inspect"));
    }
  } finally {
    globalThis.document = previous;
    resetBackups();
  }
});

test("preview escapes uploaded text and cannot stage after another session edits the draft", async () => {
  const previous = globalThis.document;
  globalThis.document = inspectFixture();
  resetBackups();
  const ctx = {
    ...context(),
    api: async () => ({
      preview_id: "preview",
      before: { rules: 1 },
      after: { rules: 2 },
      accounts: [{ username: "<admin>", role: "full" }],
      warnings: ["<warning>"],
      script: "<script>bad</script>",
    }),
  };
  try {
    await handleBackupAction({ dataset: { action: "backup-inspect" } }, ctx);
    const html = renderBackups(ctx);
    assert.match(html, /&lt;script&gt;/);
    assert.ok(!html.includes("<admin>") && !html.includes("<script>"));
    assert.match(
      renderBackups({ ...ctx, busy: true }),
      /data-action="backup-stage-open" >Загрузить/,
    );
    ctx.state.revision = 1;
    await assert.rejects(
      handleBackupAction({ dataset: { action: "backup-stage-open" } }, ctx),
      /другой сессии/,
    );
  } finally {
    globalThis.document = previous;
    resetBackups();
  }
});

test("backup preview names application rules in the selected profile language", async () => {
  const previous = globalThis.document;
  globalThis.document = { ...inspectFixture(), documentElement: {} };
  resetBackups();
  const ctx = {
    ...context(),
    api: async () => ({
      preview_id: "apps-preview",
      before: { application_rules: 1 },
      after: { application_rules: 3 },
      accounts: [],
      warnings: [],
      script: "",
    }),
  };
  try {
    await handleBackupAction({ dataset: { action: "backup-inspect" } }, ctx);
    for (const language of ["ru", "en"]) {
      setLanguage(language);
      const markup = renderBackups(ctx);
      assert.match(
        markup,
        language === "ru"
          ? /<td>Приложения<\/td><td class="numeric">1<\/td><td class="numeric">3<\/td>/
          : /<td>Applications<\/td><td class="numeric">1<\/td><td class="numeric">3<\/td>/,
      );
      assert.doesNotMatch(markup, /application_rules/);
    }
  } finally {
    globalThis.document = previous;
    setLanguage("ru");
    resetBackups();
  }
});

test("closing or replacing the backup dialog cancels a late download", async () => {
  for (const change of ["closed", "replaced", "session"]) {
    const ctx = context();
    const input = { reportValidity: () => true, value: "test-archive-value" };
    ctx.state.auth_enabled = false;
    ctx.dialog = {
      open: true,
      contains: () => true,
      querySelector: () => input,
      close: () => assert.fail("unrelated dialog closed"),
    };
    ctx.api = async () => {
      if (change === "closed") ctx.dialog.open = false;
      if (change === "replaced") ctx.dialog.contains = () => false;
      if (change === "session") ctx.getGeneration = () => 2;
      return new globalThis.Blob(["test"]);
    };
    await handleBackupAction({ dataset: { action: "backup-create" } }, ctx);
  }
});

test("a late file preview cannot populate another user's session", async () => {
  const previous = globalThis.document;
  globalThis.document = inspectFixture();
  resetBackups();
  let generation = 1,
    renders = 0;
  const ctx = {
    ...context(),
    getGeneration: () => generation,
    render: () => renders++,
    api: async () => {
      generation = 2;
      return {
        accounts: [{ username: "PRIVATE-USER" }],
        script: "PRIVATE-SCRIPT",
      };
    },
  };
  try {
    await handleBackupAction({ dataset: { action: "backup-inspect" } }, ctx);
    assert.equal(renders, 0);
    assert.ok(!renderBackups(ctx).includes("PRIVATE-USER"));
  } finally {
    globalThis.document = previous;
    resetBackups();
  }
});
