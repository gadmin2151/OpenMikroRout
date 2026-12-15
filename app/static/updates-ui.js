import { html, t, locale } from "./i18n.js";
import {
  proofForm,
  proof,
  clearProof,
  isCurrentDialog,
} from "./security-ui.js?v=1";

let status = null,
  error = "",
  request = null,
  checkError = "",
  checking = false,
  confirmedCheck = null;
const activePhases = new Set([
  "queued",
  "downloading",
  "validating",
  "installing",
  "backup",
  "restarting",
  "recovering",
]);
const phases = {
  queued: t("В очереди"),
  downloading: t("Загрузка"),
  validating: t("Проверка подписи и пакета"),
  installing: t("Подготовка окружения"),
  backup: t("Резервная копия"),
  restarting: t("Перезапуск и проверка"),
  recovering: t("Восстановление"),
  succeeded: t("Обновлено"),
  failed: t("Обновление не установлено"),
};

/** Wait for the worker's completed health check, not just a listening server. */
export function createUpdateReloadWatcher({
  fetchHealth = async () => {
    const response = await fetch("/api/health", {
      cache: "no-store",
      credentials: "same-origin",
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) throw new Error(t("Сервис перезапускается."));
    return response.json();
  },
  reload = () => window.location.reload(),
  schedule = (callback) => setTimeout(callback, 1000),
  cancel = clearTimeout,
  now = Date.now,
  onStopped = () => {},
  onPhase = () => {},
} = {}) {
  let pending = null,
    timer = null,
    reloadedVersion = "";
  function stop() {
    pending = null;
    cancel(timer);
    timer = null;
  }
  async function poll(installation) {
    try {
      const health = await fetchHealth();
      if (pending !== installation) return;
      if (health?.update?.version === installation.version) {
        if (activePhases.has(health.update.phase))
          onPhase(installation.version, health.update.phase);
        if (health.update.phase === "failed") {
          stop();
          onStopped(
            t("Обновление не установлено. Подробности — в разделе обновлений."),
          );
          return;
        }
        if (
          health.update.phase === "succeeded" &&
          health.status === "ok" &&
          health.version === installation.version
        ) {
          stop();
          reloadedVersion = installation.version;
          reload();
          return;
        }
      }
    } catch {
      // A restart temporarily interrupts requests; retry within a bounded window.
    }
    if (pending !== installation) return;
    if (now() >= installation.deadline) {
      stop();
      onStopped(
        t(
          "Не удалось дождаться обновления. Проверьте состояние сервиса и обновите страницу.",
        ),
      );
      return;
    }
    timer = schedule(() => poll(installation));
  }
  return {
    watch(version) {
      if (
        !/^\d+\.\d+\.\d+$/.test(version || "") ||
        version === pending?.version ||
        version === reloadedVersion
      )
        return;
      stop();
      pending = { version, deadline: now() + 30 * 60 * 1000 };
      void poll(pending);
    },
    stop,
  };
}

let notifyUpdate = () => {};
let renderProgress = null;
const updateReload = createUpdateReloadWatcher({
  onStopped: (message) => notifyUpdate(message, true),
  onPhase: (version, phase) => {
    if (
      status?.job?.version !== version ||
      !activePhases.has(status.job.phase) ||
      status.job.phase === phase
    )
      return;
    status.job.phase = phase;
    renderProgress?.();
  },
});

function watchUpdate(job, ctx) {
  if (!activePhases.has(job?.phase)) {
    renderProgress = null;
    return;
  }
  notifyUpdate = ctx.toast;
  const { isCurrentView, dialog, render } = ctx;
  renderProgress = () => {
    if (isCurrentView("updates") && !dialog.open) render();
  };
  updateReload.watch(job.version);
}

export function resetUpdates() {
  // The public-health watcher intentionally survives logout during a restart.
  // It retains only the target version, not authenticated session data.
  status = null;
  error = "";
  request = null;
  renderProgress = null;
  confirmedCheck = null;
  checkError = "";
  checking = false;
}

function licenseBlocked() {
  return (
    status?.ndpi_license?.required === true &&
    status.ndpi_license.accepted !== true
  );
}
function licenseMarkup(ctx) {
  const license = status?.ndpi_license;
  if (!license || typeof license !== "object") return "";
  const profiles = {
    "not-for-profit": t("Без прямого и косвенного дохода"),
    "commercial-license": t("Коммерческое соглашение с ntop"),
    "lgpl-only": t("Только LGPL core · ограниченное распознавание"),
  };
  let terms = "";
  try {
    const url = new URL(license.terms_url);
    if (
      url.protocol === "https:" &&
      url.hostname === "github.com" &&
      url.pathname.startsWith("/ntop/nDPI/") &&
      !url.username &&
      !url.password
    )
      terms = url.href;
  } catch {
    /* Missing/invalid metadata cannot create an unsafe outbound link. */
  }
  const profile = Object.hasOwn(profiles, license.profile)
    ? profiles[license.profile]
    : license.profile || "—";
  return html`<section class="security-card update-license ${licenseBlocked() ? "update-license-required" : ""}" aria-label="Условия nDPI"><div><h3>Лицензия nDPI ${ctx.e(license.version || "")}</h3><p>Ядро nDPI распространяется по LGPLv3. Дополнительные компоненты ntop бесплатны только при отсутствии прямого и косвенного дохода от их использования. Для использования с доходом требуется коммерческое соглашение с ntop.</p><p>Принятие условий не предоставляет коммерческую лицензию ntop. Профиль LGPL-only исключает дополнительные компоненты и уменьшает покрытие.</p>${license.accepted === true ? html`<p class="update-license-profile"><strong>Принятый профиль:</strong> ${ctx.e(profile)}</p>` : licenseBlocked() ? html`<p role="alert"><strong>Для установки требуется явное принятие условий администратором сервера.</strong></p><p>Выполните в каталоге OpenMikroRout на сервере:</p><pre><code>sudo ./deploy/accept-ndpi-license.sh</code></pre><p>Отказ отменяет установку и сохраняет существующую систему. Веб-панель не записывает согласие в /etc.</p>` : ""}${terms ? html`<a href="${ctx.e(terms)}" target="_blank" rel="noopener noreferrer">Прочитать условия nDPI</a>` : ""}${license.notice ? html`<details><summary>Оригинальное уведомление поставщика</summary><p>${ctx.e(license.notice)}</p></details>` : ""}</div></section>`;
}

const releaseRoot = "https://github.com/gadmin2151/OpenMikroRout/releases";
const steps = [
  "downloading",
  "validating",
  "installing",
  "backup",
  "restarting",
];

function installationBlock(ctx) {
  if (ctx.state.runtime_error)
    return t("Сначала устраните ошибку восстановления конфигурации.");
  if (ctx.state.dirty || ctx.state.pending)
    return t("Сначала примените или отмените сетевой черновик.");
  if (licenseBlocked())
    return t(
      "Примите условия nDPI на сервере: sudo ./deploy/accept-ndpi-license.sh",
    );
  return "";
}

function updateHeadline(latest, job) {
  if (checking) return t("Проверяем GitHub…");
  if (activePhases.has(job?.phase)) return t(phases[job.phase]);
  if (error || checkError) return t("Проверка не удалась");
  if (!status) return t("Загрузка состояния…");
  if (!status.enabled) return t("Обновление через панель недоступно");
  if (latest?.expired)
    return t("Срок проверки истёк. Проверьте обновления снова.");
  if (!latest) return t("Проверьте наличие новой версии");
  if (latest.available) return t("Доступно обновление");
  return latest.version === status.current_version
    ? t("Установлена актуальная версия")
    : t("Установлена более новая версия");
}

function jobMarkup(ctx, job) {
  if (!job) return "";
  const active = activePhases.has(job.phase);
  const index = steps.indexOf(job.phase);
  const e = ctx.e;
  return html`<section class="update-job" aria-label="Ход установки">
    <strong>${e(t(active ? "Установка" : "Последняя установка"))} · ${e(job.version)}</strong>
    ${active && job.phase !== "recovering" ? html`<ol>${steps.map((phase, i) => html`<li class="${i < index ? "done" : ""}" ${i === index ? 'aria-current="step"' : ""}>${e(t(phases[phase]))}</li>`).join("")}</ol>` : ""}
    ${!active ? html`<span class="${job.phase === "failed" ? "update-error" : ""}">${e(t(phases[job.phase] || job.phase))} · ${e(new Date(job.updated_at * 1000).toLocaleString(locale()))}</span>` : ""}
    ${job.phase === "failed" && job.message ? html`<p>${e(t(job.message))}</p>` : ""}
    ${job.error ? html`<p class="update-error" role="alert">${e(t(job.error))}</p>` : ""}
  </section>`;
}

export function renderUpdates(ctx) {
  if (!ctx.canWrite() || !ctx.currentUser)
    return html`<div class="empty">Обновления доступны пользователям full после входа.</div>`;
  const e = ctx.e;
  const job = status?.job;
  const active = activePhases.has(job?.phase);
  const latest = active || checking ? null : status?.latest;
  const blocked =
    ctx.busy || ctx.offline || checking || active || !status?.enabled;
  const reason = latest?.available ? installationBlock(ctx) : "";
  const installable =
    latest?.available && !latest.expired && !error && !checkError && !reason;
  const license = licenseMarkup(ctx);
  const checked = latest?.checked_at
    ? new Date(latest.checked_at * 1000).toLocaleString(locale())
    : "—";
  const release = active ? job.version : latest?.version;
  return html`<div class="feature-page updates-page">
    <section class="update-panel" aria-label="Обновление OpenMikroRout">
      <div class="update-heading">
        <h2 role="status">${e(updateHeadline(latest, job))}</h2>
        <span>Стабильный канал</span>
      </div>
      <dl class="update-versions">
        <div><dt>Установленная версия</dt><dd>${e(status?.current_version || ctx.state.version)} ${status?.current_commit ? html`<small>${e(status.current_commit.slice(0, 12))}</small>` : ""}</dd></div>
        <div><dt>${active ? t("Целевая версия") : t("Последний выпуск")}</dt><dd>${e(release || "—")} ${release && /^\d+\.\d+\.\d+$/.test(release) ? html`<a href="${releaseRoot}/tag/v${e(release)}" target="_blank" rel="noopener noreferrer">Что нового</a>` : ""}</dd></div>
        <div><dt>Последняя проверка</dt><dd>${e(checked)}</dd></div>
      </dl>
      <div class="update-buttons">
        <button class="${installable ? "" : "primary"}" data-action="updates-check" ${blocked ? "disabled" : ""}>${ctx.icon("refresh")}${checking ? t("Проверяем GitHub…") : t("Проверить обновления")}</button>
        <button class="${installable ? "primary" : ""}" data-action="updates-open" ${blocked || !installable ? "disabled" : ""}>${ctx.icon("download")}Установить и перезапустить сервис</button>
      </div>
      ${error || checkError || status?.error ? html`<p class="update-error" role="alert">${e(error || checkError || t(status.error))}</p>` : ""}
      ${reason ? html`<p class="update-reason">${e(reason)}</p>` : ""}
    </section>
    ${jobMarkup(ctx, job)}
    <p class="feature-note">Сервис сохранит резервную копию и перезапустится. Если новая версия не запустится, вернётся прежняя. После обновления войдите снова.</p>
    <div class="update-source">${ctx.icon("lock")}<span>Проверка подписи Ed25519 и SHA-256</span><a href="${releaseRoot}" target="_blank" rel="noopener noreferrer">gadmin2151/OpenMikroRout</a></div>
    ${license && status.ndpi_license.accepted === true ? html`<details><summary>Условия nDPI</summary>${license}</details>` : license}
  </div>`;
}

export async function refreshUpdates(ctx) {
  if (checking || request || !ctx.isCurrentView("updates")) return request;
  const generation = ctx.generation;
  const operation = (async () => {
    try {
      const result = await Promise.resolve().then(() => ctx.api("updates"));
      if (generation !== ctx.getGeneration() || operation !== request) return;
      const changed =
        JSON.stringify(status) !== JSON.stringify(result) || error;
      status = result;
      error = "";
      if (result.latest || activePhases.has(result.job?.phase)) checkError = "";
      watchUpdate(result.job, ctx);
      if (changed && ctx.isCurrentView("updates") && !ctx.dialog.open)
        ctx.render();
    } catch (failure) {
      if (
        generation === ctx.getGeneration() &&
        operation === request &&
        ctx.isCurrentView("updates")
      ) {
        error = failure.message;
        if (!ctx.dialog.open) ctx.render();
      }
    } finally {
      if (request === operation) request = null;
    }
  })();
  request = operation;
  return operation;
}

export async function handleUpdatesAction(button, ctx) {
  const action = button.dataset.action;
  if (!["updates-check", "updates-open", "updates-apply"].includes(action))
    return false;
  if (!ctx.canWrite() || !ctx.currentUser)
    throw new Error(t("Нужна учётная запись full."));
  const current = () => ctx.generation === ctx.getGeneration();
  await ctx.run(async () => {
    if (action === "updates-check") {
      if (checking || activePhases.has(status?.job?.phase)) return;
      request = null;
      checking = true;
      error = "";
      checkError = "";
      confirmedCheck = null;
      if (status && ctx.isCurrentView("updates")) ctx.render();
      try {
        const result = await ctx.api("updates/check", { method: "POST" });
        if (!current()) return;
        status = result;
        error = "";
      } catch (failure) {
        if (!current()) return;
        if (status) status.latest = null;
        checkError = failure.message;
      } finally {
        if (current()) checking = false;
      }
      if (ctx.isCurrentView("updates")) ctx.render();
      return;
    }
    const reason = installationBlock(ctx);
    if (reason) throw new Error(reason);
    if (
      !status?.enabled ||
      !status.latest?.available ||
      status.latest.expired ||
      checking ||
      error ||
      checkError ||
      ctx.offline ||
      activePhases.has(status.job?.phase)
    )
      throw new Error(t("Сначала проверьте доступную версию."));
    if (action === "updates-open") {
      confirmedCheck = status.latest.check_id;
      ctx.dialogFrame(
        html`Установить OpenMikroRout ${ctx.e(status.latest.version)}?`,
        t("Подтвердите свои учётные данные."),
        proofForm(
          ctx,
          "update-proof-form",
          t(
            "OpenMikroRout перезапустится без перезагрузки сервера. Настройки и учётные записи сохранятся. После установки войдите снова.",
          ),
        ),
        html`<button data-action="close">Отмена</button><button class="primary" data-action="updates-apply">Установить и перезапустить сервис</button>`,
      );
      return;
    }
    if (!confirmedCheck || confirmedCheck !== status.latest.check_id)
      throw new Error(t("Выпуск изменился. Проверьте обновления снова."));
    const body = proof(ctx, "update-proof-form");
    if (!body) return;
    body.check_id = confirmedCheck;
    request = null;
    const job = await ctx.api("updates/apply", {
      method: "POST",
      body: JSON.stringify(body),
    });
    if (!current()) return;
    if (isCurrentDialog(ctx, button)) {
      clearProof(ctx);
      ctx.dialog.close();
    }
    confirmedCheck = null;
    status.latest = null;
    status.job = job;
    watchUpdate(job, ctx);
    ctx.render();
    ctx.toast(
      t(
        "Обновление запущено. После проверки запуска страница обновится автоматически.",
      ),
    );
  });
  return true;
}
