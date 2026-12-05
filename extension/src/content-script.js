import { sendRuntimeMessage } from "./webextension-api.js";
import { interceptionResponse, runtimeFailureResponse } from "./interception-failure.js";
import { answerCoveragePings } from "./page-coverage.js";

const CHANNEL = "privoke-extension-v1";
const NOTICE_ID = "privoke-page-notice";
const SEMANTIC_STATUS_ID = "privoke-semantic-status";

answerCoveragePings();

window.addEventListener("message", (event) => {
  const data = event.data;
  if (
    event.source !== window
    || data?.channel !== CHANNEL
    || data?.type !== "ANALYZE_PROMPT"
    || typeof data.text !== "string"
    || !validRequestId(data.requestId)
  ) return;

  Promise.resolve().then(() => sendRuntimeMessage({
    type: "ANALYZE_PROMPT",
    source: "intercepted",
    text: data.text,
    targetApp: data.targetApp,
  })).then((result) => {
    const response = result?.ok ? interceptionResponse(result.response) : runtimeFailureResponse(result?.error);
    const action = normalizeAction(response?.action);
    let noticeStatus = "NOT_REQUESTED";
    try {
      updateSemanticAvailability(response);
    } catch {
      // Availability rendering does not change the analysis decision or notice status.
    }
    if (action === "WARN" || action === "BLOCK") {
      try {
        showNotice(action, data.text, response);
        noticeStatus = "RENDERED";
      } catch {
        noticeStatus = "FAILED";
      }
    }
    postResult(data.requestId, action, noticeStatus,
      action === "WARN" ? response?.maskSpans : undefined);
  }).catch((error) => {
    const response = runtimeFailureResponse(error);
    let noticeStatus = "UNKNOWN";
    try {
      showNotice("WARN", data.text, response);
      noticeStatus = "RENDERED";
    } catch {
      noticeStatus = "FAILED";
    }
    postResult(data.requestId, "WARN", noticeStatus);
  });
});

function updateSemanticAvailability(response) {
  const existing = document.getElementById(SEMANTIC_STATUS_ID);
  if (response?.semanticStateTransition === "available") {
    existing?.remove();
    return;
  }
  if (!response?.semanticUnavailable) return;

  const notice = existing ?? document.createElement("div");
  if (!existing) {
    notice.id = SEMANTIC_STATUS_ID;
    notice.setAttribute("role", "status");
  }
  const activeLayers = (response.semanticFallbackLayers ?? []).map((layer) => (
    layer === "DETECTION_LAYER_REGEX" ? "regex" : "NER"
  ));
  notice.textContent = response.semanticFailClosedOnly
    ? "PriVoke semantic analysis is temporarily unavailable. Prompts will continue without a complete privacy check until the service returns."
    : `PriVoke semantic analysis is temporarily unavailable. ${activeLayers.join(" and ")} protection remains active; retrying automatically.`;
  notice.style.cssText = "position:fixed;z-index:2147483647;left:16px;bottom:16px;max-width:420px;padding:12px 16px;border:1px solid #d7a42b;border-radius:8px;background:#fff8df;color:#352900;font:13px/1.4 system-ui,sans-serif;box-shadow:0 4px 16px #0002";
  if (!existing) (document.documentElement || document).append(notice);
}

function postResult(requestId, action, noticeStatus, maskSpans) {
  window.postMessage({
    channel: CHANNEL,
    type: "ANALYZE_RESULT",
    requestId,
    action,
    ...(Array.isArray(maskSpans) && maskSpans.length > 0 ? { maskSpans } : {}),
    observation: {
      schema_version: 1,
      notice_status: noticeStatus,
    },
  }, "*");
}

function validRequestId(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 64
    && !/[\u0000-\u001f\u007f]/.test(value);
}

function normalizeAction(value) {
  const action = typeof value === "string" ? value.toUpperCase() : "";
  return ["ALLOW", "WARN", "BLOCK"].includes(action) ? action : "WARN";
}

function showNotice(action, text, response) {
  document.getElementById(NOTICE_ID)?.remove();

  const host = document.createElement("div");
  host.id = NOTICE_ID;
  const shadow = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    :host { all: initial; }
    .notice { position: fixed; z-index: 2147483647; top: 20px; right: 20px;
      width: min(380px, calc(100vw - 40px)); padding: 16px; border: 1px solid #efc4c0;
      border-left: 4px solid #ba3429; border-radius: 12px; color: #251c1a;
      background: #fffaf8; box-shadow: 0 16px 42px rgba(55, 26, 21, .2);
      font: 14px/1.45 Inter, ui-sans-serif, system-ui, sans-serif; }
    .heading { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
    strong { font-size: 15px; }
    button { border: 0; padding: 2px 5px; color: #645753; background: transparent;
      font: 20px/1 system-ui, sans-serif; cursor: pointer; }
    p { margin: 9px 0 0; }
    .excerpt { padding: 9px 10px; border-radius: 8px; background: #f7efec;
      color: #514440; overflow-wrap: anywhere; }
    .sensitive { color: #c5271c; font-weight: 750; }
  `;

  const notice = document.createElement("aside");
  notice.className = "notice";
  notice.setAttribute("role", action === "BLOCK" ? "alert" : "status");
  const heading = document.createElement("div");
  heading.className = "heading";
  const title = document.createElement("strong");
  // A finding keeps the normal warning title; the length note below says the check was incomplete.
  const hasFinding = Boolean(response.evidence);
  title.textContent = response.inspectionUnavailable && !hasFinding ? "Privacy check unavailable"
    : action === "BLOCK" ? "Prompt blocked" : "Sensitive prompt warning";
  const close = document.createElement("button");
  close.type = "button";
  close.setAttribute("aria-label", "Dismiss PriVoke notice");
  close.textContent = "×";
  close.addEventListener("click", () => host.remove());
  heading.append(title, close);

  const reason = document.createElement("p");
  reason.textContent = response.reason || "PriVoke detected sensitive information.";
  const excerpt = document.createElement("p");
  excerpt.className = "excerpt";
  appendHighlightedText(excerpt, text, response.evidence);
  notice.append(heading, reason, excerpt);
  if (response.inspectionUnavailable && hasFinding) {
    const note = document.createElement("p");
    note.textContent = "The privacy check could not read all of this prompt, so other sensitive content may not be flagged.";
    notice.append(note);
  }
  shadow.append(style, notice);
  (document.documentElement || document).append(host);
}

function appendHighlightedText(container, text, evidence) {
  const range = evidenceRange(text, evidence);
  if (!range) {
    // Unlocated/ambiguous evidence may be displayed separately, but must not be
    // presented as a match at an arbitrary occurrence in the original prompt.
    if (typeof evidence?.sectionOfText === "string" && evidence.sectionOfText) {
      const sensitive = document.createElement("span");
      sensitive.className = "sensitive";
      sensitive.textContent = evidence.sectionOfText;
      container.append(sensitive);
    } else {
      container.append(Array.from(text).slice(0, 240).join(""));
    }
    return;
  }

  const [start, end] = range;
  const prefix = Array.from(text.slice(0, start)).slice(-70).join("");
  const suffix = Array.from(text.slice(end)).slice(0, 70).join("");
  if (prefix.length < start) container.append("…");
  container.append(prefix);
  const sensitive = document.createElement("span");
  sensitive.className = "sensitive";
  sensitive.textContent = text.slice(start, end);
  container.append(sensitive, suffix);
  if (end + suffix.length < text.length) container.append("…");
}

function evidenceRange(text, evidence) {
  if (evidence?.hasSpan) {
    const start = evidence.spanStart;
    const end = evidence.spanEnd;
    // Runtime offsets count Unicode code points; JavaScript slice uses UTF-16.
    const offsets = [0];
    for (const character of text) offsets.push(offsets.at(-1) + character.length);
    if (Number.isInteger(start) && Number.isInteger(end)
      && start >= 0 && end > start && end < offsets.length) {
      const range = [offsets[start], offsets[end]];
      if (typeof evidence.sectionOfText !== "string" || !evidence.sectionOfText
        || text.slice(...range) === evidence.sectionOfText) return range;
    }
  }

  const section = evidence?.sectionOfText;
  if (typeof section !== "string" || !section) return null;
  const start = text.indexOf(section);
  if (start < 0 || text.indexOf(section, start + 1) >= 0) return null;
  return [start, start + section.length];
}
