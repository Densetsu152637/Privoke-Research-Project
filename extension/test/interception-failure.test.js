import test from "node:test";
import assert from "node:assert/strict";
import { interceptionResponse, runtimeFailureResponse } from "../src/interception-failure.js";

test("runtime failure warns and permits website handoff", () => {
  assert.deepEqual(runtimeFailureResponse(), {
    action: "WARN",
    inspectionUnavailable: true,
    reason: "PriVoke could not complete analysis. Your prompt will be sent without a complete privacy check.",
  });
});

for (const [error, expected] of [
  [new DOMException("The operation was aborted due to timeout", "TimeoutError"), "analysis timed out"],
  ["Deadline exceeded", "analysis timed out"],
  [new Error("Extension context invalidated."), "Reload this AI page"],
  ["Could not establish connection. Receiving end does not exist.", "Reload this AI page"],
  [new TypeError("Failed to fetch"), "could not reach its local runtime"],
  ["Runtime bridge returned HTTP 503.", "could not reach its local runtime"],
]) {
  test(`known runtime failure gives fixed actionable guidance: ${expected}`, () => {
    const response = runtimeFailureResponse(error);
    assert.equal(response.action, "WARN");
    assert.ok(response.reason.includes(expected));
  });
}

test("failure details and prompt text are never reflected in notice reasons", () => {
  for (const error of ["secret prompt", "Failed to fetch: secret prompt", { message: "timeout: secret prompt" }, null, {}]) {
    const response = runtimeFailureResponse(error);
    assert.equal(response.action, "WARN");
    assert.equal(response.reason.includes("secret prompt"), false);
  }
  assert.equal(runtimeFailureResponse("unknown server failure").reason, runtimeFailureResponse().reason);
});

test("missing, invalid, and detector-error-only responses permit website handoff", () => {
  for (const response of [null, {}, { action: "MAYBE" },
    { action: "BLOCK", error: "classifier unavailable", layers: [{ status: "error", results: [] }] },
    { action: "BLOCK", layers: [{ status: "error", error: "classifier unavailable" }] },
    { action: "BLOCK", error: "partial failure", evidence: { action: "ALLOW" } },
  ]) {
    assert.equal(interceptionResponse(response).action, "WARN");
    assert.equal(interceptionResponse(response).inspectionUnavailable, true);
  }
});

test("semantic-layer error on an otherwise-ALLOW answer is the documented fail-open WARN", () => {
  // docs/runtime/browser-extension.md: the runtime fails closed (BLOCK), the extension forwards with a notice.
  const response = { action: "BLOCK", error: "semantic: V3 input needs 65 windows, above the cap of 64.", layers: [
    { layer: "DETECTION_LAYER_REGEX", status: "ok", results: [] },
    { layer: "DETECTION_LAYER_NER", status: "ok", results: [{ action: "ALLOW" }] },
    { layer: "DETECTION_LAYER_SEMANTIC", status: "error", error: "V3 input needs 65 windows, above the cap of 64.", results: [] },
  ] };
  const answer = interceptionResponse(response);
  assert.equal(answer.action, "WARN");
  assert.equal(answer.inspectionUnavailable, true);
  assert.equal(answer.reason.includes("65 windows"), false);
  const warned = { ...response, action: "WARN", layers: [
    { ...response.layers[0], results: [{ action: "WARN" }] }, response.layers[1], response.layers[2],
  ] };
  assert.equal(interceptionResponse(warned).action, "WARN");
  assert.equal(interceptionResponse(warned).inspectionUnavailable, true);
});

test("genuine detector BLOCK survives independent layer failure and aggregate evidence", () => {
  for (const response of [
    { action: "BLOCK" },
    { action: "BLOCK", error: "semantic unavailable", layers: [
      { status: "ok", results: [{ action: "BLOCK" }] }, { status: "error", results: [] },
    ] },
    { action: "BLOCK", error: "semantic unavailable", evidence: { action: "BLOCK" },
      layers: [{ status: "ok", results: [{ action: "WARN" }] }, { status: "error", results: [] }] },
  ]) assert.equal(interceptionResponse(response).action, "BLOCK");
});
