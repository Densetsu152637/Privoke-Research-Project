# PriVoke Research Project

> Source area: `.`. Commands retain their original working-directory assumptions; follow explicit directory instructions, or use this source area for component-local commands.

PriVoke is a research prototype for client-side privacy protection around LLM prompts. The current implementation centers on a Python runtime that can run as a workstation-local extension companion or as the server-side detector used by the fuzzer. It inspects prompt text, produces structured `ClassificationResult` evidence, and derives a `PriVokeAction`; the extension uses that decision before an intercepted browser request is sent onward.

Docker Compose runs an always-on server `client-runtime` alongside model streaming and telemetry. The parameter-update service and the fuzzer (fuzzer-driven adaptive experiments and update capture) run only under the opt-in `legacy-training` Compose profile and train only explicit legacy V1 model IDs; standard V3 packages are inference-only. The fuzzer queries that runtime for all detector execution; it does not install or import runtime implementation code.

Reference context: https://arxiv.org/abs/2408.07004

## Current Runtime Path

`extension/client-runtime` contains detector implementation code reused in two independent deployments. Reuse stops at the source boundary: the two runtime processes do not discover, call, control, or share lifecycle state with each other.

| Deployment | Process owner | Runtime endpoint | Consumer |
| --- | --- | --- | --- |
| Server simulation | Docker Compose | `client-runtime:50054` inside the Compose network | `privoke-fuzzer`, evaluation tooling, and server services |
| Browser extension | Workstation supervisor | `127.0.0.1:50057`, reached by the extension through the supervisor-owned bridge on `127.0.0.1:8080` | The local WebExtension only |

The workstation supervisor exposes its lifecycle control service on `127.0.0.1:50056`. Docker Compose never starts that supervisor or bridge, and the extension never uses the Compose `client-runtime` as a fallback.

```text
gRPC request or local HTTP POST /analyze
  -> request validation and optional visibility-hint parsing
  -> TextNormalizer
  -> RuleDetector
  -> EntityNERDetector
  -> selected semantic classifier
  -> combined classification and original-text primary evidence
  -> HTTP or gRPC response serialization
```

Current behavior is deliberately simple:

- Callers can request the full runtime or any subset of regex, NER, and semantic detection.
- Regex rules run first by default. If they produce a `BLOCK`, the runtime marks the remaining requested layers as skipped. Callers can instead request parallel regex execution.
- Detector failures are returned as aggregate and per-layer errors without discarding successful layer results.
- The runtime preserves `ALLOW` evidence and combines strongest sensitivity/known visibility with the category union. Confidence moderation remains tied to the most sensitive contributors, and individual decisions are never weakened.
- Visibility hints can promote retained identity/location evidence; they cannot lower an existing failure `BLOCK`. Layer and primary evidence spans address the original prompt, including Unicode and whitespace.

## Classification Contract

Detector output is represented by `extension/client-runtime/src/classification`.

- `Sensitivity`: `S0`, `S1`, `S2`, `S3`
- `Visibility`: `P0`, `P1`, `P2`, `P3`, `P4`, `PU`
- `Category`: `HEALTH`, `POLITICS`, `RELIGION`, `CRIMINAL`, `FINANCIAL`, `SEXUAL`, `CHILD`, `LOCATION`, `IDENTITY`, `THIRD_PARTY`

`Classification` packs those dimensions into a 16-bit integer. `ClassificationResult` wraps the classification with span, confidence, reasoning, and metadata.

`PriVokeAction` is derived from each `ClassificationResult`:

- `BLOCK`: high-confidence `S3`.
- `WARN`: `S2`.
- `WARN`: `IDENTITY` or `LOCATION` combined with restricted/private visibility, or with each other.
- `ALLOW`: `S0`/`S1` context that does not trigger a warning or block.
- Low-confidence `S3` downgrades to `WARN`; low-confidence non-identifying `S2` can become `ALLOW`.

## Repository Layout

- `extension`: Manifest V3 browser client, the supervisor-hosted loopback gRPC-Web bridge, the Python prompt inspection runtime under `extension/client-runtime`, and its separate workstation control process under `extension/runtime-supervisor`.
- `services/model-streaming-service`: Go gRPC service that returns the current model parameter snapshot.
- `services/param-update-service`: Python gRPC service that accepts parameter update payloads and can request fuzzer training cycles.
- `services/privoke-fuzzer`: Python gRPC worker and CLI for prompt generation, layer probes, runtime-delegated semantic training, and update submission.
- `services/telemetry-service`: Python gRPC metadata collector backed by SQLite.
- `shared/proto`: Shared protobuf contracts used by the gRPC services and streamed semantic backend.
- `paper`: Research figures and experiment artifacts.
- `evaluation/results`, `models/experiments`, `models/standard-releases`: study results, published by allowlist under the [publication policy](../../evaluation/publication_policy.json) (see [What is published](../../evaluation/README.md#what-is-published)). Third-party prompt text, red-team prompts, weights, secrets and raw run state stay local.

## Server Compose Service Ports

- `model-streaming-service`: gRPC on `50051`.
- `param-update-service`: gRPC on `50052` (`legacy-training` profile only).
- `privoke-fuzzer`: gRPC on `50053` (`legacy-training` profile only).
- `client-runtime`: always-on server detector gRPC on `50054`.
- `telemetry-service`: gRPC on `50055`.

Production Compose keeps all five ports internal to its service network. The default development stack and research-test override publish `50051` through `50055` on host loopback (`127.0.0.1`) for Python evaluation and integration scripts. Run fuzzer checks with `python evaluation/run-fuzzer-tests.py`; see [host test setup](../../evaluation/README.md). A real external API must be exposed explicitly through an authenticated TLS ingress rather than by publishing these plaintext gRPC ports.

The extension-local ports `8080`, `50056`, and `50057` are not Compose service ports. They are owned by the workstation supervisor and remain bound to loopback.

## Development Commands

Run the development server simulation with bind-mounted sources and generated stubs. Without profiles it starts `model-streaming-service`, `client-runtime` and `telemetry-service` (plus the `storage-permissions` initializer); add `--profile legacy-training` for `param-update-service` and `privoke-fuzzer`, which `docker-compose.prod.yml` gates the same way. It has the same topology as the production deployment; it does not run the WebExtension or its local supervisor/bridge:

```bash
docker compose up --build
```

The default file extends the shared service definitions in `docker-compose.prod.yml` and assigns separate development image tags, so a later `up -d` cannot accidentally reuse a production runtime image that omits protobuf build tooling. All service healthchecks call their public gRPC `Health` methods. The former `docker-compose.dev.yml` override has been removed; use the default file directly.

Run the production-style server deployment:

```bash
docker compose -f docker-compose.prod.yml up -d --build
```

## Continuous Integration

`.github/workflows/service-stack-ci.yml` runs for pull requests to `main` and
`feat/dev-testing`, pushes to `feat/dev-testing`, and manual runs. The Compute Engine
deployment calls it for pushes to `main` before publishing images. It:

- tests and builds the unpacked browser extension,
- regenerates the Go protobuf bindings and runs the model service tests with
  race detection,
- validates both Compose configurations and builds every production service
  image,
- runs each Python service's unit tests inside its production image,
- starts the production topology and waits for every health check,
- verifies non-root/read-only container controls and loopback-only test port mappings,
- runs host Python scripts to simulate a client-runtime request and verify parameter streaming and
  telemetry persistence,
- runs a small fuzzer cycle across the model, runtime, and parameter-update
  services, and
- restarts the model service and confirms that the stack recovers.

The workflow sets `FUZZER_PROMPT_COUNT=0` to disable the normal background
startup cycle and make its explicit integration cycle deterministic. Local,
production and GCE Compose files default `FUZZER_PROMPT_COUNT` to 32, but the
updater and fuzzer run only under the opt-in `legacy-training` profile; set it to
`0` there to disable automatic cycles.

Run the optional standalone HTTP harness (this is neither managed runtime deployment):

```bash
cd extension/client-runtime
pip install -r requirements.txt
python src/main.py --port 8765 --llm-choice streamed
```

For streamed classification outside Docker, install `shared/python` and generate Python bindings for `parameters.proto`, `runtime.proto`, and `telemetry.proto` into `extension/client-runtime/generated`. The runtime and fuzzer Docker images generate their service-local bindings during image builds.

Build the unpacked browser extension:

```bash
cd extension
npm install
npm run build
```

Load `extension/dist` in Chromium-family browsers, or build the Firefox target and load `extension/dist-firefox`, using the browser's development-extension page. The extension itself is never run by Compose. Register the browser-specific native messaging launcher described in [Browser extension](../runtime/browser-extension.md); the extension can then start the workstation supervisor on demand. The supervisor hosts the gRPC-Web bridge on `8080`, its control service on `50056`, and its extension-local detector on `50057`. The server-side development Compose detector remains on `50054`, so both paths can run simultaneously. Port `50051` is contacted by Python only when streamed LLM health or parameters are requested.

Run paper figure scripts:

```bash
pip install -r paper/requirements.txt
python paper/fig1.py
```

Reconfigure the local client-runtime semantic backend when running its local HTTP harness:

```bash
curl -X POST http://127.0.0.1:8765/config/llm \
  -H "Content-Type: application/json" \
  -d '{"choice":"streamed"}'

curl -X POST http://127.0.0.1:8765/config/llm \
  -H "Content-Type: application/json" \
  -d '{"choice":"local","local":{"base_url":"http://host.docker.internal:1234/v1","model":"your-lm-studio-model"}}'

curl -X POST http://127.0.0.1:8765/config/llm \
  -H "Content-Type: application/json" \
  -d '{"choice":"openai","openai":{"api_key":"sk-...","model":"gpt-4o-mini"}}'
```

Run prompt tests through the deployed runtime gRPC service (these `privoke-fuzzer` commands need the `legacy-training` profile):

```bash
docker compose exec privoke-fuzzer \
  python src/cli.py test-prompts \
  --layer runtime \
  --prompt "My email is alex@example.com"
```

Run layer probes:

```bash
docker compose exec privoke-fuzzer \
  python src/cli.py test-prompts \
  --layer regex \
  --layer ner \
  --layer semantic \
  --regex-first \
  --generated-count 8
```

In dev mode fuzzer prompt-test dumps are bind-mounted to `./dumps/privoke-fuzzer`. The production stack persists them in the `fuzzer-dumps` named volume.

## Current Prototype Boundaries

- `model-streaming-service` streams the configured, versioned transformer artifact from `models/` to `client-runtime`; the runtime can fine-tune its heads on a fuzzer-supplied batch and `param-update-service` atomically publishes the returned Git-storable update.
- `param-update-service` validates and applies bounded trainable-head deltas to the persistent artifact. Durable receipts recover committed outcomes after lost acknowledgments and prevent the same identified payload from applying twice.
- Training reserves distinct labeled clean/sensitive held-out examples before sampling training data. Runtime evaluation checks the exact clipped candidate; publication requires finite quality metrics and no held-out regression. This is an experiment guard, not a public accuracy guarantee.
- Compose files default `FUZZER_PROMPT_COUNT` to `32`, active only under the opt-in `legacy-training` profile (legacy V1 model IDs); set `0` to disable automatic training. Production/GCE weights persist in `model-data`, with the streaming service reading and the updater writing. Development overrides bind-mount `./models` instead.
- Production containers run as an unprivileged user with a read-only root filesystem, all Linux capabilities dropped, and `no-new-privileges`. A network-disabled one-shot `storage-permissions` initializer seeds missing artifacts into the `model-data` volume and fixes ownership of persistent model, update, telemetry, client-state, and fuzzer data without deleting existing contents.
- The unpacked extension requires the workstation supervisor, which owns both the local detector process and its loopback gRPC-Web bridge. The repository does not ship a separate extension Compose deployment.
- The optional HTTP harness on `127.0.0.1:8765` exists for evaluation and local integration; server Compose and the browser extension use gRPC paths instead.
- Service-to-service gRPC is currently plaintext and unauthenticated. Production Compose therefore does not publish it. An actual multi-host deployment must keep it on a trusted private network and add authenticated TLS at the deployment boundary.

## Cross-Service Contract

`shared/proto/privoke/v1/parameters.proto` defines:

- `ModelStreamingService.StreamModelParameters` and unary `GetModelParameters`
- `ParamUpdateService.SubmitParameterUpdate` and `GetParameterUpdateStatus`
- `FuzzerService.RunTrainingCycle`
- `Health` RPCs for the parameter, update, and fuzzer services

`shared/proto/privoke/v1/runtime.proto` defines `PrivokeRuntimeService`, including prompt analysis and bounded semantic-gradient calls, plus the workstation-local `PrivokeRuntimeControlService` and its on-demand model-streaming health proxy. Server Compose runs only the runtime service; `extension/runtime-supervisor` hosts the control service.

`shared/proto/privoke/v1/telemetry.proto` defines bounded randomized event recording and aggregate summary retrieval. Compose persists epsilon-stratified marginal counts in the `telemetry-data` SQLite volume; the client privacy ledger persists separately.

The default development Compose file regenerates Python and Go protobuf bindings into each service-local `generated` or `gen` directory before starting the service.

## Subagent Work Model

- Browser integration and detection behavior belong in `extension`; the Python detector implementation remains isolated in `extension/client-runtime`.
- gRPC contract changes start in `shared/proto`, followed by regenerated bindings and README updates.
- Prompt generation, prompt tests, and streamed semantic training experiments belong in `services/privoke-fuzzer`.
- Fuzzer request initiation and update persistence belong in `services/param-update-service`.
- Snapshot serving belongs in `services/model-streaming-service`.

Avoid reintroducing string-only severity/category flow. Preserve `Classification`, `ClassificationResult`, `PriVokeAction`, and protobuf boundaries where they are already used.

See the [feature completion matrix](../feature-completion.md) for contract coverage and release validation still required.
