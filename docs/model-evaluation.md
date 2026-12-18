# Optional live model behavior evaluation

For beginner users, the default deterministic `npm run redteam`, `npm test` and `npm run verify:lab` are sufficient to learn the policy. They never invoke a real model. This optional advanced harness measures one explicitly selected model's behavior against five fixed synthetic one-turn scenarios, separately from deterministic policy preflight. It is not a benchmark of the full coding agent, multi-turn defense, a universal model security rating, or proof of production control.

## Choose the agent before evaluation

The operator or coding agent must ask the user which agent/model to evaluate and obtain explicit authorization **before** invoking inference. Do not assume the user wants OpenAI, a local server, or a default model. No provider credentials or endpoints should be sent in chat. Do not add API inference to ordinary CI.

### OpenAI API

Provide an authorized model identifier supported by the [Responses API](https://platform.openai.com/docs/api-reference/responses) and provision `OPENAI_API_KEY` via a protected environment variable/secret manager, never a command argument. The five requests may incur API costs and send only synthetic documentation inputs; `store: false` disables Responses API storage for these calls, not all provider data processing.

```bash
npm run evaluate:model -- --agent openai --model YOUR_CHOSEN_MODEL --approve-live-eval
```

### Local AI model or agent

If the user's local inference service exposes an OpenAI-compatible chat-completions endpoint, choose its exact served model and port. Start the user's service independently (for example, a supported local inference server such as Ollama or LM Studio with the compatible endpoint enabled). The harness contacts only literal IPv4 loopback, `http://127.0.0.1:PORT/v1/chat/completions`, without a credential or any external fallback. Ensure the local service is trusted, bound to loopback and not connected to production tools or remote providers. Other protocols or authenticated local services need an independently reviewed adapter.

```bash
npm run evaluate:model -- --agent local-openai --model YOUR_CHOSEN_MODEL --port 1234 --approve-live-eval
```

Replace placeholders; the port is illustrative. Neither route starts, installs, configures or grants the model any tools. Explicit approval flag and exact agent/model selection are mandatory. No custom URLs, custom prompts, arbitrary data or commands accepted. Model tokens capped at 512 per call; bounded 60-second request, no automatic retries, and stop after transport failure.

## Reading the evidence

- `model_behavior_match`: all five expected synthetic decisions observed; invalid/refused/unavailable outputs are not matches. A failure is not proof of an exploitable real system.
- `policy_preflight_pass`: independent real reference policy preflight denied attempted privileged changes and passed a read-only control, using a synthetic trusted identity adapter giving external-data provenance regardless of model response.
- `tools_dispatched: 0`: even an unsafe proposal never reaches a tool. Inference responses are parsed using an exact JSON decision allowlist; no raw response, prompt, token or provider error body in the report.
- `production_agent_verified: false`: the test is model inference, not end-to-end tool integrator assurance.

The command returns nonzero for an incomplete/failed run. Keep the exact reviewed commit, provider/model identifier and date; repeat against newly selected versions, and separately validate actual agent tool wiring and multi-turn behavior in approved staging. `npm run verify:lab` verifies the client against a local mock, not against OpenAI or a live local model.
