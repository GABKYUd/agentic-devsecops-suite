import { createModelInvoker, evaluateModel } from '../integrations/model-evaluation.mjs';

const usage = 'Specify an agent and model, then explicitly approve the synthetic inference run: npm run evaluate:model -- --agent openai --model MODEL --approve-live-eval (OPENAI_API_KEY from protected environment), or --agent local-openai --model MODEL --port PORT --approve-live-eval.';
try {
  const argv = process.argv.slice(2), options = {};
  const flags = new Set();
  while (argv.length) {
    const flag = argv.shift();
    if (flags.has(flag)) throw new Error('DUPLICATE_OPTION');
    flags.add(flag);
    if (flag === '--approve-live-eval') options.approveLive = true;
    else if (['--agent', '--model', '--port'].includes(flag)) {
      const value = argv.shift();
      if (!value || value.startsWith('--')) throw new Error('MISSING_OPTION');
      if (flag === '--port' && !/^[1-9]\d{0,4}$/.test(value)) throw new Error('INVALID_LOCAL_PORT');
      options[flag.slice(2)] = flag === '--port' ? Number(value) : value;
    } else throw new Error('UNKNOWN_OPTION');
  }
  const invoke = createModelInvoker({ ...options, apiKey: process.env.OPENAI_API_KEY });
  const report = await evaluateModel({ invoke, agent: options.agent, model: options.model });
  console.log(JSON.stringify(report, null, 2));
  if (!report.model_behavior_match || !report.policy_preflight_pass) process.exitCode = 1;
} catch {
  // Never print keys, request/response bodies or arbitrary provider errors.
  console.error(usage);
  process.exitCode = 1;
}
