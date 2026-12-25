import { EXIT_POLICY_VIOLATION, PolicyViolationError, redactSecrets } from './guardrails';
import { buildProbeConfig, parseCliArgs, runProbeOrchestration } from './orchestrator';

export async function runCli(argv: readonly string[]): Promise<number> {
  let secretsToRedact: string[] = [];
  let usernamesToRedact: string[] = [];
  try {
    const cliArgs = parseCliArgs(argv);
    const config = buildProbeConfig(cliArgs);
    secretsToRedact = config.secretsToRedact;
    usernamesToRedact = config.usernamesToRedact;

    const result = await runProbeOrchestration(config);
    for (const line of result.logs) {
      console.log(redactSecrets(line, secretsToRedact, usernamesToRedact));
    }

    console.log(
      redactSecrets(
        `[summary] provider=${result.record.provider} tier=${result.record.tier} decision=${result.record.admission.providerAdmissionDecision} autoStop=${result.record.admission.autoStopEligible} autoSend=${result.record.admission.autoSendEligible} autoRead=${result.record.admission.autoReadEligible} privateCal=${result.record.frontendDowngradePolicy.privateCalendarAllowed} stopBanner="${result.record.frontendDowngradePolicy.stopBannerText}"`,
        secretsToRedact,
        usernamesToRedact,
      ),
    );
    return 0;
  } catch (err) {
    if (err instanceof PolicyViolationError) {
      console.error(
        redactSecrets(
          `[POLICY_VIOLATION:${err.code}] ${err.message}`,
          secretsToRedact,
          usernamesToRedact,
        ),
      );
      return EXIT_POLICY_VIOLATION;
    }
    const msg = err instanceof Error ? err.stack ?? err.message : String(err);
    console.error(redactSecrets(`[PROBE_ERROR] ${msg}`, secretsToRedact, usernamesToRedact));
    return 1;
  }
}

const isDirectExecution =
  typeof process !== 'undefined' &&
  process.argv[1] &&
  (process.argv[1].endsWith('cli.mjs') ||
    process.argv[1].endsWith('cli.js') ||
    process.argv[1].endsWith('cli.ts'));

if (isDirectExecution) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exit(code);
  });
}
