import { loadConfig, logDiagnostic } from './config';
import { TorchLinkGatewayClient } from './gateway-client';
import { TorchLinkMcpServer } from './protocol';

async function main(): Promise<void> {
  let config;
  try {
    config = loadConfig(process.argv.slice(2), process.env);
  } catch (err) {
    logDiagnostic(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }

  const client = new TorchLinkGatewayClient(config);
  const server = new TorchLinkMcpServer(client);

  process.on('SIGINT', () => process.exit(0));
  process.on('SIGTERM', () => process.exit(0));

  await server.attachStdio(process.stdin, process.stdout);
}

void main();
