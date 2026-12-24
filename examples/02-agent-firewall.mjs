import { guardToolExecutor, VexGuardBlockedError } from '../packages/sdk/dist/index.js';

const runTool = guardToolExecutor(
  async (toolCall) => {
    return { executed: toolCall.name, args: toolCall.arguments };
  },
  {
    firewallPolicy: {
      path: { enabled: true, allowedRoots: ['/workspace/app'], blockSensitiveFiles: true },
      ssrf: { enabled: true, blockPrivateNetworks: true, blockDangerousSchemes: true },
    },
  },
);

// Safe tool call runs normally
console.log('Safe call:', await runTool({ name: 'read_file', arguments: { path: '/workspace/app/README.md' } }));

// Dangerous AWS IMDS SSRF call is blocked before execution
try {
  await runTool({
    name: 'http_fetch',
    arguments: { url: 'http://169.254.169.254/latest/meta-data/' },
  });
} catch (err) {
  if (err instanceof VexGuardBlockedError) {
    console.log('Blocked dangerous tool call:', err.message);
  }
}
