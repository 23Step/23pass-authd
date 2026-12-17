#!/usr/bin/env node
import { serve } from '@hono/node-server';
import { createAuthSidecarApp, loadAuthSidecarOptionsFromEnv } from './app.js';

async function main() {
  const port = Number(process.env.PORT ?? 2323);
  const hostname = (process.env.HOST ?? '0.0.0.0').trim() || '0.0.0.0';
  const options = loadAuthSidecarOptionsFromEnv(process.env);
  const { app, guard } = createAuthSidecarApp(options);

  // Warm policy cache before accepting traffic (non-fatal on temporary outage)
  await guard.syncPolicy(true).catch(() => null);
  const status = guard.getPolicyStatus();

  serve({ fetch: app.fetch, port, hostname }, () => {
    console.log(
      `[23pass-authd] Listening on http://${hostname}:${port} (mode=${options.defaultProxyMode}, policy=${status.synced ? `synced:${status.hostname}` : 'pending'})`,
    );
  });
}

main().catch((err) => {
  console.error('[23pass-authd] Fatal startup error:', err);
  process.exit(1);
});
