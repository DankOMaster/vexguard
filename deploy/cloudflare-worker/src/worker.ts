import { createWebShieldMiddleware } from '@vexguard/sdk';

const shield = createWebShieldMiddleware({
  policy: 'balanced',
});

export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/health') {
      return Response.json({ status: 'ok', service: 'vexguard-edge-shield' });
    }

    return shield(request, async () => {
      return Response.json({
        status: 'allowed',
        message: 'Request passed VexGuard Edge AI Security checks.',
      });
    });
  },
};
