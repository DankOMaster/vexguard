export { VexGuardBlockedError } from './errors.js';
export { VexGuard, type VexGuardOptions } from './client.js';
export { createProtectedFetch, type ProtectedFetchOptions } from './fetch.js';
export {
  createWebShieldMiddleware,
  guardToolExecutor,
  type WebShieldMiddlewareOptions,
} from './middleware.js';
