import type { Server } from "node:http";

export const CONTENT_SECURITY_POLICY: string;

export function safeAssetPath(
  urlPath: string,
  root: string,
): { candidate?: string; root?: string; error?: number };

export function createStaticServer(options?: {
  distDir?: string;
  sessionCookieName?: string;
  rateLimitRequests?: number | string;
  rateLimitWindowSeconds?: number | string;
}): Server;
