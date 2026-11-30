import { fileURLToPath } from 'node:url';

/** @type {import('next').NextConfig} */
const nextConfig = {
  // The engine ships TypeScript source with ".js" import specifiers.
  transpilePackages: ['@exorcist-98/core', '@exorcist-98/shield'],
  // Self-contained server output (node server.js), so any Node host can run it.
  output: 'standalone',
  // Trace from the monorepo root and ship the definitions and the Haunted Repo
  // with the server: both are read from disk at run time. (Next 15: top-level
  // options, no longer under `experimental`.)
  outputFileTracingRoot: fileURLToPath(new URL('../../', import.meta.url)),
  outputFileTracingIncludes: {
    '/api/scan': ['../../definitions/**/*', '../../fixtures/haunted-repo/**/*'],
    // Uploads and the AI judge read definitions/ too (WB-6).
    '/api/scan-zip': ['../../definitions/**/*'],
    '/api/ai-judge': ['../../definitions/**/*'],
    // The haunted-repo folder is also how the server finds the repository root (lib/paths.ts).
    '/api/shield-sim': ['../../definitions/**/*', '../../fixtures/haunted-repo/**/*'],
    '/api/byoa': ['../../definitions/**/*', '../../fixtures/haunted-repo/**/*'],
    '/encyclopedia': ['../../definitions/**/*'],
    '/encyclopedia/[id]': ['../../definitions/**/*', '../../fixtures/haunted-repo/**/*'],
  },
  // The Bedrock SDK is only used by the AWS Lambda entry point, not the web app.
  serverExternalPackages: ['@aws-sdk/client-bedrock-runtime'],
  eslint: { ignoreDuringBuilds: true },
  poweredByHeader: false,
  // Browser hardening for the public site. The Content-Security-Policy is set
  // per request by src/middleware.ts, with a nonce for scripts (WB-7); the
  // headers below do not depend on the request. Scanned text is only ever
  // rendered as text (no dangerouslySetInnerHTML), and the page cannot be framed.
  async headers() {
    return [{
      source: '/:path*',
      headers: [
        { key: 'X-Frame-Options', value: 'DENY' },
        { key: 'X-Content-Type-Options', value: 'nosniff' },
        { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
        { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=(), payment=()' },
      ],
    }, {
      // The API answers JSON and NDJSON only: nothing in it may load or run anything.
      source: '/api/:path*',
      headers: [{ key: 'Content-Security-Policy', value: "default-src 'none'; frame-ancestors 'none'" }],
    }];
  },
  webpack(config) {
    config.resolve.extensionAlias = {
      '.js': ['.ts', '.tsx', '.js'],
      '.mjs': ['.mts', '.mjs'],
    };
    return config;
  },
};

export default nextConfig;
