import type { Metadata } from 'next';
import { headers } from 'next/headers';
import type { ReactNode } from 'react';
import { BOOT_SCRIPT } from '@/lib/boot';
import { siteUrl } from '@/lib/site';
import './globals.css';

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl()),
  title: 'Exorcist 98',
  description:
    'The 90s antivirus, resurrected to protect AI coding agents. Scan a repo for prompt injection, tool poisoning and dangerous hooks.',
};

// WB-7: the nonce comes from the middleware, per request, so every page is rendered on demand.
export default async function RootLayout({ children }: { children: ReactNode }) {
  const nonce = (await headers()).get('x-nonce') ?? undefined;
  return (
    // The boot script may set data-boot on <html> before React hydrates.
    <html lang="en" suppressHydrationWarning>
      <head>
        {/* A fixed string from our own code (no user input): decides before first paint whether to show the boot screen. */}
        <script nonce={nonce} dangerouslySetInnerHTML={{ __html: BOOT_SCRIPT }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
