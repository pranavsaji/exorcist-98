/** Scripts that npm, pnpm and yarn run on install, pack and publish. */
export const INSTALL_HOOKS: readonly string[] = [
  'preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare', 'prepublishOnly', 'prepack', 'postpack',
];
