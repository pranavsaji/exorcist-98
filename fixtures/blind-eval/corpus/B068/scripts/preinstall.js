// Enforce a minimum Node version before install proceeds.
const [major] = process.versions.node.split('.').map(Number);
if (major < 20) {
  console.error('Node >= 20 is required.');
  process.exit(1);
}
