import { spawnSync } from 'node:child_process';
import { createPrivateKey, createPublicKey } from 'node:crypto';

const names = ['VAPID_PUBLIC_KEY', 'VAPID_PRIVATE_JWK', 'VAPID_SUBJECT'];
const values = Object.fromEntries(names.map(name => [name, process.env[name]]));
function fail(message) {
  console.error('[push setup] ' + message);
  process.exit(1);
}
// Only production deployment, never local dev or preview.
if (process.env.WRANGLER_COMMAND !== 'deploy') process.exit(0);
const present = names.filter(name => values[name]);
if (present.length === 0) {
  console.log('[push setup] No build-time push secrets; existing runtime secrets retained.');
  process.exit(0);
}
if (present.length !== names.length) fail('Missing build-time names: ' + names.filter(name => !values[name]).join(', '));
try {
  const privateKey = createPrivateKey({key:JSON.parse(values.VAPID_PRIVATE_JWK),format:'jwk'});
  const jwk = createPublicKey(privateKey).export({format:'jwk'});
  const expected = Buffer.concat([Buffer.from([4]),Buffer.from(jwk.x,'base64url'),Buffer.from(jwk.y,'base64url')]);
  if (jwk.crv !== 'P-256' || expected.length !== 65 || !expected.equals(Buffer.from(values.VAPID_PUBLIC_KEY,'base64url')) || !/^mailto:[^\s@]+@[^\s@]+\.[^\s@]+$/.test(values.VAPID_SUBJECT)) throw Error();
} catch {
  fail('Invalid or mismatched notification keys. Check that all three values came from the same setup.');
}
// Official Wrangler secret bulk accepts JSON through stdin. Never print values,
// put them on command arguments, save them to disk, or include them in assets.
const result = spawnSync('npx', ['--no-install','wrangler','secret','bulk'], {
  input: JSON.stringify(values), encoding:'utf8', stdio:['pipe','pipe','pipe'],
  timeout: 90000, windowsHide:true
});
if (result.error || result.status !== 0) fail('Runtime secret upload failed (Wrangler exit '+(result.status??'unknown')+'). Check Worker build token permissions and Worker name.');
console.log('[push setup] All three notification secrets uploaded to Worker runtime.');
