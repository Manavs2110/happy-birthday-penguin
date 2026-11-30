// Encrypts photos_src/NN.jpg -> s/<opaque>.bin (AES-256-GCM) and writes m.js (number -> opaque file name).
// The key lives in .photokey (never committed). Share the site link with  #k=<key>  on the end.
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync, rmSync } from 'node:fs';
import { randomBytes, createCipheriv, createHmac } from 'node:crypto';

const key = existsSync('.photokey') ? Buffer.from(readFileSync('.photokey', 'utf8').trim(), 'base64url') : randomBytes(32);
writeFileSync('.photokey', key.toString('base64url') + '\n');

rmSync('s', { recursive: true, force: true }); mkdirSync('s');
const map = {};
for (const f of readdirSync('photos_src').filter(f => /^\d+\.(jpg|png)$/i.test(f))) {
  const n = parseInt(f, 10);
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([iv, c.update(readFileSync(`photos_src/${f}`)), c.final(), c.getAuthTag()]); // iv | ciphertext | tag
  const name = createHmac('sha256', key).update(String(n)).digest('hex').slice(0, 16);
  writeFileSync(`s/${name}.js`, `(window.ENC=window.ENC||{})["${name}"]="${enc.toString('base64')}";\n`); map[n] = name;
}
writeFileSync('m.js', 'window.PH=' + JSON.stringify(map) + ';\nwindow.PK="' + key.toString('base64url') + '";\n');
console.log(Object.keys(map).length, 'photos encrypted.\nLink suffix:  #k=' + key.toString('base64url'));
