import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ControlCatalogSchema } from './schema.js';
import { generateCatalogKeyPair, signControlCatalog } from './signing.js';

const catalogDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../catalogs');
const catalog = ControlCatalogSchema.parse(JSON.parse(readFileSync(path.join(catalogDir, 'arx-enterprise-controls.v1.json'), 'utf8')));
if (catalog.controls.some((control) => control.reviewStatus !== 'reviewed')) {
  throw new Error('refusing to sign: every control must have documented human review status');
}

const keys = generateCatalogKeyPair();
const signed = signControlCatalog(catalog, keys.privateKey, { keyId: catalog.catalogId });
writeFileSync(path.join(catalogDir, 'arx-enterprise-controls.v1.signed.json'), `${JSON.stringify(signed, null, 2)}\n`);
writeFileSync(path.join(catalogDir, 'catalog.pub.pem'), keys.publicKey);
