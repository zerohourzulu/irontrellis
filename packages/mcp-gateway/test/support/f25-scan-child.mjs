// f25 test 15: the f25 rule of scripts/refusal-scan.mjs over one package of a scratch tree, in a child (so the
// 'no-f25-scan-rule' contrast can be applied). Prints the findings as JSON.
//   node --import ./f25-mutant-hook.mjs f25-scan-child.mjs <root> <package>
import {join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
const ROOT = fileURLToPath(new URL('../../../../', import.meta.url));
const {scanF25Writers} = await import(pathToFileURL(join(ROOT, 'scripts', 'refusal-scan.mjs')).href);
process.stdout.write(JSON.stringify(scanF25Writers({root: process.argv[2], packages: [process.argv[3]]})) + '\n');
