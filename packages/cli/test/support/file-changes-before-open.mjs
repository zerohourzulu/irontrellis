// TEST ONLY. A preload for the doctor process of test/first-installation.test.mjs: the file FILE_CHANGES_NAME gets the text of
// FILE_CHANGES_TEXT just before it is opened for the FILE_CHANGES_AT-th time, as when somebody saves it while doctor works. The proof
// file FILE_CHANGES_PROOF is written then, so the test knows whether that moment came. Never loaded by the product, never packed.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const { FILE_CHANGES_NAME: name, FILE_CHANGES_AT: at, FILE_CHANGES_TEXT: text, FILE_CHANGES_PROOF: proof } = process.env;
if (![name, at, text, proof].every((value) => typeof value === "string" && value !== "")) throw new Error("file-changes-before-open.mjs: its four variables must be set");
const open = fs.openSync, change = fs.writeFileSync;
let opened = 0;
fs.openSync = function (path, ...rest) {
  if (path === name && ++opened === Number(at)) { change(proof, "changed\n"); change(name, text); }
  return open.call(this, path, ...rest);
};
syncBuiltinESMExports();
