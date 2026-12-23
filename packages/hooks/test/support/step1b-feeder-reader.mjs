// Ordinary native input through both production framing stages.
import { PassThrough } from "node:stream";
import { createHash } from "node:crypto";
import { nativeWorkerInput, receiveWorkerInput } from "../../dist/guard-input-frame.js";
const pipe = new PassThrough({ highWaterMark: 8192 });
const input = nativeWorkerInput();
const [body] = await Promise.all([receiveWorkerInput(pipe), input.send(pipe, () => true)]);
console.log(JSON.stringify({
  pid: process.pid, bytes: body.length, sha256: createHash("sha256").update(body).digest("hex"),
}));
