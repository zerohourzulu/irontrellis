// Witness side-file lock tests (T13): a worker thread that takes the lock and then waits forever inside its update; its
// parent terminates it. workerData: { module, statePath, flag } (flag: a SharedArrayBuffer the worker sets once inside).
import { workerData } from "node:worker_threads";
const { updateWitnessState } = await import(workerData.module);
const flag = new Int32Array(workerData.flag);
updateWitnessState(workerData.statePath, undefined, (doc) => {
  Atomics.store(flag, 0, 1);
  Atomics.notify(flag, 0);
  Atomics.wait(flag, 1, 0); // never woken: the parent terminates this worker here
  return { ...doc, pending: [] };
});
