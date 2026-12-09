// A checkpoint resume and its derived states share the first history verification failure.
// Ordinary replay has no generation. The registry neither retains states nor changes their public shape.
import { types } from "node:util";
import type { EngineError } from "./errors.ts";

const generations = new WeakMap<object, ReplayGeneration>();

export class ReplayGeneration {
  #failure?: EngineError;

  revoke(error: EngineError): void { this.#failure ??= error; }
  check(): void { if (this.#failure !== undefined) throw this.#failure; }

  guard<T extends object>(value: T): T {
    const check = () => this.check();
    const guarded = new Proxy(value, {
      get(target, key, receiver) { check(); return Reflect.get(target, key, receiver); },
      set(target, key, next, receiver) { check(); return Reflect.set(target, key, next, receiver); },
      has(target, key) { check(); return Reflect.has(target, key); },
      ownKeys(target) { check(); return Reflect.ownKeys(target); },
      getOwnPropertyDescriptor(target, key) { check(); return Reflect.getOwnPropertyDescriptor(target, key); },
    });
    generations.set(guarded, this);
    return guarded;
  }
}

export function inheritReplayGeneration<T extends object>(source: object, derived: T): T {
  const generation = generations.get(source);
  return generation === undefined ? derived : generation.guard(derived);
}

// A public call can return a cached answer, short-circuit without reading a field,
// or translate a lazy read error. Check all state arguments on entry and exit, including
// both sides of a query and the settlement of an asynchronous answer.
const publicAnswers = new WeakMap<Function, Function>();

function checkedAnswer(fn: Function): Function {
  const existing = publicAnswers.get(fn);
  if (existing !== undefined) return existing;
  const asynchronous = types.isAsyncFunction(fn);
  const guarded = new Proxy(fn, {
    apply(call, receiver, args) {
      const active = args.map(arg => generations.get(arg)).filter(g => g !== undefined);
      if (active.length === 0) return Reflect.apply(call, receiver, args);
      const check = () => { for (const generation of active) generation.check(); };
      try {
        check();
        const result = Reflect.apply(call, receiver, args);
        if (result instanceof Promise) return result.finally(check);
        check();
        return result;
      } catch (error) {
        // An implementation may translate its lazy read failure. Return the generation's
        // first error even then, preserving the rejection contract of asynchronous calls.
        try { check(); } catch (original) { error = original; }
        if (asynchronous) return Promise.reject(error);
        throw error;
      }
    },
  });
  publicAnswers.set(fn, guarded);
  return guarded;
}

export function publicStateAnswers<T extends object>(api: T): T {
  return new Proxy(api, {
    get(target, key) {
      const value = Reflect.get(target, key);
      return typeof value === "function" ? checkedAnswer(value) : value;
    },
  });
}
