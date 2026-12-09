/** Persistent AVL order index for §7.2 record keys. Roots are immutable and can be shared by a fork. */
import { compareProtocolStrings } from './canonical.ts';

type Node = Readonly<{ key: string; left: Node | undefined; right: Node | undefined; height: number; size: number }>;
type Compare = (a: string, b: string) => number;
const height = (n: Node | undefined): number => n?.height ?? 0;
const size = (n: Node | undefined): number => n?.size ?? 0;
const node = (key: string, left?: Node, right?: Node): Node => ({ key, left, right, height: 1 + Math.max(height(left), height(right)), size: 1 + size(left) + size(right) });
const rotateLeft = (n: Node): Node => { const r = n.right!; return node(r.key, node(n.key, n.left, r.left), r.right); };
const rotateRight = (n: Node): Node => { const l = n.left!; return node(l.key, l.left, node(n.key, l.right, n.right)); };
const balance = (n: Node): Node => {
  const d = height(n.left) - height(n.right);
  if (d > 1) { if (height(n.left!.left) < height(n.left!.right)) n = node(n.key, rotateLeft(n.left!), n.right); return rotateRight(n); }
  if (d < -1) { if (height(n.right!.right) < height(n.right!.left)) n = node(n.key, n.left, rotateRight(n.right!)); return rotateLeft(n); }
  return n;
};
const put = (n: Node | undefined, key: string, compare: Compare): Node => {
  if (n === undefined) return node(key);
  const cmp = compare(key, n.key);
  if (cmp === 0) return n;
  return balance(cmp < 0 ? node(n.key, put(n.left, key, compare), n.right) : node(n.key, n.left, put(n.right, key, compare)));
};
const remove = (n: Node | undefined, key: string, compare: Compare): Node | undefined => {
  if (n === undefined) return undefined;
  const cmp = compare(key, n.key);
  if (cmp < 0) return balance(node(n.key, remove(n.left, key, compare), n.right));
  if (cmp > 0) return balance(node(n.key, n.left, remove(n.right, key, compare)));
  if (n.left === undefined) return n.right;
  if (n.right === undefined) return n.left;
  let successor = n.right;
  while (successor.left !== undefined) successor = successor.left;
  return balance(node(successor.key, n.left, remove(n.right, successor.key, compare)));
};
const fromSorted = (keys: readonly string[], lo: number, hi: number): Node | undefined => {
  if (lo === hi) return undefined;
  const mid = (lo + hi) >>> 1;
  return node(keys[mid]!, fromSorted(keys, lo, mid), fromSorted(keys, mid + 1, hi));
};
export interface OrderedKeyAccess extends Iterable<string> {readonly length:number;clone():OrderedKeyAccess;add(key:string):void;delete(key:string):void;has(key:string):boolean;rank(key:string):number;map<T>(fn:(key:string)=>T):T[];}
export class OrderedRecordKeys implements OrderedKeyAccess {
  #root: Node | undefined;
  readonly #compare: Compare;
  constructor(root?: Node, compare: Compare = compareProtocolStrings) { this.#root = root; this.#compare = compare; }
  static fromSorted(keys: readonly string[]): OrderedRecordKeys { return new OrderedRecordKeys(fromSorted(keys, 0, keys.length)); }
  clone(): OrderedRecordKeys { return new OrderedRecordKeys(this.#root, this.#compare); }
  get length(): number { return size(this.#root); }
  add(key: string): void { this.#root = put(this.#root, key, this.#compare); }
  delete(key: string): void { this.#root = remove(this.#root, key, this.#compare); }
  has(key: string): boolean { let n = this.#root; while (n !== undefined) { const c = this.#compare(key, n.key); if (c === 0) return true; n = c < 0 ? n.left : n.right; } return false; }
  rank(key: string): number {
    let n = this.#root, rank = 0;
    while (n !== undefined) { const c = this.#compare(key, n.key); if (c <= 0) n = n.left; else { rank += 1 + size(n.left); n = n.right; } }
    return rank;
  }
  *[Symbol.iterator](): Iterator<string> {
    const stack: Node[] = []; let n = this.#root;
    while (n !== undefined || stack.length > 0) { while (n !== undefined) { stack.push(n); n = n.left; } n = stack.pop()!; yield n.key; n = n.right; }
  }
  map<T>(fn: (key: string) => T): T[] { return Array.from(this, fn); }
}
