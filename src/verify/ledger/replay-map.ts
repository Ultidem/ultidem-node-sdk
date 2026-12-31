import type { LedgerWorkCounts } from "./index.js";

// Route by five bits at a time. The full key in the leaf decides equality,
// including when two keys have the same route.
function route(key: string): number {
  let n = 0;
  for (let i = 0; i < key.length; i++) n = Math.imul(n ^ key.charCodeAt(i), 0x01000193);
  return n ^ (n >>> 16);
}

type Leaf<T> = { bits: number; entries: Map<string, T> };
type Branch<T> = { children: Map<number, Node<T>> };
type Node<T> = (Leaf<T> | Branch<T>) & { owner: object };

// The first level is a dense array for direct indexing. Below it we
// allocate sparse branches only where keys share a prefix. Forks change
// both owner tokens, so a write copies only shared nodes on its path.
/** Persistent map with copy-on-write branches for replay. */
export class ReplayMap<T> {
  private owner = {};
  private shared = false;
  constructor(
    private readonly work: LedgerWorkCounts,
    private slots: (Node<T> | undefined)[] = Array(32).fill(undefined),
  ) {}

  fork(): ReplayMap<T> {
    const next = new ReplayMap<T>(this.work, this.slots);
    this.shared = next.shared = true;
    this.owner = {};
    return next;
  }

  get(key: string): T | undefined {
    let bits = route(key);
    let node = this.slots[bits & 31];
    this.work.stateVisits++;
    while (node) {
      this.work.stateVisits++;
      if ("entries" in node) return node.entries.get(key);
      bits >>>= 5;
      node = node.children.get(bits & 31);
    }
  }

  // Undefined deletes an entry. Prune empty paths so enumerating the
  // outstanding misses never visits the history of resolved misses.
  set(key: string, value: T | undefined): void {
    if (this.shared) {
      this.work.stateCopies += this.slots.length;
      this.work.stateVisits += this.slots.length;
      this.slots = this.slots.slice();
      this.shared = false;
    }
    const bits = route(key);
    const index = bits & 31;
    this.work.stateVisits++;
    this.slots[index] = this.update(this.slots[index], bits >>> 5, key, value);
  }

  private update(node: Node<T> | undefined, bits: number, key: string, value: T | undefined): Node<T> | undefined {
    const owner = this.owner;
    if (!node) return value === undefined ? undefined : { owner, bits, entries: new Map([[key, value]]) };
    this.work.stateVisits++;
    if ("entries" in node) {
      if (node.bits === bits) {
        if (node.owner !== owner) {
          this.work.stateCopies += node.entries.size;
          this.work.stateVisits += node.entries.size;
          node = { owner, bits, entries: new Map(node.entries) };
        }
        if (value === undefined) node.entries.delete(key);
        else node.entries.set(key, value);
        return node.entries.size ? node : undefined;
      }
      if (value === undefined) return node;
      // Split the leaf, retaining the old entries under their next digit.
      const old = { ...node, bits: node.bits >>> 5 };
      node = { owner, children: new Map([[node.bits & 31, old]]) };
    } else if (node.owner !== owner) {
      this.work.stateCopies += node.children.size;
      this.work.stateVisits += node.children.size;
      node = { owner, children: new Map(node.children) };
    }
    const index = bits & 31;
    const child = this.update(node.children.get(index), bits >>> 5, key, value);
    if (child) node.children.set(index, child);
    else node.children.delete(index);
    return node.children.size ? node : undefined;
  }

  entries(): [string, T][] {
    const result: [string, T][] = [];
    const visit = (node: Node<T>): void => {
      if ("entries" in node) {
        for (const entry of node.entries) {
          this.work.stateVisits++;
          result.push(entry);
        }
      } else {
        for (const child of node.children.values()) {
          this.work.stateVisits++;
          visit(child);
        }
      }
    };
    this.work.stateVisits += this.slots.length;
    for (const node of this.slots) if (node) visit(node);
    return result;
  }
}
