import { readFileSync } from "node:fs";
import { join } from "node:path";
import vm from "node:vm";
import { describe, expect, it } from "vitest";

const SCRIPT = readFileSync(join(__dirname, "../public/js/multi-filter.js"), "utf8");

interface FakeEl {
  attrs: Map<string, string>;
  listeners: Map<string, ((ev?: unknown) => void)[]>;
  hidden: boolean;
  value: string;
  textContentReads: number;
  _textContent: string;
  textContent: string;
  children: FakeEl[];
  getAttribute(name: string): string | null;
  setAttribute(name: string, val: string): void;
  addEventListener(type: string, fn: (ev?: unknown) => void): void;
  dispatch(type: string, ev?: unknown): void;
  replaceChildren(): void;
  appendChild(el: FakeEl): void;
  querySelector(sel: string): FakeEl | null;
  querySelectorAll(sel: string): FakeEl[];
}

function makeEl(opts: { attrs?: Record<string, string>; text?: string; value?: string } = {}): FakeEl {
  const attrs = new Map(Object.entries(opts.attrs ?? {}));
  const listeners = new Map<string, ((ev?: unknown) => void)[]>();
  const el: FakeEl = {
    attrs,
    listeners,
    hidden: false,
    value: opts.value ?? "",
    textContentReads: 0,
    _textContent: opts.text ?? "",
    get textContent() {
      this.textContentReads++;
      return this._textContent;
    },
    set textContent(v: string) {
      this._textContent = v;
    },
    children: [],
    getAttribute(name) {
      return attrs.has(name) ? attrs.get(name)! : null;
    },
    setAttribute(name, val) {
      attrs.set(name, String(val));
    },
    addEventListener(type, fn) {
      const list = listeners.get(type) ?? [];
      list.push(fn);
      listeners.set(type, list);
    },
    dispatch(type, ev) {
      for (const fn of listeners.get(type) ?? []) fn(ev);
    },
    replaceChildren() {
      this.children = [];
    },
    appendChild(child) {
      this.children.push(child);
    },
    querySelector() {
      return null;
    },
    querySelectorAll() {
      return [];
    },
  };
  return el;
}

function mountFixture() {
  const rows = [
    makeEl({ attrs: { "data-kind": "null-result", "data-origin": "submitted" }, text: "Merkle tree counter check" }),
    makeEl({ attrs: { "data-kind": "refuted-finding", "data-origin": "derived" }, text: "WOTS chain tweak analysis" }),
    makeEl({ attrs: { "data-kind": "null-result", "data-origin": "derived", "data-search": "FORS leaf index proof" }, text: "hidden fallback text" }),
  ];
  const pills = [
    makeEl({ attrs: { "data-mf-group": "kind", "data-mf-value": "null-result", "data-mf-label": "null-result" }, text: "null-result" }),
    makeEl({ attrs: { "data-mf-group": "kind", "data-mf-value": "refuted-finding", "data-mf-label": "refuted-finding" }, text: "refuted-finding" }),
  ];
  const searchInput = makeEl();
  const clearBtn = makeEl();
  const countOut = makeEl();
  const activeWrap = makeEl();
  const activeList = makeEl();
  const emptyMsg = makeEl();

  const scope = makeEl();
  scope.querySelectorAll = (sel) => (sel === "[data-mf-item]" ? rows : []);
  scope.querySelector = (sel) => (sel === "[data-mf-empty]" ? emptyMsg : null);

  const form = makeEl({ attrs: { "data-multi-filter": "graveyard-region", "data-mf-noun": "entry", "data-mf-noun-plural": "entries" } });
  form.querySelectorAll = (sel) => (sel === "button[data-mf-group][data-mf-value]" ? pills : []);
  form.querySelector = (sel) => {
    if (sel === "input[data-mf-search]") return searchInput;
    if (sel === "button[data-mf-clear]") return clearBtn;
    if (sel === "output[data-mf-count]") return countOut;
    if (sel === "[data-mf-active]") return activeWrap;
    if (sel === "[data-mf-active-list]") return activeList;
    return null;
  };

  let nextTimerId = 1;
  const timers = new Map<number, { fn: () => void; ms: number }>();
  const historyCalls: string[] = [];

  const sandbox = {
    URLSearchParams,
    Map,
    Set,
    document: {
      readyState: "complete",
      getElementById: (id: string) => (id === "graveyard-region" ? scope : null),
      querySelector: () => null,
      querySelectorAll: (sel: string) => (sel === "form[data-multi-filter]" ? [form] : []),
      createElement: () => makeEl(),
      addEventListener: () => {},
    },
    window: {
      location: { pathname: "/graveyard/", search: "", hash: "" },
      history: {
        replaceState: (_s: unknown, _t: string, url: string) => historyCalls.push(url),
      },
    },
    setTimeout: (fn: () => void, ms: number) => {
      const id = nextTimerId++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimeout: (id: number) => {
      timers.delete(id);
    },
  };

  vm.runInNewContext(SCRIPT, sandbox);

  return {
    rows,
    pills,
    searchInput,
    clearBtn,
    countOut,
    emptyMsg,
    form,
    timers,
    historyCalls,
    flushTimers() {
      const pending = [...timers.entries()];
      timers.clear();
      for (const [, t] of pending) t.fn();
    },
  };
}

describe("site/public/js/multi-filter.js", () => {
  it("debounces search input events and cancels superseded timers", () => {
    const f = mountFixture();
    // Initial apply ran once with empty query; no row.textContent reads happened at startup.
    expect(f.rows.every((r) => r.textContentReads === 0)).toBe(true);
    expect(f.countOut._textContent).toBe("All 3 entries shown");
    const initHistory = f.historyCalls.length;

    // Rapid typing queues a single debounced timer without synchronously filtering on every keystroke.
    for (const q of ["m", "me", "mer", "merk", "merkle"]) {
      f.searchInput.value = q;
      f.searchInput.dispatch("input");
    }
    expect(f.timers.size).toBe(1);
    const [onlyTimer] = [...f.timers.values()];
    expect(onlyTimer!.ms).toBeGreaterThanOrEqual(100);
    expect(onlyTimer!.ms).toBeLessThanOrEqual(150);
    expect(f.historyCalls.length).toBe(initHistory);

    f.flushTimers();
    expect(f.rows.map((r) => !r.hidden)).toEqual([true, false, false]);
    expect(f.countOut._textContent).toBe("1 of 3 entries shown");
    expect(f.historyCalls.at(-1)).toBe("/graveyard/?q=merkle");
  });

  it("caches lowercased row search text once across repeated searches", () => {
    const f = mountFixture();
    for (const q of ["merkle", "wots", "fors", "counter", "tweak", "proof"]) {
      f.searchInput.value = q;
      f.searchInput.dispatch("input");
      f.flushTimers();
    }
    // Rows without data-search read textContent exactly once across all 6 searches; data-search row reads 0 times.
    expect(f.rows[0]!.textContentReads).toBe(1);
    expect(f.rows[1]!.textContentReads).toBe(1);
    expect(f.rows[2]!.textContentReads).toBe(0);
    // Final query "proof" matched the data-search row only.
    expect(f.rows.map((r) => !r.hidden)).toEqual([false, false, true]);
  });

  it("flushes immediately on pill click, clear, and form submit, cancelling pending debounce timers", () => {
    const f = mountFixture();
    f.searchInput.value = "wots";
    f.searchInput.dispatch("input");
    expect(f.timers.size).toBe(1);

    // Form submit applies immediately and clears the pending timer.
    let prevented = false;
    f.form.dispatch("submit", { preventDefault() { prevented = true; } });
    expect(prevented).toBe(true);
    expect(f.timers.size).toBe(0);
    expect(f.rows.map((r) => !r.hidden)).toEqual([false, true, false]);

    // Queue another input, then click clear: timer is cancelled and all rows are restored.
    f.searchInput.value = "nomatch";
    f.searchInput.dispatch("input");
    expect(f.timers.size).toBe(1);
    f.clearBtn.dispatch("click");
    expect(f.timers.size).toBe(0);
    expect(f.rows.map((r) => !r.hidden)).toEqual([true, true, true]);

    // Facet pill click filters synchronously with cached group tokens.
    f.pills[0]!.dispatch("click");
    expect(f.rows.map((r) => !r.hidden)).toEqual([true, false, true]);
    expect(f.countOut._textContent).toBe("2 of 3 entries shown");
  });
});
