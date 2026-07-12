import "@testing-library/jest-dom/vitest";

// -- Global mocks: browser APIs -------------------------------------

// jsdom does not support matchMedia, which Tailwind responsive classes rely on.
Object.defineProperty(window, "matchMedia", {
  writable: true,
  value: (query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  }),
});

// ResizeObserver, required by components such as Monaco Editor.
class ResizeObserverMock {
  observe() {}
  unobserve() {}
  disconnect() {}
}
window.ResizeObserver = window.ResizeObserver || (ResizeObserverMock as unknown as typeof ResizeObserver);

// scrollIntoView
Element.prototype.scrollIntoView ??= () => {};

// -- Global mock: localStorage --------------------------------------
const store = new Map<string, string>();
const localStorageMock: Storage = {
  length: 0,
  clear() {
    store.clear();
  },
  getItem(key: string) {
    return store.get(key) ?? null;
  },
  setItem(key: string, value: string) {
    store.set(key, value);
  },
  removeItem(key: string) {
    store.delete(key);
  },
  key(index: number) {
    const keys = Array.from(store.keys());
    return keys[index] ?? null;
  },
};
Object.defineProperty(window, "localStorage", {
  value: localStorageMock,
});

// crypto.randomUUID, used by http.ts to generate guest IDs.
if (!globalThis.crypto?.randomUUID) {
  Object.defineProperty(globalThis, "crypto", {
    value: {
      ...globalThis.crypto,
      randomUUID: () => "00000000-0000-4000-8000-000000000000",
    },
    writable: true,
  });
}

// -- Suppress noisy console output ----------------------------------
const originalWarn = console.warn;
console.warn = (...args: unknown[]) => {
  if (
    typeof args[0] === "string" &&
    (args[0].includes("ReactDOM.render") ||
      args[0].includes("punycode"))
  ) {
    return;
  }
  originalWarn.call(console, ...args);
};
