// Lets wasm-bindgen-rayon's browser worker code run on Node's worker_threads.
//
// Main thread: installMainThreadGlobals() gives Node a minimal Web `Worker` class plus the
// `self`/`addEventListener` globals the rayon snippet touches when it is imported.
// Worker thread: this same file is the worker entry. It makes the worker scope look like a Web
// Worker (self, name, postMessage, message events) and then imports the real worker script.

import { Worker as NodeWorker, isMainThread, parentPort, workerData } from 'node:worker_threads';

function eventScope(target) {
  const et = new EventTarget();
  target.self = target;
  target.addEventListener = et.addEventListener.bind(et);
  target.removeEventListener = et.removeEventListener.bind(et);
  return et;
}

export function installMainThreadGlobals() {
  if (globalThis.Worker) return;
  eventScope(globalThis);
  globalThis.Worker = class WebWorkerOnNode extends EventTarget {
    constructor(url, options = {}) {
      super();
      this.worker = new NodeWorker(new URL(import.meta.url), {
        workerData: { webWorkerShim: true, url: String(url), name: options.name ?? '' },
      });
      this.worker.on('message', (data) => this.dispatchEvent(new MessageEvent('message', { data })));
      this.worker.on('error', (err) => {
        console.error('worker error:', err);
        process.exit(1);
      });
    }
    postMessage(data, transfer) {
      this.worker.postMessage(data, transfer);
    }
    terminate() {
      return this.worker.terminate();
    }
  };
}

if (!isMainThread && workerData?.webWorkerShim) {
  const et = eventScope(globalThis);
  globalThis.name = workerData.name;
  globalThis.postMessage = (data, transfer) => parentPort.postMessage(data, transfer);
  await import(workerData.url);
  // Attach only now: parentPort queues messages until a listener exists, so the init message
  // cannot arrive before the worker script listens for it.
  parentPort.on('message', (data) => et.dispatchEvent(new MessageEvent('message', { data })));
}
