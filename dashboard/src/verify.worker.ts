// Verifying runs here, off the page's main thread, so a large run never freezes
// the page.
import { verify, type RunData } from "./model";

self.onmessage = async (event: MessageEvent<RunData>) => {
  self.postMessage(await verify(event.data));
};
