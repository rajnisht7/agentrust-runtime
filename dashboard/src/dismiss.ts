// A menu or popover that closes as people expect: on a click or touch anywhere
// outside it, and on Escape. On the click, not the press: closing on the press
// can move what was pressed (a button below the popover) before the click lands.

import { useEffect, type RefObject } from "react";

export function useDismiss(open: boolean, close: () => void, inside: RefObject<HTMLElement | null>): void {
  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => {
      if (inside.current && !inside.current.contains(e.target as globalThis.Node)) close();
    };
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    document.addEventListener("click", away, true);
    document.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("click", away, true);
      document.removeEventListener("keydown", key);
    };
  }, [open, close, inside]);
}
