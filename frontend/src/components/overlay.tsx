// Dialogs, side panels and toasts. Built on the native <dialog> element: focus is trapped and
// restored by the browser, Escape closes, and the rest of the page is inert while it is open.
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { Icon, type IconName } from "./icons";
import { Button, cx, ErrorBox, IconButton } from "./ui";

function useModal(open: boolean) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      d.showModal();
      document.documentElement.style.overflow = "hidden";
    } else if (!open && d.open) {
      d.close();
    }
    return () => {
      if (open) document.documentElement.style.overflow = "";
    };
  }, [open]);
  return ref;
}

export function Dialog({ open, onClose, title, description, children, footer, icon, tone = "blue", wide }: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  icon?: IconName;
  tone?: "blue" | "green" | "red" | "amber";
  wide?: boolean;
}) {
  const ref = useModal(open);
  const toneCls = { blue: "bg-accent-fg/12 text-accent-fg", green: "bg-success/12 text-success", red: "bg-danger/12 text-danger", amber: "bg-warning/15 text-warning" }[tone];
  return (
    <dialog ref={ref} onCancel={(e) => { e.preventDefault(); onClose(); }} onClick={(e) => { if (e.target === ref.current) onClose(); }}
      aria-labelledby="dialog-title"
      className={cx("m-auto max-h-[calc(100dvh-2rem)] w-[calc(100vw-2rem)] overflow-hidden rounded-3xl border border-line bg-elevated p-0 text-fg shadow-pop open:animate-pop", wide ? "max-w-2xl" : "max-w-lg")}>
      {open && (
        <div className="flex max-h-[calc(100dvh-2rem)] flex-col">
          <div className="flex items-start gap-3.5 px-6 pt-6">
            {icon && <span className={cx("flex size-10 shrink-0 items-center justify-center rounded-full", toneCls)}><Icon name={icon} className="size-5" /></span>}
            <div className="min-w-0 flex-1">
              <h2 id="dialog-title" className="text-[17px] font-semibold tracking-[-0.01em]">{title}</h2>
              {description && <div className="mt-1 text-sm leading-relaxed text-fg-muted">{description}</div>}
            </div>
            <IconButton icon="close" label="Close" onClick={onClose} className="-mt-1 -mr-2" />
          </div>
          {children && <div className="min-h-0 flex-1 overflow-y-auto px-6 pt-4">{children}</div>}
          <div className="flex flex-wrap justify-end gap-2 px-6 pt-5 pb-6">{footer ?? <Button onClick={onClose}>Close</Button>}</div>
        </div>
      )}
    </dialog>
  );
}

/** Confirmation for consequential actions. The action's own error is shown inside. */
export function ConfirmDialog({ open, onClose, onConfirm, title, description, children, confirmLabel, tone = "blue", busy, error, icon }: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  confirmLabel: string;
  tone?: "blue" | "green" | "red" | "amber";
  busy?: boolean;
  error?: Error;
  icon?: IconName;
}) {
  const btn = tone === "red" ? "danger" : tone === "green" ? "approve" : "primary";
  return (
    <Dialog open={open} onClose={busy ? () => undefined : onClose} title={title} description={description} tone={tone} icon={icon ?? "alert"} wide
      footer={<>
        <Button onClick={onClose} disabled={busy}>Cancel</Button>
        <Button tone={btn} onClick={onConfirm} busy={busy}>{confirmLabel}</Button>
      </>}>
      <div className="space-y-4">
        {children}
        <ErrorBox error={error} />
      </div>
    </Dialog>
  );
}

/** Side panel (right) used for details and inspection. Full screen on phones. */
export function Drawer({ open, onClose, title, subtitle, children, actions, width = "max-w-xl" }: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  actions?: ReactNode;
  width?: string;
}) {
  const ref = useModal(open);
  return (
    <dialog ref={ref} onCancel={(e) => { e.preventDefault(); onClose(); }} onClick={(e) => { if (e.target === ref.current) onClose(); }}
      aria-labelledby="drawer-title"
      className={cx("fixed inset-y-0 right-0 left-auto m-0 h-dvh max-h-none w-full overflow-hidden border-l border-line bg-elevated p-0 text-fg shadow-pop open:animate-sheet-right sm:rounded-l-3xl", width)}>
      {open && (
        <div className="flex h-full flex-col">
          <header className="flex items-start gap-3 border-b border-line px-5 pt-[max(1rem,env(safe-area-inset-top))] pb-3.5">
            <div className="min-w-0 flex-1">
              <h2 id="drawer-title" className="text-[17px] font-semibold tracking-[-0.01em]">{title}</h2>
              {subtitle && <div className="mt-0.5 text-[13px] text-fg-muted">{subtitle}</div>}
            </div>
            {actions}
            <IconButton icon="close" label="Close panel" onClick={onClose} className="-mr-2" />
          </header>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 pt-4 pb-[max(1.5rem,env(safe-area-inset-bottom))]">{children}</div>
        </div>
      )}
    </dialog>
  );
}

// -- toasts ----------------------------------------------------------------------------------

type Toast = { id: number; tone: "success" | "error" | "info"; title: string; description?: string };
const ToastContext = createContext<(t: Omit<Toast, "id">) => void>(() => undefined);
export const useToast = () => useContext(ToastContext);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const dismiss = useCallback((id: number) => setToasts((ts) => ts.filter((t) => t.id !== id)), []);
  const push = useCallback((t: Omit<Toast, "id">) => {
    const id = Date.now() + Math.random();
    setToasts((ts) => [...ts.slice(-3), { ...t, id }]);
    window.setTimeout(() => dismiss(id), t.tone === "error" ? 9000 : 5000);
  }, [dismiss]);
  return (
    <ToastContext.Provider value={push}>
      {children}
      <div aria-live="polite" className="pointer-events-none fixed inset-x-0 bottom-[calc(5.5rem+env(safe-area-inset-bottom))] z-50 flex flex-col items-center gap-2 px-4 lg:right-6 lg:bottom-6 lg:left-auto lg:items-end">
        {toasts.map((t) => (
          <div key={t.id} role={t.tone === "error" ? "alert" : "status"}
            className="glass pointer-events-auto flex w-full max-w-sm animate-pop items-start gap-3 rounded-2xl border border-line p-3.5 shadow-pop">
            <Icon name={t.tone === "success" ? "checkCircle" : t.tone === "error" ? "xCircle" : "info"}
              className={cx("mt-0.5 size-5", t.tone === "success" ? "text-success" : t.tone === "error" ? "text-danger" : "text-accent-fg")} />
            <div className="min-w-0 flex-1 text-sm">
              <div className="font-semibold text-fg">{t.title}</div>
              {t.description && <div className="mt-0.5 break-words text-fg-muted">{t.description}</div>}
            </div>
            <button type="button" onClick={() => dismiss(t.id)} aria-label="Dismiss" className="rounded-full p-1 text-fg-subtle hover:bg-fg/[0.07] hover:text-fg"><Icon name="close" className="size-4" /></button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}
