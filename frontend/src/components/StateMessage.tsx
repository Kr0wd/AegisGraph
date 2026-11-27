import type { ReactNode } from "react";

interface Props {
  kind: "loading" | "error" | "empty";
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}

export function StateMessage({ kind, title, children, action }: Props) {
  return (
    <div className={`state state-${kind}`} role={kind === "error" ? "alert" : "status"}>
      {kind === "loading" && <span className="spinner" aria-hidden="true" />}
      <strong>{title}</strong>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}