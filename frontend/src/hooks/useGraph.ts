import { useCallback, useEffect, useState } from "react";
import { api, errorMessage } from "../api/client";
import type { GraphSnapshot } from "../api/types";

export type GraphState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; data: GraphSnapshot };

export function useGraph() {
  const [state, setState] = useState<GraphState>({ status: "loading" });
  const refresh = useCallback(async () => {
    try {
      setState({ status: "ready", data: await api.graph() });
    } catch (e) {
      setState({ status: "error", message: errorMessage(e) });
    }
  }, []);
  useEffect(() => {
    void refresh();
  }, [refresh]);
  return { state, refresh };
}