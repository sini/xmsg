declare const GRAPH_MODULE: string;
type Routes = typeof import("./routes.tsx");

let routes: Promise<Routes> | undefined;

export function loadRoutes(): Promise<Routes> {
  const module = GRAPH_MODULE;
  return routes ??= import(module).catch((error: unknown) => {
    routes = undefined;
    throw error;
  });
}
