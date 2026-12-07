import { Container, getContainer } from "@cloudflare/containers";

interface Env {
  JIMINEE_CONTAINER: DurableObjectNamespace<JimineeContainer>;
}

export class JimineeContainer extends Container<Env> {
  defaultPort = 8787;
  sleepAfter = "15m";
  envVars = {
    JIMINEE_PUBLIC_DEMO: "1",
  };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const container = getContainer(env.JIMINEE_CONTAINER, "playground");
    return container.fetch(request);
  },
};
