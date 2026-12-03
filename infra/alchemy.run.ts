// Artisan Street Relay — Alchemy v2 infrastructure (production source of truth).
//
// Async-Worker pattern (official docs: cloudflare/compute/workers#async-workers):
// the EXISTING module ../src/index.ts (default fetch handler + named
// `MachineRoom` export) is bundled intact via `main`. No Alchemy runtime
// classes in the Worker. Hibernation support lives entirely in the
// existing code (snapshot/restore + alarms); this file only declares the
// deploy-time binding.
//
// DO management (beta>=82): Cloudflare's declarative `exports` map. New
// classes are SQLite-backed; observed namespaces are preserved; a class no
// longer exported STOPS the deploy instead of deleting data. One-way: once a
// script deploys with `exports`, it cannot go back to the legacy `migrations`
// flow. See infra/README.md (safety/migration).
//
// State: default account-level Cloudflare state store (`Cloudflare.state()`
// with no `name`). Core uses the same backend with a distinct stack name;
// isolation is (stack, stage). NOTE: the first plan/dev/deploy against this
// backend BOOTSTRAPS account resources (state-store Worker + secrets) — a
// cloud mutation. Never run plan/dev/deploy casually here; see README.
// CI=true fails on a missing store instead: run `npm run state:bootstrap` once.

import * as Alchemy from "alchemy";
import { Stack } from "alchemy/Stack";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";
import {
  COMPATIBILITY_DATE,
  DO_BINDING_NAME,
  DO_CLASS_NAME,
  GRANT_MAX_TTL_S,
  RELAY_AUD,
  RelayAccessMode,
  REVOCATION_POLL_MS,
  STACK_NAME,
  WORKER_LOGICAL_ID,
  WORKER_MAIN,
  derive_relay_vars,
  get_hostname,
  parse_deploy_origins,
} from "./config.ts";
import { config as deploy_config } from "./env.generated.ts";

export default Alchemy.Stack(
  STACK_NAME,
  { providers: Cloudflare.providers(), state: Cloudflare.state() },
  Effect.gen(function* () {
    const stack = yield* Stack;
    // Fail closed: missing vars are ConfigErrors; malformed or colliding
    // values throw inside the effect (deploy dies with var name + reason).
    // The pair is validated TOGETHER: identical Core/Relay origins are
    // rejected (two custom-domain Workers cannot own the same host).
    const deploy_env = yield* deploy_config;
    const { core_origin, relay_origin } = parse_deploy_origins(
      deploy_env.AST_CORE_ORIGIN,
      deploy_env.AST_RELAY_ORIGIN,
    );

    const vars = derive_relay_vars(core_origin);
    const domain = get_hostname(relay_origin);
    const access_mode = yield* RelayAccessMode;

    // Relay owns compute ONLY: one Worker + its hosted DO namespace. No
    // R2/D1/Hyperdrive/Queues, no Core imports, no shared DB. All env values
    // below are public non-secret config (plain_text); there are no secrets.
    const worker = yield* Cloudflare.Worker(WORKER_LOGICAL_ID, {
      main: WORKER_MAIN,
      compatibility: { date: COMPATIBILITY_DATE },
      workersDev: false,
      domain,
      env: {
        [DO_BINDING_NAME]: Cloudflare.DurableObject(DO_CLASS_NAME),
        CORE_JWKS_URL: vars.CORE_JWKS_URL,
        CORE_ISS: vars.CORE_ISS,
        CORE_REVOCATIONS_URL: vars.CORE_REVOCATIONS_URL,
        RELAY_AUD,
        RELAY_ACCESS_MODE: access_mode,
        GRANT_MAX_TTL_S,
        REVOCATION_POLL_MS,
        RELAY_PORTAL_ORIGIN: vars.RELAY_PORTAL_ORIGIN,
      },
    });

    return {
      url: worker.url,
      urls: worker.urls,
      worker_name: worker.workerName,
      domain,
      stage: stack.stage,
      stack: stack.name,
      core_origin,
      relay_origin,
      do_binding: DO_BINDING_NAME,
      do_class: DO_CLASS_NAME,
    };
  }),
);
