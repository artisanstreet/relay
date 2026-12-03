import { Context, Effect, Schema } from "effect";
import { DEFAULT_RELAY_ACCESS_MODE, RELAY_ACCESS_MODES } from "../../contracts/relay-access-mode.ts";
import { normalize_portal_origin } from "../cors.ts";
import { RelayMisconfigured } from "../errors.ts";

export interface Env {
  MACHINE_ROOM: DurableObjectNamespace;
  CORE_JWKS_URL: string;
  CORE_ISS: string;
  RELAY_AUD?: string;
  RELAY_ACCESS_MODE?: string;
  GRANT_MAX_TTL_S?: string;
  CORE_REVOCATIONS_URL?: string;
  REVOCATION_POLL_MS?: string;
  RELAY_PORTAL_ORIGIN?: string;
}

const RelayAccessMode = Schema.Literal(...RELAY_ACCESS_MODES);
type RelayAccessMode = typeof RelayAccessMode.Type;

export const relay_paused_response = (): Response =>
  Response.json({ error: "relay paused" }, { status: 503, headers: { "Cache-Control": "no-store" } });

export interface RelayConfig {
  readonly jwks_url: string;
  readonly core_iss: string;
  readonly relay_aud: string;
  readonly access_mode: RelayAccessMode;
  readonly max_ttl_sec: number;
  readonly revocations_url: string;
  readonly poll_ms: number;
  readonly portal_origin: string | null;
  readonly raw_env: Env;
}

export class RelayEnv extends Context.Tag("RelayEnv")<RelayEnv, RelayConfig>() {}

export const REVOCATION_POLL_MS_DEFAULT = 60_000;

export const parse_env = (env: Env): Effect.Effect<RelayConfig, RelayMisconfigured> =>
  Effect.gen(function* () {
    if (!env.CORE_JWKS_URL || !env.CORE_ISS) {
      return yield* Effect.fail(
        new RelayMisconfigured({ reason: "relay misconfigured" }),
      );
    }
    const access_mode = yield* Schema.decodeUnknown(RelayAccessMode)(
      env.RELAY_ACCESS_MODE ?? DEFAULT_RELAY_ACCESS_MODE,
    ).pipe(Effect.mapError(() => new RelayMisconfigured({ reason: "invalid RELAY_ACCESS_MODE" })));
    const max_ttl_raw = Number(env.GRANT_MAX_TTL_S ?? 300);
    const max_ttl_sec = Number.isFinite(max_ttl_raw) && max_ttl_raw > 0
      ? max_ttl_raw
      : 300;
    const poll_raw = Number(env.REVOCATION_POLL_MS ?? REVOCATION_POLL_MS_DEFAULT);
    const poll_ms = Number.isFinite(poll_raw) && poll_raw >= 1000
      ? poll_raw
      : REVOCATION_POLL_MS_DEFAULT;
    const revocations_url = env.CORE_REVOCATIONS_URL ??
      `${env.CORE_ISS.replace(/\/$/, "")}/v1/grants/revocations`;
    return {
      jwks_url: env.CORE_JWKS_URL,
      core_iss: env.CORE_ISS,
      relay_aud: env.RELAY_AUD ?? "ast-relay",
      access_mode,
      max_ttl_sec,
      revocations_url,
      poll_ms,
      portal_origin: normalize_portal_origin(env.RELAY_PORTAL_ORIGIN),
      raw_env: env,
    } satisfies RelayConfig;
  });

export function room_id(
  ns: DurableObjectNamespace,
  account: string,
  machine: string,
): DurableObjectId {
  return ns.idFromName(`${account}/${machine}`);
}
