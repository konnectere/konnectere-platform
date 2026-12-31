import type { HttpMethod, ProxyRouteSpec } from './routes.js';

const BODY_METHODS: readonly HttpMethod[] = ['POST', 'PUT', 'PATCH'];

/** BOPLA: toda mutación con cuerpo declara `bodyAllowlist` (o el escape `bodyPassthrough: true`). */
export function checkBody(
  spec: ProxyRouteSpec,
  methods: readonly HttpMethod[],
  label: string,
): void {
  const allowlist = spec.bodyAllowlist;
  if (
    allowlist !== undefined &&
    (!Array.isArray(allowlist) || allowlist.some((f) => typeof f !== 'string' || f === ''))
  )
    throw new Error(`${label}: bodyAllowlist debe ser una lista de nombres de campo`);
  if (spec.bodyPassthrough !== undefined && typeof spec.bodyPassthrough !== 'boolean')
    throw new Error(`${label}: bodyPassthrough debe ser true o false`);
  if (spec.bodyPassthrough === true && allowlist !== undefined)
    throw new Error(`${label}: bodyAllowlist y bodyPassthrough son excluyentes (${spec.path})`);
  const mutating = methods.filter((m) => BODY_METHODS.includes(m));
  if (mutating.length > 0 && allowlist === undefined && spec.bodyPassthrough !== true) {
    throw new Error(
      `${label}: ${mutating.join('/')} ${spec.path} requiere bodyAllowlist (campos permitidos del cuerpo; [] si no ` +
        'lleva cuerpo) o, como escape explícito, bodyPassthrough: true',
    );
  }
}

/** Validador del cuerpo de respuesta: un esquema zod (o cualquier objeto con `safeParse`). */
export interface ResponseSchema {
  safeParse(data: unknown): { success: boolean };
}

/**
 * Validación opcional de la respuesta 2xx del upstream. Con esto la respuesta se lee entera (hasta `maxBytes`) antes de
 * reenviarla; si no cumple, el cliente recibe 502 sin ningún byte del cuerpo del upstream.
 */
export interface ProxyResponseSpec {
  /** Exige `Content-Type` JSON (`application/json` o `+json`). Por defecto `true` si hay `schema`. */
  json?: boolean;
  /** Tope de bytes de la respuesta de esta ruta (por defecto `limits.maxResponseBytes`). */
  maxBytes?: number;
  /** Esquema del cuerpo (solo desde código: no existe en YAML). */
  schema?: ResponseSchema;
}

/** Valida `response` de una ruta al compilar. */
export function checkResponse(spec: ProxyRouteSpec, label: string): void {
  const response = spec.response;
  if (response === undefined) return;
  if (typeof response !== 'object' || response === null)
    throw new Error(`${label}: response debe ser un objeto`);
  if (
    response.maxBytes !== undefined &&
    (!Number.isInteger(response.maxBytes) || response.maxBytes <= 0)
  )
    throw new Error(`${label}: response.maxBytes debe ser un entero positivo`);
  if (response.json !== undefined && typeof response.json !== 'boolean')
    throw new Error(`${label}: response.json debe ser true o false`);
  if (response.schema !== undefined && typeof response.schema.safeParse !== 'function')
    throw new Error(`${label}: response.schema debe exponer safeParse (zod o compatible)`);
}
