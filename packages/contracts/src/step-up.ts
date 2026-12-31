import type { ProblemDetails } from './problem.js';

/**
 * Reautenticación reforzada (step-up, RFC 9470). Una operación sensible puede exigir un nivel de autenticación (`acr`)
 * y/o una autenticación reciente (`maxAge`, en segundos desde `auth_time`). Si la sesión no alcanza, el BFF responde
 * `401` con un `StepUpRequiredProblem` y la cabecera
 * `WWW-Authenticate: Bearer error="insufficient_user_authentication", ...`.
 */
export const STEP_UP_REQUIRED = 'step_up_required';

/** Código de error de RFC 9470 que va en `WWW-Authenticate`. */
export const INSUFFICIENT_USER_AUTHENTICATION = 'insufficient_user_authentication';

/** Ruta del auth-bff que arranca el step-up (relativa al origen del shell). */
export const DEFAULT_STEP_UP_PATH = '/api/auth/v1/step-up';

/** Lo que el front necesita para pedir el step-up. */
export interface StepUpChallenge {
  /** Nivel de autenticación requerido (valor de `acr_values`). */
  acr: string;
  /** Antigüedad máxima de la autenticación, en segundos; ausente = sin exigencia de antigüedad. */
  maxAge?: number;
}

/** Cuerpo `401` (problem+json) cuando falta step-up. */
export type StepUpRequiredProblem = ProblemDetails & {
  status: 401;
  error: typeof STEP_UP_REQUIRED;
} & StepUpChallenge;

/** `true` si el cuerpo (o un `ProblemDetails` ya parseado) es una respuesta de step-up requerido. */
export function isStepUpRequired(body: unknown): body is StepUpRequiredProblem {
  if (typeof body !== 'object' || body === null) return false;
  const value = body as Record<string, unknown>;
  return (
    value.status === 401 &&
    value.error === STEP_UP_REQUIRED &&
    typeof value.acr === 'string' &&
    value.acr !== '' &&
    (value.maxAge === undefined ||
      (typeof value.maxAge === 'number' && Number.isInteger(value.maxAge) && value.maxAge >= 0))
  );
}

/** Extrae el desafío de un problem de step-up (sin campos extra). */
export function stepUpChallengeOf(problem: StepUpRequiredProblem): StepUpChallenge {
  return {
    acr: problem.acr,
    ...(problem.maxAge !== undefined ? { maxAge: problem.maxAge } : {}),
  };
}

export interface StepUpUrlOptions {
  /** Ruta o URL del endpoint de step-up; por defecto `DEFAULT_STEP_UP_PATH`. */
  path?: string;
  /** A dónde volver al terminar (el auth-bff la valida contra su allowlist). */
  returnTo?: string;
}

/** URL para redirigir el navegador al step-up: `<path>?acr=...&maxAge=...&returnTo=...`. */
export function stepUpUrl(challenge: StepUpChallenge, options: StepUpUrlOptions = {}): string {
  const params = new URLSearchParams({ acr: challenge.acr });
  if (challenge.maxAge !== undefined) params.set('maxAge', String(challenge.maxAge));
  if (options.returnTo) params.set('returnTo', options.returnTo);
  return `${options.path ?? DEFAULT_STEP_UP_PATH}?${params.toString()}`;
}
