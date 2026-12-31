import {
  applyDecorators,
  type CanActivate,
  type ExecutionContext,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  Optional,
  SetMetadata,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  INSUFFICIENT_USER_AUTHENTICATION,
  STEP_UP_REQUIRED,
  type StepUpChallenge,
} from '@konnectere/konnectere-contracts';
import type { RequestLike, ResponseLike } from './types.js';

export const STRONG_AUTH_KEY = 'konnectere:strong-auth';
/** Token DI opcional para fijar `StrongAuthSettings` sin variables de entorno. */
export const STRONG_AUTH_OPTIONS = Symbol('KONNECTERE_STRONG_AUTH_OPTIONS');

/** Niveles de `acr` de guardian, de menor a mayor: un factor, MFA, resistente a phishing. */
export const DEFAULT_ACR_LEVELS: readonly string[] = [
  'urn:guardian:acr:1',
  'urn:guardian:acr:2',
  'urn:guardian:acr:3',
];
export const DEFAULT_STEP_UP_ACR = 'urn:guardian:acr:2';
export const DEFAULT_STEP_UP_MAX_AGE_SECONDS = 900;

/** Opciones de `@RequireStrongAuth(...)`. */
export interface StrongAuthOptions {
  /** `acr` mínimo; por defecto `STEP_UP_ACR`. */
  acr?: string;
  /**
   * Antigüedad máxima (segundos) desde el último `auth_time`; por defecto `STEP_UP_MAX_AGE_SECONDS`. `null` = solo se
   * exige el `acr`, sin importar cuándo fue la autenticación.
   */
  maxAgeSeconds?: number | null;
}

/** Configuración global del guard (variables `STEP_UP_*`). */
export interface StrongAuthSettings {
  defaultAcr: string;
  /** Niveles ordenados de menor a mayor: un `acr` cumple si es igual o está más adelante en la lista. */
  acrLevels: readonly string[];
  /** `null` = sin exigencia de antigüedad por defecto. */
  defaultMaxAgeSeconds: number | null;
  /** Tolerancia de reloj con el IdP, en segundos. */
  clockSkewSeconds: number;
}

/** Valor seguro dentro de un parámetro entre comillas de `WWW-Authenticate` (sin espacios, comillas ni `\`). */
const ACR_PATTERN = /^[\x21\x23-\x5B\x5D-\x7E]{1,256}$/;

function assertAcr(value: string, source: string): string {
  if (!ACR_PATTERN.test(value)) throw new Error(`${source} inválido: ${JSON.stringify(value)}`);
  return value;
}

function assertSeconds(value: number, source: string): number {
  if (!Number.isInteger(value) || value < 0 || value > 31_536_000) {
    throw new Error(`${source} inválido: ${String(value)} (entero entre 0 y 31536000)`);
  }
  return value;
}

function parseSeconds(raw: string, source: string): number {
  if (raw.trim() === '') throw new Error(`${source} vacío`);
  return assertSeconds(Number(raw), source);
}

function parseMaxAge(raw: string | undefined): number | null {
  const value = raw?.trim();
  if (value === undefined || value === '') return DEFAULT_STEP_UP_MAX_AGE_SECONDS;
  if (value.toLowerCase() === 'none') return null;
  return parseSeconds(value, 'STEP_UP_MAX_AGE_SECONDS');
}

/**
 * `STEP_UP_ACR` (acr por defecto, `urn:guardian:acr:2`), `STEP_UP_ACR_LEVELS` (lista de menor a mayor),
 * `STEP_UP_MAX_AGE_SECONDS` (por defecto 900; `none` = sin exigencia de antigüedad) y `STEP_UP_CLOCK_SKEW_SECONDS`
 * (por defecto 30). Un valor inválido frena el arranque.
 */
export function strongAuthSettingsFromEnv(
  env: Record<string, string | undefined> = process.env,
): StrongAuthSettings {
  const levels = (env.STEP_UP_ACR_LEVELS ?? '')
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => assertAcr(part, 'STEP_UP_ACR_LEVELS'));
  return {
    defaultAcr: assertAcr(env.STEP_UP_ACR?.trim() || DEFAULT_STEP_UP_ACR, 'STEP_UP_ACR'),
    acrLevels: levels.length > 0 ? levels : DEFAULT_ACR_LEVELS,
    defaultMaxAgeSeconds: parseMaxAge(env.STEP_UP_MAX_AGE_SECONDS),
    clockSkewSeconds: env.STEP_UP_CLOCK_SKEW_SECONDS
      ? parseSeconds(env.STEP_UP_CLOCK_SKEW_SECONDS, 'STEP_UP_CLOCK_SKEW_SECONDS')
      : 30,
  };
}

/**
 * `true` si `actual` alcanza `required`: igual, o ambos en `levels` y `actual` no está antes. Un `acr` desconocido solo
 * cumple por igualdad exacta (nunca se asume que es "más fuerte").
 */
export function acrSatisfies(
  actual: string | undefined,
  required: string,
  levels: readonly string[] = DEFAULT_ACR_LEVELS,
): boolean {
  if (!actual) return false;
  if (actual === required) return true;
  const have = levels.indexOf(actual);
  const need = levels.indexOf(required);
  return have >= 0 && need >= 0 && have >= need;
}

/** Cabecera RFC 9470 §3. */
export function stepUpWwwAuthenticate(challenge: StepUpChallenge): string {
  const parts = [
    `error="${INSUFFICIENT_USER_AUTHENTICATION}"`,
    'error_description="A different authentication level or a more recent authentication is required"',
    `acr_values="${challenge.acr}"`,
  ];
  if (challenge.maxAge !== undefined) parts.push(`max_age="${challenge.maxAge}"`);
  return `Bearer ${parts.join(', ')}`;
}

/** `401` de step-up. `ProblemDetailsFilter` lo convierte en problem+json con `error`, `acr` y `maxAge`. */
export class StepUpRequiredException extends HttpException {
  readonly challenge: StepUpChallenge;

  constructor(challenge: StepUpChallenge) {
    super(
      {
        statusCode: HttpStatus.UNAUTHORIZED,
        message: 'Se requiere reautenticación reforzada',
        error: STEP_UP_REQUIRED,
        acr: challenge.acr,
        ...(challenge.maxAge !== undefined ? { maxAge: challenge.maxAge } : {}),
      },
      HttpStatus.UNAUTHORIZED,
    );
    this.challenge = challenge;
  }

  get wwwAuthenticate(): string {
    return stepUpWwwAuthenticate(this.challenge);
  }
}

function setHeader(response: ResponseLike | undefined, name: string, value: string): void {
  if (!response) return;
  if (typeof response.setHeader === 'function') response.setHeader(name, value);
  else if (typeof response.header === 'function') response.header(name, value);
}

/**
 * Exige reautenticación reforzada en la ruta (o en todo el controller). Es opcional: una ruta sin este decorador se
 * comporta igual que antes. La sesión tiene que estar cargada antes (`SessionGuard` global o en el controller).
 *
 * ```ts
 * @Put(':id/permissions')
 * @RequirePermissions('admin:roles.write')
 * @RequireStrongAuth({ maxAgeSeconds: 300 })
 * ```
 */
export function RequireStrongAuth(
  options: StrongAuthOptions = {},
): MethodDecorator & ClassDecorator {
  if (options.acr !== undefined) assertAcr(options.acr, '@RequireStrongAuth acr');
  if (typeof options.maxAgeSeconds === 'number') {
    assertSeconds(options.maxAgeSeconds, '@RequireStrongAuth maxAgeSeconds');
  }
  return applyDecorators(SetMetadata(STRONG_AUTH_KEY, options), UseGuards(StrongAuthGuard));
}

/**
 * Verifica `acr` y `auth_time` de la sesión (los escribe auth-bff en el login y en el step-up). Si no alcanzan: `401`
 * `step_up_required` + `WWW-Authenticate: Bearer error="insufficient_user_authentication"` (RFC 9470). Sin
 * `@RequireStrongAuth` deja pasar.
 */
@Injectable()
export class StrongAuthGuard implements CanActivate {
  private readonly settings: StrongAuthSettings;

  constructor(
    private readonly reflector: Reflector,
    @Optional() @Inject(STRONG_AUTH_OPTIONS) settings?: StrongAuthSettings,
  ) {
    this.settings = settings ?? strongAuthSettingsFromEnv();
  }

  canActivate(context: ExecutionContext): boolean {
    const options = this.reflector.getAllAndOverride<StrongAuthOptions | undefined>(
      STRONG_AUTH_KEY,
      [context.getHandler(), context.getClass()],
    );
    if (!options) return true;
    const http = context.switchToHttp();
    const session = http.getRequest<RequestLike>().session;
    if (!session) throw new UnauthorizedException('Sesión requerida');

    const acr = options.acr ?? this.settings.defaultAcr;
    const maxAge =
      options.maxAgeSeconds === undefined
        ? this.settings.defaultMaxAgeSeconds
        : options.maxAgeSeconds;
    if (
      acrSatisfies(session.acr, acr, this.settings.acrLevels) &&
      this.recentEnough(session.authTime, maxAge)
    ) {
      return true;
    }
    const exception = new StepUpRequiredException({
      acr,
      ...(maxAge !== null ? { maxAge } : {}),
    });
    setHeader(
      http.getResponse<ResponseLike | undefined>(),
      'WWW-Authenticate',
      exception.wwwAuthenticate,
    );
    throw exception;
  }

  private recentEnough(authTime: number | undefined, maxAge: number | null): boolean {
    if (maxAge === null) return true;
    if (typeof authTime !== 'number' || !Number.isFinite(authTime)) return false;
    const now = Math.floor(Date.now() / 1000);
    const skew = this.settings.clockSkewSeconds;
    // Un auth_time en el futuro (más allá de la tolerancia) no es creíble.
    return authTime <= now + skew && now - authTime <= maxAge + skew;
  }
}
