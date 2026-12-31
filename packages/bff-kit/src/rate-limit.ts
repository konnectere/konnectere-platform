import {
  type CanActivate,
  type ExecutionContext,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  Optional,
  SetMetadata,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { createHash } from 'node:crypto';
import type { RequestLike, ResponseLike } from './types.js';

export const RATE_LIMIT_KEY = 'konnectere:rate-limit';
/** Token DI opcional para un `RateLimitStore` compartido (ej. `RedisRateLimitStore`). Sin él, memoria local. */
export const RATE_LIMIT_STORE = Symbol('KONNECTERE_RATE_LIMIT_STORE');

/** Clave de conteo: por IP, por sesión (cae a IP sin sesión) o por ambas a la vez. */
export type RateLimitKey = 'ip' | 'session' | 'ip+session';

export interface RateLimitRule {
  /** Requests permitidos por ventana. */
  max: number;
  /** Ventana en ms. */
  windowMs: number;
  /** Por defecto `ip` (rutas sin sesión, como el login). */
  key?: RateLimitKey;
  /** Nombre del cupo; por defecto `<Controller>.<handler>`. Mismo nombre = cupo compartido entre rutas. */
  name?: string;
}

/** Contador de ventana fija. `hit` devuelve el conteo actual tras sumar uno y los ms que faltan para el reinicio. */
export interface RateLimitStore {
  hit(key: string, windowMs: number): Promise<{ count: number; resetMs: number }>;
}

/** Memoria del proceso: alcanza con una réplica; con varias, cada una cuenta aparte (usar `RedisRateLimitStore`). */
export class MemoryRateLimitStore implements RateLimitStore {
  private readonly windows = new Map<string, { start: number; count: number }>();
  constructor(private readonly maxKeys = 10_000) {}

  hit(
    key: string,
    windowMs: number,
    now = Date.now(),
  ): Promise<{ count: number; resetMs: number }> {
    const current = this.windows.get(key);
    if (!current || now - current.start >= windowMs) {
      if (this.windows.size >= this.maxKeys) this.windows.clear();
      this.windows.set(key, { start: now, count: 1 });
      return Promise.resolve({ count: 1, resetMs: windowMs });
    }
    current.count += 1;
    return Promise.resolve({ count: current.count, resetMs: windowMs - (now - current.start) });
  }
}

/** Subconjunto de ioredis que usa `RedisRateLimitStore`. */
export interface RedisCounterLike {
  incr(key: string): Promise<number>;
  pexpire(key: string, ms: number): Promise<number>;
  pttl(key: string): Promise<number>;
}

/** Cupo compartido entre réplicas (`INCR` + `PEXPIRE` en la primera request de la ventana). */
export class RedisRateLimitStore implements RateLimitStore {
  constructor(
    private readonly redis: RedisCounterLike,
    private readonly prefix = 'knx:rl:',
  ) {}

  async hit(key: string, windowMs: number): Promise<{ count: number; resetMs: number }> {
    const full = `${this.prefix}${key}`;
    const count = await this.redis.incr(full);
    if (count === 1) {
      await this.redis.pexpire(full, windowMs);
      return { count, resetMs: windowMs };
    }
    let ttl = await this.redis.pttl(full);
    // Clave sin expiración (caída entre INCR y PEXPIRE): se la pone para no bloquear para siempre.
    if (ttl < 0) {
      await this.redis.pexpire(full, windowMs);
      ttl = windowMs;
    }
    return { count, resetMs: ttl };
  }
}

/**
 * Límite de tasa por ruta, además del general del BFF: `@RateLimit({ max: 5, windowMs: 60_000 })` en login,
 * refresh u operaciones costosas (export, import). Requiere `RateLimitGuard` (global o con `@UseGuards`).
 */
export function RateLimit(rule: RateLimitRule): MethodDecorator & ClassDecorator {
  if (
    !Number.isInteger(rule.max) ||
    rule.max <= 0 ||
    !Number.isInteger(rule.windowMs) ||
    rule.windowMs <= 0
  ) {
    throw new Error('RateLimit: max y windowMs deben ser enteros positivos');
  }
  return SetMetadata(RATE_LIMIT_KEY, rule);
}

function setRetryAfter(response: ResponseLike, blockedForMs: number): void {
  const retryAfter = String(Math.max(1, Math.ceil(blockedForMs / 1000)));
  if (typeof response.setHeader === 'function') response.setHeader('Retry-After', retryAfter);
  else if (typeof response.header === 'function') response.header('Retry-After', retryAfter);
}

const hash = (value: string): string =>
  createHash('sha256').update(value).digest('base64url').slice(0, 22);

/**
 * Aplica `@RateLimit` (rutas sin decorador: no hace nada). Responde 429 con `Retry-After`. Ubicalo antes de
 * `SessionGuard` si la clave es `ip` (corta antes de tocar el store de sesión); con clave `session` usa
 * `request.session` si ya fue cargada y, si no, el hash de la cookie de sesión.
 */
@Injectable()
export class RateLimitGuard implements CanActivate {
  private readonly store: RateLimitStore;

  constructor(
    private readonly reflector: Reflector,
    @Optional() @Inject(RATE_LIMIT_STORE) store?: RateLimitStore,
  ) {
    this.store = store ?? new MemoryRateLimitStore();
  }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const rule = this.reflector.getAllAndOverride<RateLimitRule | undefined>(RATE_LIMIT_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (!rule) return true;
    const http = context.switchToHttp();
    const request = http.getRequest<RequestLike & { socket?: { remoteAddress?: string } }>();
    const name = rule.name ?? `${context.getClass().name}.${context.getHandler().name}`;
    let blockedFor = 0;
    for (const key of this.keysFor(request, rule.key ?? 'ip')) {
      const { count, resetMs } = await this.store.hit(`${name}:${key}`, rule.windowMs);
      if (count > rule.max) blockedFor = Math.max(blockedFor, resetMs);
    }
    if (blockedFor > 0) {
      setRetryAfter(http.getResponse<ResponseLike>(), blockedFor);
      throw new HttpException('Demasiadas solicitudes', HttpStatus.TOO_MANY_REQUESTS);
    }
    return true;
  }

  private keysFor(
    request: RequestLike & { socket?: { remoteAddress?: string } },
    mode: RateLimitKey,
  ): string[] {
    const ip = `ip:${request.ip ?? request.socket?.remoteAddress ?? 'unknown'}`;
    if (mode === 'ip') return [ip];
    const session = this.sessionKey(request);
    if (mode === 'session') return [session ?? ip];
    return session ? [ip, session] : [ip];
  }

  private sessionKey(request: RequestLike): string | undefined {
    if (request.session) return `user:${hash(request.session.userId)}`;
    const cookie = request.headers.cookie;
    const raw = Array.isArray(cookie) ? cookie.join(';') : cookie;
    const sid = raw?.match(/(?:^|;\s*)(?:__Host-)?[\w-]+_sid=([^;]+)/)?.[1];
    return sid ? `sid:${hash(sid)}` : undefined;
  }
}
