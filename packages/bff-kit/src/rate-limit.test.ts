import { HttpException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { ExecutionContext } from '@nestjs/common';
import { describe, expect, it, vi } from 'vitest';
import {
  MemoryRateLimitStore,
  RATE_LIMIT_KEY,
  RateLimit,
  RateLimitGuard,
  type RateLimitRule,
  RedisRateLimitStore,
} from './rate-limit.js';
import { baseSession } from './testing.js';
import type { RequestLike } from './types.js';

class AuthController {
  login(): void {}
}

function contextWith(request: RequestLike, response: Record<string, unknown> = {}) {
  return {
    switchToHttp: () => ({ getRequest: () => request, getResponse: () => response }),
    getHandler: () => AuthController.prototype.login,
    getClass: () => AuthController,
  } as unknown as ExecutionContext;
}

function guardWith(rule: RateLimitRule | undefined, store = new MemoryRateLimitStore()) {
  const reflector = { getAllAndOverride: vi.fn().mockReturnValue(rule) } as unknown as Reflector;
  return new RateLimitGuard(reflector, store);
}

describe('RateLimit', () => {
  it('guarda la regla como metadata y valida enteros positivos', () => {
    class Controller {
      @RateLimit({ max: 5, windowMs: 60_000 })
      handler(): void {}
    }
    expect(Reflect.getMetadata(RATE_LIMIT_KEY, Controller.prototype.handler)).toEqual({
      max: 5,
      windowMs: 60_000,
    });
    expect(() => RateLimit({ max: 0, windowMs: 1000 })).toThrow();
    expect(() => RateLimit({ max: 1, windowMs: 1.5 })).toThrow();
  });
});

describe('RateLimitGuard', () => {
  it('sin @RateLimit no cuenta nada', async () => {
    const store = { hit: vi.fn() };
    await expect(
      guardWith(undefined, store as never).canActivate(
        contextWith({ method: 'POST', headers: {} }),
      ),
    ).resolves.toBe(true);
    expect(store.hit).not.toHaveBeenCalled();
  });

  it('por IP: deja pasar hasta max y luego 429 con Retry-After', async () => {
    const guard = guardWith({ max: 2, windowMs: 60_000 });
    const request: RequestLike = { method: 'POST', headers: {}, ip: '203.0.113.7' };
    await expect(guard.canActivate(contextWith(request))).resolves.toBe(true);
    await expect(guard.canActivate(contextWith(request))).resolves.toBe(true);
    const setHeader = vi.fn();
    const error = await guard.canActivate(contextWith(request, { setHeader })).catch((e) => e);
    expect(error).toBeInstanceOf(HttpException);
    expect((error as HttpException).getStatus()).toBe(429);
    expect(setHeader).toHaveBeenCalledWith('Retry-After', '60');
    // Otra IP tiene su propio cupo.
    await expect(guard.canActivate(contextWith({ ...request, ip: '203.0.113.8' }))).resolves.toBe(
      true,
    );
  });

  it('por sesión: usa el usuario (o la cookie) y cae a IP sin sesión', async () => {
    const guard = guardWith({ max: 1, windowMs: 60_000, key: 'session' });
    const withSession: RequestLike = {
      method: 'POST',
      headers: {},
      ip: '203.0.113.7',
      session: { ...baseSession, permissions: [], roles: [] } as never,
    };
    await expect(guard.canActivate(contextWith(withSession))).resolves.toBe(true);
    await expect(guard.canActivate(contextWith(withSession))).rejects.toBeInstanceOf(HttpException);
    const withCookie: RequestLike = {
      method: 'POST',
      headers: { cookie: '__Host-knx_sid=abcdefghijklmnop1234' },
      ip: '203.0.113.7',
    };
    await expect(guard.canActivate(contextWith(withCookie))).resolves.toBe(true);
    await expect(guard.canActivate(contextWith(withCookie))).rejects.toBeInstanceOf(HttpException);
  });

  it('ip+session: corta si cualquiera de los dos cupos se agotó', async () => {
    const guard = guardWith({ max: 1, windowMs: 60_000, key: 'ip+session' });
    const a: RequestLike = {
      method: 'POST',
      headers: { cookie: 'knx_sid=aaaaaaaaaaaaaaaa1' },
      ip: '198.51.100.1',
    };
    await expect(guard.canActivate(contextWith(a))).resolves.toBe(true);
    const sameIpOtherSession = { ...a, headers: { cookie: 'knx_sid=bbbbbbbbbbbbbbbb2' } };
    await expect(guard.canActivate(contextWith(sameIpOtherSession))).rejects.toBeInstanceOf(
      HttpException,
    );
  });
});

describe('stores', () => {
  it('MemoryRateLimitStore reinicia la ventana', async () => {
    const store = new MemoryRateLimitStore();
    expect(await store.hit('k', 1000, 0)).toEqual({ count: 1, resetMs: 1000 });
    expect(await store.hit('k', 1000, 400)).toEqual({ count: 2, resetMs: 600 });
    expect(await store.hit('k', 1000, 1000)).toEqual({ count: 1, resetMs: 1000 });
  });

  it('RedisRateLimitStore: INCR + PEXPIRE en la primera y repara claves sin TTL', async () => {
    let value = 0;
    const redis = {
      incr: vi.fn(async () => ++value),
      pexpire: vi.fn(async () => 1),
      pttl: vi.fn(async () => -1),
    };
    const store = new RedisRateLimitStore(redis);
    expect(await store.hit('k', 5000)).toEqual({ count: 1, resetMs: 5000 });
    expect(redis.pexpire).toHaveBeenCalledWith('knx:rl:k', 5000);
    expect(await store.hit('k', 5000)).toEqual({ count: 2, resetMs: 5000 });
    expect(redis.pexpire).toHaveBeenCalledTimes(2);
  });
});
