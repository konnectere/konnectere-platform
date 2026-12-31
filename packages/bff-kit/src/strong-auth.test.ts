import { Controller, Get, UnauthorizedException } from '@nestjs/common';
import type { ArgumentsHost, ExecutionContext } from '@nestjs/common';
import { GUARDS_METADATA } from '@nestjs/common/constants.js';
import { type HttpAdapterHost, Reflector } from '@nestjs/core';
import { isStepUpRequired } from '@konnectere/konnectere-contracts';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ProblemDetailsFilter } from './problem-details.filter.js';
import {
  acrSatisfies,
  DEFAULT_ACR_LEVELS,
  RequireStrongAuth,
  STRONG_AUTH_KEY,
  StepUpRequiredException,
  StrongAuthGuard,
  type StrongAuthSettings,
  strongAuthSettingsFromEnv,
  stepUpWwwAuthenticate,
} from './strong-auth.js';
import { baseSession } from './testing.js';
import type { RequestLike, StoredSession } from './types.js';

const NOW = 1_800_000_000;
const ACR1 = 'urn:guardian:acr:1';
const ACR2 = 'urn:guardian:acr:2';
const ACR3 = 'urn:guardian:acr:3';

const settings: StrongAuthSettings = {
  defaultAcr: ACR2,
  acrLevels: DEFAULT_ACR_LEVELS,
  defaultMaxAgeSeconds: 900,
  clockSkewSeconds: 30,
};

@Controller()
class SampleController {
  @Get('open')
  open(): void {}

  @Get('roles')
  @RequireStrongAuth()
  roles(): void {}

  @Get('export')
  @RequireStrongAuth({ acr: ACR3, maxAgeSeconds: 60 })
  exportAll(): void {}

  @Get('acr-only')
  @RequireStrongAuth({ maxAgeSeconds: null })
  acrOnly(): void {}
}

@RequireStrongAuth()
@Controller()
class StrictController {
  @Get('a')
  a(): void {}
}

function run(
  handler: () => void,
  session: Partial<StoredSession> | undefined,
  klass: new () => unknown = SampleController,
  options: StrongAuthSettings = settings,
) {
  const guard = new StrongAuthGuard(new Reflector(), options);
  const request: RequestLike = {
    method: 'GET',
    headers: {},
    ...(session ? { session: { ...baseSession, ...session } as StoredSession } : {}),
  };
  const response = { setHeader: vi.fn() };
  const context = {
    switchToHttp: () => ({ getRequest: () => request, getResponse: () => response }),
    getHandler: () => handler,
    getClass: () => klass,
  } as unknown as ExecutionContext;
  const outcome = (() => {
    try {
      return guard.canActivate(context);
    } catch (error) {
      return error;
    }
  })();
  return { outcome, response };
}

const proto = SampleController.prototype;

describe('acrSatisfies', () => {
  it('igualdad y orden de niveles; desconocido solo por igualdad', () => {
    expect(acrSatisfies(ACR2, ACR2)).toBe(true);
    expect(acrSatisfies(ACR3, ACR2)).toBe(true);
    expect(acrSatisfies(ACR1, ACR2)).toBe(false);
    expect(acrSatisfies(undefined, ACR2)).toBe(false);
    expect(acrSatisfies('custom-strong', ACR2)).toBe(false);
    expect(acrSatisfies('custom', 'custom')).toBe(true);
    expect(acrSatisfies(ACR3, 'custom')).toBe(false);
  });
});

describe('strongAuthSettingsFromEnv', () => {
  it('defaults: acr:2, niveles de guardian, 900 s y 30 s de tolerancia', () => {
    expect(strongAuthSettingsFromEnv({})).toEqual(settings);
  });
  it('lee STEP_UP_* y acepta none para la antigüedad', () => {
    expect(
      strongAuthSettingsFromEnv({
        STEP_UP_ACR: 'mfa',
        STEP_UP_ACR_LEVELS: 'pwd, mfa ,hwk',
        STEP_UP_MAX_AGE_SECONDS: 'none',
        STEP_UP_CLOCK_SKEW_SECONDS: '5',
      }),
    ).toEqual({
      defaultAcr: 'mfa',
      acrLevels: ['pwd', 'mfa', 'hwk'],
      defaultMaxAgeSeconds: null,
      clockSkewSeconds: 5,
    });
    expect(strongAuthSettingsFromEnv({ STEP_UP_MAX_AGE_SECONDS: '60' }).defaultMaxAgeSeconds).toBe(
      60,
    );
  });
  it('valores inválidos frenan el arranque', () => {
    for (const env of [
      { STEP_UP_ACR: 'a"b' },
      { STEP_UP_ACR: 'a b' },
      { STEP_UP_ACR_LEVELS: 'ok,ba\\d' },
      { STEP_UP_MAX_AGE_SECONDS: '-1' },
      { STEP_UP_MAX_AGE_SECONDS: 'abc' },
      { STEP_UP_CLOCK_SKEW_SECONDS: '1.5' },
    ]) {
      expect(() => strongAuthSettingsFromEnv(env)).toThrow();
    }
  });
});

describe('@RequireStrongAuth', () => {
  it('guarda las opciones y agrega StrongAuthGuard a la ruta', () => {
    expect(Reflect.getMetadata(STRONG_AUTH_KEY, proto.exportAll)).toEqual({
      acr: ACR3,
      maxAgeSeconds: 60,
    });
    expect(Reflect.getMetadata(GUARDS_METADATA, proto.roles)).toEqual([StrongAuthGuard]);
    expect(Reflect.getMetadata(GUARDS_METADATA, proto.open)).toBeUndefined();
  });
  it('rechaza opciones inválidas al declarar', () => {
    expect(() => RequireStrongAuth({ acr: 'con espacio' })).toThrow();
    expect(() => RequireStrongAuth({ maxAgeSeconds: -5 })).toThrow();
  });
});

describe('StrongAuthGuard', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW * 1000);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('ruta sin decorador: pasa igual que antes (incluso sin acr ni sesión)', () => {
    expect(run(proto.open, undefined).outcome).toBe(true);
    expect(run(proto.open, {}).outcome).toBe(true);
  });
  it('sin sesión cargada: 401 de sesión, no de step-up', () => {
    const { outcome } = run(proto.roles, undefined);
    expect(outcome).toBeInstanceOf(UnauthorizedException);
    expect(outcome).not.toBeInstanceOf(StepUpRequiredException);
  });
  it('acr suficiente y auth_time reciente: pasa (también con acr mayor)', () => {
    expect(run(proto.roles, { acr: ACR2, authTime: NOW - 100 }).outcome).toBe(true);
    expect(run(proto.roles, { acr: ACR3, authTime: NOW - 899 }).outcome).toBe(true);
    // Tolerancia de reloj.
    expect(run(proto.roles, { acr: ACR2, authTime: NOW - 920 }).outcome).toBe(true);
  });
  it('acr menor: 401 step_up_required con WWW-Authenticate RFC 9470', () => {
    const { outcome, response } = run(proto.roles, { acr: ACR1, authTime: NOW });
    expect(outcome).toBeInstanceOf(StepUpRequiredException);
    const exception = outcome as StepUpRequiredException;
    expect(exception.getStatus()).toBe(401);
    expect(exception.getResponse()).toMatchObject({
      error: 'step_up_required',
      acr: ACR2,
      maxAge: 900,
    });
    expect(response.setHeader).toHaveBeenCalledWith(
      'WWW-Authenticate',
      expect.stringContaining('Bearer error="insufficient_user_authentication"'),
    );
    expect(response.setHeader.mock.calls[0]?.[1]).toContain(`acr_values="${ACR2}"`);
    expect(response.setHeader.mock.calls[0]?.[1]).toContain('max_age="900"');
  });
  it('sin acr en la sesión (IdP que no lo informa): step-up', () => {
    expect(run(proto.roles, { authTime: NOW }).outcome).toBeInstanceOf(StepUpRequiredException);
  });
  it('autenticación vieja, sin auth_time o con auth_time en el futuro: step-up', () => {
    for (const authTime of [NOW - 1000, undefined, NOW + 120]) {
      const { outcome } = run(proto.roles, { acr: ACR3, ...(authTime ? { authTime } : {}) });
      expect(outcome).toBeInstanceOf(StepUpRequiredException);
    }
  });
  it('opciones de la ruta mandan sobre los defaults', () => {
    expect(run(proto.exportAll, { acr: ACR2, authTime: NOW }).outcome).toBeInstanceOf(
      StepUpRequiredException,
    );
    const old = run(proto.exportAll, { acr: ACR3, authTime: NOW - 200 }).outcome;
    expect((old as StepUpRequiredException).challenge).toEqual({ acr: ACR3, maxAge: 60 });
    expect(run(proto.exportAll, { acr: ACR3, authTime: NOW - 10 }).outcome).toBe(true);
  });
  it('maxAgeSeconds null: solo exige acr y el desafío va sin maxAge', () => {
    expect(run(proto.acrOnly, { acr: ACR2 }).outcome).toBe(true);
    const { outcome, response } = run(proto.acrOnly, { acr: ACR1 });
    expect((outcome as StepUpRequiredException).challenge).toEqual({ acr: ACR2 });
    expect(response.setHeader.mock.calls[0]?.[1]).not.toContain('max_age');
  });
  it('en el controller aplica a todos sus handlers', () => {
    const handler = StrictController.prototype.a;
    expect(run(handler, { acr: ACR1, authTime: NOW }, StrictController).outcome).toBeInstanceOf(
      StepUpRequiredException,
    );
    expect(run(handler, { acr: ACR2, authTime: NOW }, StrictController).outcome).toBe(true);
  });
  it('sin STRONG_AUTH_OPTIONS lee el entorno', () => {
    vi.stubEnv('STEP_UP_ACR', ACR3);
    try {
      const guard = new StrongAuthGuard(new Reflector());
      const context = {
        switchToHttp: () => ({
          getRequest: () => ({
            method: 'GET',
            headers: {},
            session: { ...baseSession, acr: ACR2, authTime: NOW },
          }),
          getResponse: () => ({ header: vi.fn() }),
        }),
        getHandler: () => proto.roles,
        getClass: () => SampleController,
      } as unknown as ExecutionContext;
      expect(() => guard.canActivate(context)).toThrow(StepUpRequiredException);
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe('ProblemDetailsFilter + step-up', () => {
  it('problem+json con error/acr/maxAge y la cabecera WWW-Authenticate', () => {
    const adapter = { setHeader: vi.fn(), reply: vi.fn() };
    const filter = new ProblemDetailsFilter({ httpAdapter: adapter } as unknown as HttpAdapterHost);
    const response = {};
    const host = {
      switchToHttp: () => ({
        getRequest: () => ({ method: 'PUT', url: '/api/admin/v1/roles/1', headers: {} }),
        getResponse: () => response,
      }),
    } as unknown as ArgumentsHost;
    const challenge = { acr: ACR2, maxAge: 300 };
    filter.catch(new StepUpRequiredException(challenge), host);
    expect(adapter.setHeader).toHaveBeenCalledWith(
      response,
      'WWW-Authenticate',
      stepUpWwwAuthenticate(challenge),
    );
    const [, body, status] = adapter.reply.mock.calls[0] ?? [];
    expect(status).toBe(401);
    expect(body).toMatchObject({ status: 401, error: 'step_up_required', acr: ACR2, maxAge: 300 });
    expect(isStepUpRequired(body)).toBe(true);
  });
});
