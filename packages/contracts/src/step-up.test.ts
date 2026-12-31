import { describe, expect, it, vi } from 'vitest';
import { createFetchHttpClient } from './http.js';
import { ProblemError } from './problem.js';
import {
  DEFAULT_STEP_UP_PATH,
  isStepUpRequired,
  STEP_UP_REQUIRED,
  stepUpChallengeOf,
  stepUpUrl,
} from './step-up.js';

const problem = {
  type: 'about:blank',
  title: 'No autenticado',
  status: 401,
  error: STEP_UP_REQUIRED,
  acr: 'urn:guardian:acr:2',
  maxAge: 300,
};

const json = (body: unknown, status: number) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/problem+json' },
  });

describe('isStepUpRequired', () => {
  it('reconoce el cuerpo estándar, con y sin maxAge', () => {
    expect(isStepUpRequired(problem)).toBe(true);
    expect(isStepUpRequired({ ...problem, maxAge: undefined })).toBe(true);
  });
  it('rechaza otros 401, otros status y valores mal formados', () => {
    for (const body of [
      null,
      'x',
      { ...problem, error: 'other' },
      { ...problem, status: 403 },
      { ...problem, acr: '' },
      { ...problem, acr: 2 },
      { ...problem, maxAge: -1 },
      { ...problem, maxAge: 1.5 },
      { ...problem, maxAge: '300' },
    ]) {
      expect(isStepUpRequired(body)).toBe(false);
    }
  });
  it('stepUpChallengeOf devuelve solo acr y maxAge', () => {
    expect(stepUpChallengeOf(problem as never)).toEqual({ acr: 'urn:guardian:acr:2', maxAge: 300 });
    expect(stepUpChallengeOf({ ...problem, maxAge: undefined } as never)).toEqual({
      acr: 'urn:guardian:acr:2',
    });
  });
});

describe('stepUpUrl', () => {
  it('arma la URL por defecto con acr, maxAge y returnTo codificados', () => {
    const url = stepUpUrl({ acr: 'urn:guardian:acr:2', maxAge: 300 }, { returnTo: '/admin?x=1' });
    expect(url.startsWith(`${DEFAULT_STEP_UP_PATH}?`)).toBe(true);
    const params = new URL(url, 'http://h').searchParams;
    expect(params.get('acr')).toBe('urn:guardian:acr:2');
    expect(params.get('maxAge')).toBe('300');
    expect(params.get('returnTo')).toBe('/admin?x=1');
  });
  it('respeta una ruta propia y omite lo ausente', () => {
    expect(stepUpUrl({ acr: 'mfa' }, { path: '/auth/step-up' })).toBe('/auth/step-up?acr=mfa');
  });
});

describe('ProblemError.stepUp', () => {
  it('expone el desafío solo para step_up_required', () => {
    expect(new ProblemError(problem).stepUp).toEqual({ acr: 'urn:guardian:acr:2', maxAge: 300 });
    expect(new ProblemError({ title: 'x', status: 401 }).stepUp).toBeNull();
  });
});

describe('createFetchHttpClient + onStepUpRequired', () => {
  it('sin handler lanza ProblemError con stepUp', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(json(problem, 401));
    const client = createFetchHttpClient({ moduleId: 'admin', fetch: fetchMock });
    const error = await client.post('/roles', {}).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ProblemError);
    expect((error as ProblemError).stepUp).toEqual({ acr: 'urn:guardian:acr:2', maxAge: 300 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
  it('handler true: reintenta una vez y devuelve la respuesta', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(json(problem, 401))
      .mockResolvedValueOnce(new Response(JSON.stringify({ ok: true }), { status: 200 }));
    const onStepUpRequired = vi.fn().mockResolvedValue(true);
    const client = createFetchHttpClient({
      moduleId: 'admin',
      fetch: fetchMock,
      getCsrfToken: () => 'c',
      onStepUpRequired,
    });
    await expect(client.post('/roles', { a: 1 })).resolves.toEqual({ ok: true });
    expect(onStepUpRequired).toHaveBeenCalledWith({ acr: 'urn:guardian:acr:2', maxAge: 300 });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[1]?.[1]?.body).toBe(JSON.stringify({ a: 1 }));
  });
  it('handler true pero el reintento vuelve a pedir step-up: lanza, sin bucle', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async () => json(problem, 401));
    const onStepUpRequired = vi.fn().mockReturnValue(true);
    const client = createFetchHttpClient({ moduleId: 'admin', fetch: fetchMock, onStepUpRequired });
    await expect(client.get('/x')).rejects.toBeInstanceOf(ProblemError);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(onStepUpRequired).toHaveBeenCalledTimes(1);
  });
  it('handler false: lanza sin reintentar; otros errores no llaman al handler', async () => {
    const onStepUpRequired = vi.fn().mockReturnValue(false);
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(json(problem, 401));
    const client = createFetchHttpClient({ moduleId: 'admin', fetch: fetchMock, onStepUpRequired });
    await expect(client.get('/x')).rejects.toBeInstanceOf(ProblemError);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    onStepUpRequired.mockClear();
    const plain = vi.fn<typeof fetch>().mockResolvedValue(json({ title: 'x', status: 401 }, 401));
    const other = createFetchHttpClient({ moduleId: 'admin', fetch: plain, onStepUpRequired });
    await expect(other.get('/x')).rejects.toBeInstanceOf(ProblemError);
    expect(onStepUpRequired).not.toHaveBeenCalled();
  });
});
