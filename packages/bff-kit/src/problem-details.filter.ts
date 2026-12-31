import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpException,
  Logger,
} from '@nestjs/common';
import { HttpAdapterHost } from '@nestjs/core';
import { type ProblemDetails, STEP_UP_REQUIRED } from '@konnectere/konnectere-contracts';
import { PROBLEM_JSON, titleFor } from './problem.js';
import { StepUpRequiredException } from './strong-auth.js';
import type { RequestLike } from './types.js';

/** Convierte cualquier excepción a `application/problem+json` (RFC 9457) sin filtrar detalles internos. */
@Catch()
export class ProblemDetailsFilter implements ExceptionFilter {
  private readonly logger = new Logger(ProblemDetailsFilter.name);

  constructor(private readonly adapterHost: HttpAdapterHost) {}

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const request = ctx.getRequest<RequestLike>();
    const response: unknown = ctx.getResponse();
    const { httpAdapter } = this.adapterHost;

    const problem = this.toProblem(exception, request);
    if (problem.status >= 500) {
      this.logger.error(
        `[${request.requestId ?? '-'}] ${exception instanceof Error ? (exception.stack ?? exception.message) : String(exception)}`,
      );
    }
    if (exception instanceof StepUpRequiredException) {
      httpAdapter.setHeader(response, 'WWW-Authenticate', exception.wwwAuthenticate);
    }
    httpAdapter.setHeader(response, 'Content-Type', PROBLEM_JSON);
    httpAdapter.reply(response, problem, problem.status);
  }

  toProblem(exception: unknown, request: RequestLike): ProblemDetails & { requestId?: string } {
    const base = { type: 'about:blank', instance: request.url } as const;
    const requestId = request.requestId;
    if (exception instanceof HttpException) {
      const status = exception.getStatus();
      const body = exception.getResponse();
      const message =
        typeof body === 'string'
          ? body
          : ((body as { message?: string | string[] }).message ?? exception.message);
      const errors =
        typeof body === 'object' && Array.isArray((body as { message?: unknown }).message);
      return {
        ...base,
        title: titleFor(status),
        status,
        detail: Array.isArray(message) ? message.join('; ') : message,
        ...(errors ? { errors: message } : {}),
        ...(exception instanceof StepUpRequiredException ? stepUpMembers(exception) : {}),
        ...(requestId ? { requestId } : {}),
      };
    }
    return {
      ...base,
      title: titleFor(500),
      status: 500,
      ...(requestId ? { requestId } : {}),
    };
  }
}

/** Miembros de extensión (RFC 9457 §3.2) del `401 step_up_required`, para que el front pueda reintentar. */
function stepUpMembers(exception: StepUpRequiredException): Record<string, unknown> {
  const { acr, maxAge } = exception.challenge;
  return { error: STEP_UP_REQUIRED, acr, ...(maxAge !== undefined ? { maxAge } : {}) };
}
