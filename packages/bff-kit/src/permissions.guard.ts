import {
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  Optional,
  SetMetadata,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  hasPermission,
  type Permission,
  type PermissionMode,
} from '@konnectere/konnectere-contracts';
import { type AuditEventSink } from './audit/audit-events.js';
import { actorOf, type AuditRequest } from './audit/data-audit.interceptor.js';
import { maskIp, summarizeUserAgent } from './audit/sanitize.js';
import { AUDIT_EVENT_SINK } from './audit/types.js';
import { headerValue } from './cookies.js';
import { SERVICE_TO_SERVICE_KEY } from './service-to-service.js';
import { IS_PUBLIC } from './session.guard.js';
import type { RequestLike } from './types.js';

export const PERMISSIONS_KEY = 'konnectere:permissions';
export const ALLOW_ANY_SESSION_KEY = 'konnectere:allow-any-session';

export interface PermissionsRequirement {
  permissions: readonly Permission[];
  mode: PermissionMode;
}

export interface RequirePermissionsOptions {
  mode: PermissionMode;
}

function isOptions(
  value: Permission | RequirePermissionsOptions,
): value is RequirePermissionsOptions {
  return typeof value === 'object';
}

/**
 * `@RequirePermissions('crm:contacts.read')` o
 * `@RequirePermissions('crm:contacts.read', 'crm:contacts.write', { mode: 'all' })`.
 * Por defecto `any`. `platform:admin` siempre satisface.
 */
export function RequirePermissions(
  ...args: Array<Permission | RequirePermissionsOptions>
): MethodDecorator & ClassDecorator {
  const last = args[args.length - 1];
  const options = last !== undefined && isOptions(last) ? last : undefined;
  const permissions = args.filter((arg): arg is Permission => typeof arg === 'string');
  const requirement: PermissionsRequirement = { permissions, mode: options?.mode ?? 'any' };
  return SetMetadata(PERMISSIONS_KEY, requirement);
}

/**
 * `@AllowAnySession()`: apertura explícita, cualquier sesión válida basta (ej. `GET /me`). Sin este decorador, sin
 * `@RequirePermissions(...)`, sin `@Public()` y sin `@ServiceToService()`, `PermissionsGuard` responde 403.
 */
export function AllowAnySession(): MethodDecorator & ClassDecorator {
  return SetMetadata(ALLOW_ANY_SESSION_KEY, true);
}

/**
 * Deny-by-default. Debe ejecutarse después de `SessionGuard`. Orden de decisión:
 * 1. `@Public()` o `@ServiceToService()` (autenticación M2M propia): pasa.
 * 2. `@RequirePermissions(...)`: exige sesión y los permisos (403 si faltan).
 * 3. `@AllowAnySession()`: exige sesión.
 * 4. Nada declarado: 403 (`PERMISSION_DENIED` con `reason: undeclared`). Antes de 2.0.0 bastaba la sesión.
 */
@Injectable()
export class PermissionsGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    @Optional() @Inject(AUDIT_EVENT_SINK) private readonly auditSink?: AuditEventSink,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    const targets = [context.getHandler(), context.getClass()];
    if (this.flag(IS_PUBLIC, targets) || this.flag(SERVICE_TO_SERVICE_KEY, targets)) return true;
    const requirement = this.reflector.getAllAndOverride<PermissionsRequirement | undefined>(
      PERMISSIONS_KEY,
      targets,
    );
    const request = context.switchToHttp().getRequest<RequestLike>();
    if (!requirement) {
      if (this.flag(ALLOW_ANY_SESSION_KEY, targets)) {
        if (!request.session) throw new UnauthorizedException('Sesión requerida');
        return true;
      }
      this.emitDenied(request, { permissions: [], mode: 'any' }, 'undeclared');
      throw new ForbiddenException('Ruta sin permisos declarados');
    }
    const session = request.session;
    if (!session) throw new UnauthorizedException('Sesión requerida');
    if (!hasPermission(session.permissions, requirement.permissions, requirement.mode)) {
      this.emitDenied(request, requirement, 'missing-permission');
      throw new ForbiddenException('Permisos insuficientes');
    }
    return true;
  }

  private flag(key: string, targets: Parameters<Reflector['getAllAndOverride']>[1]): boolean {
    return this.reflector.getAllAndOverride<boolean | undefined>(key, targets) === true;
  }

  /** Evento `PERMISSION_DENIED` (best-effort: un fallo del sink nunca cambia la respuesta 403). */
  private emitDenied(
    request: RequestLike,
    requirement: PermissionsRequirement,
    reason: 'missing-permission' | 'undeclared',
  ): void {
    const sink = this.auditSink;
    if (!sink) return;
    try {
      const path = (request.url ?? '').split('?')[0] ?? '';
      const pending = sink.emit({
        code: 'PERMISSION_DENIED',
        outcome: 'denied',
        actor: actorOf(request as AuditRequest) || 'anonymous',
        resource: `${request.method} ${path}`.slice(0, 200),
        module: requirement.permissions[0]?.split(':')[0],
        traceId: request.traceId ?? request.requestId,
        ip: maskIp((request as AuditRequest).ip),
        userAgent: summarizeUserAgent(headerValue(request.headers['user-agent'])),
        detail: {
          resource: `${request.method} ${path}`.slice(0, 200),
          required: requirement.permissions.join(','),
          mode: requirement.mode,
          reason,
        },
      });
      // El outbox inserta en la base: sin transacción propia, un fallo no debe llegar al llamador.
      void Promise.resolve(pending).catch(() => undefined);
    } catch {
      // La auditoría no puede romper el control de acceso.
    }
  }
}
