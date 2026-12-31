# @konnectere/konnectere-bff-kit

Kit NestJS para los BFF de Konnectere: sesión (Redis o JWE), guards de sesión, CSRF y permisos, límite de tasa por
ruta, `X-Request-Id`, `application/problem+json`, auditoría y proxy declarativo hacia un core.

La referencia completa está en [`docs/guide/referencia-paquetes.md`](../../docs/guide/referencia-paquetes.md).

## Migración a 2.0.0

### `PermissionsGuard` deniega por defecto (BREAKING CHANGE)

Hasta 1.x, una ruta sin `@RequirePermissions(...)` detrás de `PermissionsGuard` pasaba con cualquier sesión. Desde
2.0.0 responde **403** y emite `PERMISSION_DENIED` con `reason: undeclared`. Cada ruta tiene que declarar cómo se
autoriza:

| Caso                                    | Decorador                                           |
| --------------------------------------- | --------------------------------------------------- |
| Requiere permisos                       | `@RequirePermissions('crm:contacts.read')`          |
| Basta cualquier sesión (ej. `GET /me`)  | `@AllowAnySession()` (nuevo)                        |
| Sin sesión (health, callbacks públicos) | `@Public()`                                         |
| M2M con `X-Api-Key`                     | `@ServiceToService()` (normalmente con `@Public()`) |

Pasos:

1. Subir la dependencia a `^2.0.0`.
2. Buscar los handlers que quedan detrás de `PermissionsGuard` (global con `APP_GUARD` o con `@UseGuards`) sin
   ninguno de los decoradores de la tabla. Un test e2e que recorra las rutas con una sesión sin permisos los muestra
   como 403 nuevos.
3. Anotar cada uno. `@AllowAnySession()` también se puede poner en el controlador.

Las rutas del proxy (`ProxyModule`) no cambian: ya exigían `permission` o `authenticatedOnly: true`.

### Novedades sin ruptura

- `@RateLimit({ max, windowMs, key })` + `RateLimitGuard`: límite de tasa por ruta (login, refresh, export, import)
  además del general. Registrá `RateLimitGuard` como `APP_GUARD` antes de `SessionGuard`. Para compartir el cupo
  entre réplicas, proveé `RATE_LIMIT_STORE` con `new RedisRateLimitStore(redis)`.
- Sesión `jwt` con Redis (`REDIS_URL` además de `SESSION_JWT_KEYS`): `destroy()` (logout) y `rotate()` guardan el
  `jti` de la sesión en una denylist hasta su vencimiento y `get()` la consulta en todos los BFF. Sin Redis el
  comportamiento es el de antes (sin revocación del lado servidor). Si un BFF `jwt` ya tenía `REDIS_URL` para otra cosa,
  ahora también abre la conexión de sesión: todos los BFF deben compartir el mismo Redis y `keyPrefix`.
- Proxy: `response` por ruta (`{ json, maxBytes, schema }`) valida la respuesta 2xx del upstream (content-type JSON,
  tope de tamaño y esquema zod o compatible con `safeParse`). Si falla, el cliente recibe 502 sin el cuerpo del
  upstream y queda `PROXY_UPSTREAM_ERROR` con el motivo.

## Reautenticación reforzada (step-up)

Algunas operaciones son delicadas aunque el usuario ya tenga sesión: cambiar roles o permisos, exportar datos,
revocar sesiones de otros. Para esas, la sesión normal no alcanza: el BFF le pide al usuario que **vuelva a
demostrar quién es**, con un factor más fuerte (por ejemplo, contraseña más segundo factor) o simplemente de nuevo si
su último login fue hace mucho. Eso es el step-up (RFC 9470).

Es **opcional y por ruta**: una ruta sin `@RequireStrongAuth()` se comporta exactamente igual que antes.

```ts
import { RequirePermissions, RequireStrongAuth } from '@konnectere/bff-kit';

@Put(':id/permissions')
@RequirePermissions('admin:roles.write')
@RequireStrongAuth({ maxAgeSeconds: 300 }) // acr por defecto (STEP_UP_ACR) y login de hace 5 minutos como máximo
replacePermissions() {}

@Get('export')
@RequirePermissions('crm:contacts.export')
@RequireStrongAuth({ acr: 'urn:guardian:acr:3', maxAgeSeconds: null }) // solo nivel, sin importar la antigüedad
exportContacts() {}
```

`StrongAuthGuard` (lo agrega el decorador) compara `session.acr` y `session.authTime` con lo pedido. Necesita la
sesión ya cargada: `SessionGuard` global (`APP_GUARD`) o en el controlador. Si no alcanza responde:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="...", acr_values="urn:guardian:acr:2", max_age="300"
Content-Type: application/problem+json

{ "status": 401, "title": "No autenticado", "error": "step_up_required", "acr": "urn:guardian:acr:2", "maxAge": 300, ... }
```

El front lo reconoce con `isStepUpRequired(body)` o `problemError.stepUp` de contracts, lleva al usuario a
`stepUpUrl(challenge, { returnTo })` (`GET /api/auth/v1/step-up` del auth-bff) y, al volver, reintenta. Con
`createFetchHttpClient({ onStepUpRequired })` el reintento es automático si el handler devuelve `true`.

| Variable                     | Por defecto                                                | Uso                                                           |
| ---------------------------- | ---------------------------------------------------------- | ------------------------------------------------------------- |
| `STEP_UP_ACR`                | `urn:guardian:acr:2`                                       | `acr` exigido cuando la ruta no indica uno.                   |
| `STEP_UP_ACR_LEVELS`         | `urn:guardian:acr:1,urn:guardian:acr:2,urn:guardian:acr:3` | Niveles de menor a mayor: un `acr` más alto también cumple.   |
| `STEP_UP_MAX_AGE_SECONDS`    | `900`                                                      | Antigüedad máxima del login por defecto; `none` la desactiva. |
| `STEP_UP_CLOCK_SKEW_SECONDS` | `30`                                                       | Tolerancia de reloj con el IdP.                               |

Un `acr` que no está en `STEP_UP_ACR_LEVELS` solo cumple por igualdad exacta. Los valores inválidos frenan el
arranque. Para fijar la configuración sin entorno, proveé `STRONG_AUTH_OPTIONS`. Las mismas variables las lee el
auth-bff para validar lo que devuelve el IdP. Guía completa: [`docs/guide/step-up.md`](../../docs/guide/step-up.md).
