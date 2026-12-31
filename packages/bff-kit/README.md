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
