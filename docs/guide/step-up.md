# Reautenticación reforzada (step-up)

Fuentes: `packages/bff-kit/src/strong-auth.ts`, `packages/contracts/src/step-up.ts`, `packages/contracts/src/http.ts` y,
en `konnectere-auth-bff`, `src/auth/step-up.ts` y `src/auth/auth.controller.ts`.

## En pocas palabras

Tener sesión abierta alcanza para casi todo, pero no para todo. Si alguien deja la computadora desbloqueada, o roba la
cookie de sesión, no debería poder cambiar los permisos de otros usuarios ni exportar toda la base de clientes.

Para esas pocas operaciones, el BFF pide **una prueba más**: que el usuario vuelva a autenticarse ahora, y con un
método fuerte (por ejemplo, contraseña más un código del celular). Es como el banco que te deja ver el saldo con tu
sesión, pero te pide el token de nuevo para transferir.

- El nivel de la autenticación lo informa el IdP en el claim `acr` del id_token (por ejemplo `urn:guardian:acr:2` =
  contraseña más segundo factor).
- Cuándo fue la autenticación lo informa `auth_time` (epoch en segundos).
- El auth-bff guarda los dos en la sesión (`session.acr`, `session.authTime`) en cada login y en cada step-up.
- Un BFF marca la ruta sensible con `@RequireStrongAuth()`. Si la sesión no alcanza, responde `401` con
  `step_up_required`; el front manda al usuario a reautenticarse y vuelve a intentar.

Es opcional: una ruta sin el decorador se comporta igual que antes y una sesión sin `acr` sigue sirviendo para todo lo
demás.

## Flujo

```mermaid
sequenceDiagram
  participant U as Usuario (navegador)
  participant B as BFF de dominio
  participant A as auth-bff
  participant I as IdP (guardian u otro OIDC)
  U->>B: PUT /api/admin/v1/roles/7/permissions
  B-->>U: 401 step_up_required (acr, maxAge) + WWW-Authenticate
  U->>A: GET /api/auth/v1/step-up?acr=...&maxAge=300&returnTo=/admin/roles/7
  A->>A: valida sesión, acr permitido y returnTo (allowlist)
  A-->>U: 302 al authorize con acr_values y max_age
  U->>I: login de nuevo (con segundo factor si hace falta)
  I-->>U: 302 al callback con code
  U->>A: GET /api/auth/v1/callback/guardian?code=...
  A->>I: canje del code (PKCE)
  A->>A: id_token: mismo usuario, acr >= pedido, auth_time reciente
  A-->>U: 302 a returnTo con sesión nueva (acr y authTime actualizados)
  U->>B: reintenta el PUT
  B-->>U: 200
```

## Lado BFF: `@RequireStrongAuth`

```ts
import { RequirePermissions, RequireStrongAuth } from '@konnectere/bff-kit';

@Put(':id/permissions')
@RequirePermissions('admin:roles.write')
@RequireStrongAuth({ maxAgeSeconds: 300 })
replacePermissions() {}
```

| Opción          | Por defecto               | Significado                                                                    |
| --------------- | ------------------------- | ------------------------------------------------------------------------------ |
| `acr`           | `STEP_UP_ACR`             | Nivel mínimo. Uno más alto en `STEP_UP_ACR_LEVELS` también cumple.             |
| `maxAgeSeconds` | `STEP_UP_MAX_AGE_SECONDS` | Antigüedad máxima desde `auth_time`. `null`: solo importa el nivel, no cuándo. |

Reglas del guard (`StrongAuthGuard`):

1. Sin `@RequireStrongAuth` en la ruta ni en el controlador: pasa.
2. Sin sesión cargada: `401` de sesión (no de step-up). El guard corre después de los guards del controlador y de los
   globales, así que alcanza con `SessionGuard` global o con `@UseGuards(SessionGuard, ...)` en la clase.
3. `session.acr` no alcanza el pedido, falta, o `auth_time` es más viejo que `maxAgeSeconds` (o está en el futuro más
   allá de la tolerancia): `401` con el cuerpo y la cabecera de abajo.

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="A different authentication level or a more recent authentication is required", acr_values="urn:guardian:acr:2", max_age="300"
Content-Type: application/problem+json

{
  "type": "about:blank",
  "title": "No autenticado",
  "status": 401,
  "detail": "Se requiere reautenticación reforzada",
  "error": "step_up_required",
  "acr": "urn:guardian:acr:2",
  "maxAge": 300,
  "requestId": "..."
}
```

`ProblemDetailsFilter` agrega `error`, `acr` y `maxAge` como miembros de extensión (RFC 9457) y la cabecera. Sin el
filtro, el guard igual pone la cabecera y el cuerpo por defecto de Nest trae los mismos campos.

### Ejemplos en operaciones sensibles

admin-bff, cambio de permisos de un rol y asignación de roles a un usuario:

```ts
@Put(':id/permissions')
@RequirePermissions('admin:roles.write')
@RequireStrongAuth({ maxAgeSeconds: 300 })
async replacePermissions(@Param('id') id: string, @Body() body: unknown) {}

@Put(':id/roles/:roleId')
@RequirePermissions('admin:users.write')
@RequireStrongAuth()
async assignRole(@Param('id') id: string, @Param('roleId') roleId: string) {}
```

crm-bff, exportación masiva (MFA alcanza aunque el login sea de hace un rato):

```ts
@Get('export')
@RequirePermissions('crm:contacts.read')
@RequireStrongAuth({ maxAgeSeconds: null })
async exportContacts() {}
```

Para adoptarlo en un BFF: subir `@konnectere/bff-kit` a la versión que trae `RequireStrongAuth`, anotar las rutas y
cubrirlas con un e2e que pruebe una sesión con `acr` bajo (401 `step_up_required`) y otra con `acr` suficiente.

## Lado front: detectar y reintentar

contracts trae el contrato de la respuesta y helpers para el front:

| Export                                        | Uso                                                                    |
| --------------------------------------------- | ---------------------------------------------------------------------- |
| `StepUpRequiredProblem`, `StepUpChallenge`    | Tipos del cuerpo `401` y del desafío (`{ acr, maxAge? }`).             |
| `isStepUpRequired(body)`                      | Reconoce el cuerpo.                                                    |
| `problemError.stepUp`                         | Desafío o `null` en un `ProblemError` del cliente HTTP.                |
| `stepUpUrl(challenge, { returnTo, path })`    | URL del auth-bff (`/api/auth/v1/step-up` por defecto).                 |
| `createFetchHttpClient({ onStepUpRequired })` | Llama al handler ante el `401`; si devuelve `true`, reintenta una vez. |

Flujo por redirección (el más simple; la operación se repite al volver):

```ts
const http = createFetchHttpClient({
  moduleId: 'admin',
  onStepUpRequired: (challenge) => {
    window.location.assign(stepUpUrl(challenge, { returnTo: window.location.pathname }));
    return false; // la página se va; no hay reintento
  },
});
```

Con un popup o un diálogo propio, el handler espera a que termine y devuelve `true` para que el cliente reintente. El
reintento es uno solo: si vuelve a pedir step-up, se lanza el `ProblemError`.

## Lado auth-bff: `GET /api/auth/v1/step-up`

Parámetros: `acr` (opcional, por defecto `STEP_UP_ACR`), `maxAge` (segundos, opcional, por defecto
`STEP_UP_MAX_AGE_SECONDS`) y `returnTo`.

1. Exige sesión (`401` si no hay) y que sea de un proveedor OIDC (`400` con una sesión local: no hay IdP al que
   pedirle más).
2. `acr` tiene que estar en `STEP_UP_ACR_LEVELS` (o ser `STEP_UP_ACR`) y `maxAge` un entero entre 0 y 86400 (`400`
   si no).
3. `returnTo` pasa por la misma allowlist que el login (`ALLOWED_RETURN_ORIGINS` o rutas relativas): no hay open
   redirect.
4. Redirige al authorize del IdP con PKCE, `acr_values=<acr>` y, si hay antigüedad pedida, `max_age=<maxAge>` (con
   `max_age` el IdP vuelve a pedir credenciales si su propia sesión es más vieja; sin él, alcanza con que la sesión del
   IdP ya tenga ese nivel). Lo pedido viaja sellado en la cookie de estado del login, junto con el usuario de la
   sesión.
5. En el callback, además de lo de siempre, valida que el `sub` sea el **mismo usuario**, que el `acr` del id_token
   alcance el pedido y, si se pidió antigüedad, que `auth_time` exista y sea reciente. Si algo falla responde `401` y
   la sesión anterior queda intacta. Si todo está bien, rota la sesión (id nuevo, anti fijación) con `acr` y
   `authTime` actualizados.

Un IdP que devuelve un `acr` menor que el pedido (por ejemplo, porque el usuario no tiene segundo factor enrolado) no
eleva la sesión: el callback responde `401` y el BFF va a seguir pidiendo step-up.

## guardian ya lo soporta

guardian (el IdP de referencia de konnectere) publica `acr_values_supported` en su discovery y entiende `acr_values` y
`max_age` en `/authorize`:

| `acr`                | Significado                                      |
| -------------------- | ------------------------------------------------ |
| `urn:guardian:acr:1` | Un factor (contraseña).                          |
| `urn:guardian:acr:2` | Contraseña más segundo factor (OTP o SMS).       |
| `urn:guardian:acr:3` | Contraseña más WebAuthn (resistente a phishing). |

Si la sesión SSO del usuario no alcanza el nivel pedido, guardian abre su propio step-up (pide el segundo factor) y
emite el id_token con el `acr`, `amr` y `auth_time` reales. Desde 1.12.1 el token-exchange conserva esos claims. Por
eso los valores por defecto de `STEP_UP_ACR` y `STEP_UP_ACR_LEVELS` son los de guardian. Con otro IdP (Keycloak,
Auth0, Entra ID) se configuran sus valores de `acr` en las mismas variables.

## Variables

Se configuran igual en auth-bff y en cada BFF que use `@RequireStrongAuth`.

| Variable                     | Por defecto                                                | Uso                                                       |
| ---------------------------- | ---------------------------------------------------------- | --------------------------------------------------------- |
| `STEP_UP_ACR`                | `urn:guardian:acr:2`                                       | `acr` exigido cuando la ruta (o el pedido) no indica uno. |
| `STEP_UP_ACR_LEVELS`         | `urn:guardian:acr:1,urn:guardian:acr:2,urn:guardian:acr:3` | Niveles de menor a mayor.                                 |
| `STEP_UP_MAX_AGE_SECONDS`    | `900`                                                      | Antigüedad máxima por defecto; `none` la desactiva.       |
| `STEP_UP_CLOCK_SKEW_SECONDS` | `30`                                                       | Tolerancia de reloj con el IdP.                           |

## Limitaciones conocidas

- Las sesiones del proveedor local (usuario y contraseña del auth-bff) no tienen `acr`: una ruta con
  `@RequireStrongAuth` siempre les responde `401 step_up_required` y el step-up les devuelve `400`. Usarlo solo donde
  el login es OIDC.
- El `refresh` de tokens no cambia `acr` ni `authTime` (refrescar no es volver a autenticarse).
- Un `acr` fuera de `STEP_UP_ACR_LEVELS` solo cumple por igualdad exacta; si el IdP usa otros nombres, hay que
  listarlos en orden.
