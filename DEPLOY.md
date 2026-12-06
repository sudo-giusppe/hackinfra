# Docker, Postgres y despliegue

## Qué corre dónde

```
Frontend (Vercel) --/api/v1--> Backend (Railway) --> Postgres (Railway)
                                     ^
                                     | HTTP saliente /internal/v1
                               Runner = este repo (Linux x86_64 con KVM)
```

- **Postgres** vive en Railway. Lo usa el backend, no el runner: el job nunca lleva
  credenciales de Postgres (ver `message2.txt`, sección 1).
- **Runner** (`hackinfra serve`) arranca microVMs Firecracker. Necesita `/dev/kvm`, así que
  **no puede correr en Railway** ni en Docker Desktop de macOS. Corre en una máquina Linux
  x86_64 con KVM (laptop, servidor o VM con virtualización anidada).
- **Backend** todavía no está en este repo. Cuando exista, es el que se despliega en Railway
  junto a Postgres y el que aplica `migrations/`.

## Archivos

| Archivo | Uso |
|---|---|
| `Dockerfile` | Imagen del runner, multi-stage: compila `hackinfra`, baja Firecracker 1.18 + kernel 6.1.188 y arma el rootfs con los scripts del repo; la imagen final es `debian:bookworm-slim` con `iproute2`, `nftables`, `e2fsprogs`, `util-linux`. Plataforma `linux/amd64`. |
| `docker/migrate.Dockerfile` | `sqlx-cli` 0.8 + `migrations/`. Ejecuta `sqlx migrate run` contra `DATABASE_URL`. |
| `docker-compose.yml` | `postgres` (16), `migrate` (one-shot) y `runner` (perfil `runner`, opcional). |
| `.env.example` | Variables con valores de ejemplo. Copiar a `.env` (ignorado por git). |

## Local

```bash
cp .env.example .env                         # opcional
docker compose up -d postgres
docker compose run --rm migrate              # aplica el esquema (35 tablas); idempotente
psql postgres://hackinfra:change-me@localhost:5432/hackinfra -c '\dt'
```

Si ya tienes un Postgres en el puerto 5432, usa `POSTGRES_PORT=55432` (en `.env` o en la línea
de comando) y ajusta `DATABASE_URL`.

Runner, solo en Linux x86_64 con `/dev/kvm` y `/dev/net/tun`:

```bash
docker compose --profile runner up -d --build runner
curl http://127.0.0.1:8080/v1/healthz
```

El contenedor es `privileged`: el servidor crea network namespaces, veth, reglas nftables y hace
`pivot_root` para el jail. Fuera de Docker los scripts lo resuelven con `unshare -Urn`; dentro del
contenedor no se usa porque aislaría también la red de la API. Evidencia y directorio de trabajo
quedan en el volumen `runner-data` (`/var/lib/hackinfra`), que el reaper reconcilia al reiniciar.

## Railway

1. **Postgres**: en el proyecto, *New → Database → PostgreSQL*. Railway define `DATABASE_URL`
   (red privada, `postgres.railway.internal:5432`) y, solo si activas *Public Networking*,
   `DATABASE_PUBLIC_URL` (TCP proxy `*.proxy.rlwy.net`).
2. **Esquema desde tu máquina** (mientras no exista el backend). Copia `DATABASE_PUBLIC_URL`
   desde la pestaña *Variables* del servicio Postgres y corre:

   ```bash
   docker build -f docker/migrate.Dockerfile -t hackinfra-migrate .
   docker run --rm -e DATABASE_URL='<DATABASE_PUBLIC_URL>' hackinfra-migrate
   ```

   Puedes desactivar el acceso público después.
3. **Backend** (cuando exista), en sus variables: `DATABASE_URL=${{Postgres.DATABASE_URL}}`.
   Para migrar en cada deploy, dos opciones equivalentes (misma tabla `_sqlx_migrations`):
   - *Pre-deploy command*: `sqlx migrate run` (corre en un contenedor aparte con las variables
     del servicio; si falla, el deploy se detiene y sigue la versión anterior).
   - Embebidas en el binario con `sqlx::migrate!("./migrations").run(&pool)` al arrancar.
4. Si activas PgBouncer, migra con `DATABASE_UNPOOLED_URL`: las migraciones mantienen una
   transacción durante toda la ejecución.
5. El runner no se despliega en Railway (no hay KVM). Se conecta al backend por HTTPS saliente.

Referencias: [PostgreSQL en Railway](https://docs.railway.com/databases/postgresql),
[pre-deploy y migraciones](https://docs.railway.com/guides/nextjs),
[PgBouncer](https://docs.railway.com/databases/postgresql-pgbouncer).
