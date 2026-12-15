import asyncio
import fcntl
import json
import logging
import os
import platform
import shutil
import socket
import threading
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

import anyio
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool
from starlette.types import Message, Receive, Scope, Send

from app.application_api import application_router
from app.application_catalog import ApplicationCatalog
from app.application_runtime import ApplicationRuntime
from app.auth import (
    SESSION_SECONDS,
    AuthError,
    AuthService,
    AuthStore,
    LoginResponse,
    ManagedUser,
    ProtectedUserCreate,
    ProtectedUserDelete,
    ProtectedUserUpdate,
    PublicUser,
    SessionResponse,
    UserList,
    UserPreferences,
    normalize_username,
)
from app.backup_api import backup_router
from app.backups import BackupService
from app.compiler import FirewallError
from app.connections import ConnectionMonitor, ConnectionQuery, ConnectionSnapshot
from app.demo import demo_config
from app.diagnostics import (
    DIAGNOSTIC_WALL_SECONDS,
    DiagnosticEvent,
    DiagnosticRequest,
    DiagnosticStreamRequest,
    NetworkDiagnostics,
)
from app.fail2ban_container import ContainerFail2ban
from app.firewall import Conflict, DemoDriver, Driver, FirewallService, LinuxDriver
from app.models import Configuration, ConfirmRequest, LoginRequest, RevisionRequest, SaveRequest
from app.packet_capture import CaptureRequest, PacketCapture
from app.rule_protection import effective_fail2ban
from app.runtime import RouterRuntime, create_runtime
from app.security_api import ProtectedApply, reauthenticate, security_router
from app.security_services import SecurityServices
from app.storage import Store
from app.telemetry import TelemetryCollector, TelemetrySnapshot
from app.telemetry_history import HistoryResponse, TelemetryHistory
from app.third_party_license import require_installation_acceptance
from app.totp import CredentialProof, TotpEnrollment, TotpRecovery, TotpStatus
from app.updates import UpdateApply, UpdateError, UpdateJob, UpdateService, UpdateStatus
from app.version import VERSION
from app.web_assets import StaticTextCompression, WebAssets
from app.web_domain import PanelHostMiddleware
from app.wireguard import WireGuardError
from app.wireguard_api import wireguard_router
from app.wireguard_vault import WireGuardVault

# The previous stock updater verifies a staged release by importing this module.
# Reject its new native payload before cutover unless the administrator consented.
require_installation_acceptance(Path(__file__).resolve().parent.parent)

log = logging.getLogger(__name__)
STATIC = Path(__file__).parent / "static"
REQUEST_BODY_SECONDS = 30.0
DIAGNOSTIC_SEND_SECONDS = 5.0


class DiagnosticStreamResponse(StreamingResponse):
    """Close the diagnostic on disconnect, send failure and a stalled consumer."""

    def __init__(self, events: AsyncGenerator[str, None], *, continuous: bool = False) -> None:
        self.events = events
        self.continuous = continuous
        super().__init__(
            events,
            media_type="application/x-ndjson",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def bounded_send(message: Message) -> None:
            # An unbounded Ping still releases its process if a connected client
            # stops consuming. Each write has its own stall deadline.
            async with asyncio.timeout(DIAGNOSTIC_SEND_SECONDS):
                await send(message)

        try:
            if self.continuous:
                await super().__call__(scope, receive, bounded_send)
            else:
                async with asyncio.timeout(DIAGNOSTIC_WALL_SECONDS + 1):
                    await super().__call__(scope, receive, bounded_send)
        except TimeoutError:
            log.warning("Diagnostic stream exceeded its output stall or wall-clock limit")
        finally:
            # The generator may be suspended at a yield while ASGI send fails or
            # blocks; do not rely on garbage collection to terminate the process.
            with anyio.CancelScope(shield=True):
                await self.events.aclose()


def environment(name: str, legacy: str, default: str = "") -> str:
    return os.environ.get(name, os.environ.get(legacy, default))


@dataclass
class Settings:
    application_binary: Path | None = field(
        default_factory=lambda: (
            Path(os.environ["OMR_APPLICATION_BINARY"])
            if os.environ.get("OMR_APPLICATION_BINARY")
            else None
        )
    )
    application_catalog_key: Path = field(
        default_factory=lambda: Path(
            os.environ.get(
                "OMR_APPLICATION_CATALOG_KEY", "/etc/openmikrorout/catalog-public-key.pem"
            )
        )
    )
    updates_enabled: bool = field(
        default_factory=lambda: os.environ.get("OMR_UPDATES_ENABLED", "0") == "1"
    )
    update_config: Path = field(
        default_factory=lambda: Path(
            os.environ.get("OMR_UPDATE_CONFIG", "/etc/openmikrorout-update.json")
        )
    )
    monitor_enabled: bool = field(
        default_factory=lambda: os.environ.get("OMR_MONITOR_ENABLED", "1") == "1"
    )
    mode: str = field(default_factory=lambda: environment("OMR_MODE", "NAT_MODE", "demo"))
    data_dir: Path = field(
        default_factory=lambda: Path(environment("OMR_DATA_DIR", "NAT_DATA_DIR", "data"))
    )
    password: str = field(
        default_factory=lambda: environment("OMR_ADMIN_PASSWORD", "NAT_ADMIN_PASSWORD"), repr=False
    )
    auth_enabled: bool = field(
        default_factory=lambda: environment("OMR_AUTH_ENABLED", "NAT_AUTH_ENABLED") == "1"
    )
    admin_username: str = field(
        default_factory=lambda: environment("OMR_ADMIN_USERNAME", "NAT_ADMIN_USERNAME", "admin")
    )
    read_username: str = field(
        default_factory=lambda: environment("OMR_READ_USERNAME", "NAT_READ_USERNAME", "viewer")
    )
    read_password: str = field(
        default_factory=lambda: environment("OMR_READ_PASSWORD", "NAT_READ_PASSWORD"), repr=False
    )
    allowed_hosts: list[str] = field(
        default_factory=lambda: environment(
            "OMR_ALLOWED_HOSTS", "NAT_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1],testserver"
        ).split(",")
    )
    secure_cookie: bool = field(
        default_factory=lambda: environment("OMR_SECURE_COOKIE", "NAT_SECURE_COOKIE") == "1"
    )

    def __post_init__(self) -> None:
        if self.mode not in ("demo", "linux"):
            raise RuntimeError("OMR_MODE must be demo or linux")
        existing_accounts = AuthStore.has_users(self.data_dir / "auth.sqlite3")
        self.auth_enabled = self.mode == "linux" or self.auth_enabled or existing_accounts
        if (self.password and not 12 <= len(self.password) <= 512) or (
            self.auth_enabled and not existing_accounts and not self.password
        ):
            raise RuntimeError(
                "Set OMR_ADMIN_PASSWORD to at least 12 characters "
                "(maximum 512) for initial authentication"
            )
        if self.read_password and not 12 <= len(self.read_password) <= 512:
            raise RuntimeError("Set OMR_READ_PASSWORD to 12–512 characters")
        self.admin_username = normalize_username(self.admin_username)
        self.read_username = normalize_username(self.read_username)


def create_app(
    settings: Settings | None = None,
    driver: Driver | None = None,
    runtime: RouterRuntime | None = None,
) -> FastAPI:
    settings = settings or Settings()
    initial = demo_config() if settings.mode == "demo" else Configuration()
    store = Store(settings.data_dir / f"{settings.mode}.sqlite3", initial)
    injected_driver = driver is not None
    applied = Configuration.model_validate(store.read("applied"))
    wireguard_vault = WireGuardVault(
        settings.data_dir, demo=settings.mode == "demo" or injected_driver
    )
    driver = driver or (DemoDriver(applied) if settings.mode == "demo" else LinuxDriver())
    runtime = runtime or create_runtime(
        settings.data_dir, applied, settings.mode == "demo" or injected_driver, wireguard_vault
    )

    applications = ApplicationRuntime(
        settings.data_dir,
        ApplicationCatalog(settings.data_dir, settings.application_catalog_key),
        demo=settings.mode == "demo" or injected_driver,
        binary=settings.application_binary,
    )
    applications.config = applied.model_copy(deep=True)
    runtime.applications = applications

    def validate_private_references(config: Configuration) -> None:
        try:
            wireguard_vault.validate(config.network)
            applications.validate_config(config)
        except (ValueError, RuntimeError) as exc:
            raise Conflict(
                "Private key references or application policy are invalid: " + str(exc)[:300]
            ) from exc

    service = FirewallService(
        store, driver, runtime=runtime, config_validator=validate_private_references
    )
    telemetry = TelemetryCollector(settings.mode, settings.data_dir)
    telemetry_history = TelemetryHistory(telemetry, settings.data_dir)
    connections = ConnectionMonitor(
        settings.mode == "demo" or injected_driver, enabled=settings.monitor_enabled
    )
    updates = UpdateService(
        settings.mode == "linux" and settings.updates_enabled and not injected_driver,
        settings.update_config,
    )
    diagnostics = NetworkDiagnostics(settings.mode == "demo" or injected_driver)
    packet_capture = PacketCapture(settings.mode == "demo" or injected_driver)
    stop = threading.Event()
    auth = AuthService(
        settings.data_dir,
        settings.auth_enabled,
        settings.admin_username,
        settings.password,
        settings.read_username,
        settings.read_password,
    )
    backups = BackupService(service, auth, wireguard_vault)
    service.participant = backups
    security_services = SecurityServices(
        settings.data_dir, settings.mode == "demo" or injected_driver, service, updates
    )
    runtime.system_lists = security_services.lists
    runtime.fail2ban = security_services.fail2ban
    runtime.attempts = security_services.attempts
    companion = ContainerFail2ban(security_services.fail2ban)

    def watchdog() -> None:
        while not stop.wait(1):
            try:
                service.recover()
                with service.lock:
                    # Engine failure protection remains active during timed Apply
                    # confirmation and while an update is merely queued.
                    runtime.guard_application_health()
                    if not store.read("pending") and not updates.active():
                        runtime.maintain()
                backups.prune()
            except Exception:
                log.exception("Automatic router rollback failed; recovery remains pending")

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        # One process owns this database and the managed chains. Do not use multiple workers.
        with (settings.data_dir / f"{settings.mode}.lock").open("w") as lock_file:
            try:
                fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError(
                    "Another OpenMikroRout process already owns this data directory"
                ) from exc
            try:
                runtime.restore_guards(applied)
                companion.start(effective_fail2ban(applied))
                runtime.recover_security(applied)
                service.recover(startup=True)
                if settings.mode == "linux" and not injected_driver:
                    service.restore_confirmed()
            except (FirewallError, OSError) as exc:
                runtime.shutdown_applications()
                security_services.attempts.close()
                companion.stop()
                store.write({"runtime_error": str(exc)}, "startup_failed", str(exc))
                log.exception(
                    "Startup router recovery failed; administrator intervention may be needed"
                )
                raise RuntimeError(
                    "Router recovery failed; refusing to start without protection"
                ) from exc
            thread = threading.Thread(target=watchdog, daemon=True, name="router-rollback")
            thread.start()
            connections.start()
            telemetry_history.start()
            security_services.start()
            try:
                yield
            finally:
                stop.set()
                telemetry_history.stop()
                connections.stop()
                thread.join(timeout=20)
                try:
                    if store.read("pending"):
                        service.rollback("Service stopped before confirmation")
                finally:
                    runtime.shutdown_applications()
                    security_services.close()
                    companion.stop()

    app = FastAPI(
        title="OpenMikroRout",
        version=VERSION,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.service = service
    app.state.auth = auth
    app.state.connections = connections
    app.state.updates = updates
    app.state.telemetry_history = telemetry_history
    app.state.diagnostics = diagnostics
    app.state.packet_capture = packet_capture
    app.state.security_services = security_services
    app.state.application_runtime = applications
    app.add_middleware(
        PanelHostMiddleware, allowed_hosts=settings.allowed_hosts, domains=service.panel_domains
    )

    @app.middleware("http")
    async def security(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        api_request = request.url.path.startswith("/api/")
        denied: Response | None = None
        request.state.current_user = None
        if api_request and request.method not in ("GET", "HEAD"):
            origin = request.headers.get("origin")
            expected_origin = f"{request.url.scheme}://{request.headers.get('host', '')}"
            if (
                request.headers.get("x-nat-request") != "1"
                or (origin and origin != expected_origin)
                or request.headers.get("sec-fetch-site") == "cross-site"
            ):
                denied = JSONResponse({"detail": "Same-origin request required"}, status_code=403)

        if (
            api_request
            and not denied
            and request.url.path not in ("/api/health", "/api/login", "/api/logout")
        ):
            try:
                request.state.current_user = await run_in_threadpool(
                    auth.resolve, request.cookies.get("nat_session", "")
                )
            except AuthError as exc:
                denied = JSONResponse({"detail": str(exc)}, status_code=exc.status)
        if (
            api_request
            and not denied
            and auth.enabled
            and request.method not in ("GET", "HEAD")
            and request.url.path
            not in (
                "/api/login",
                "/api/logout",
                "/api/preview",
                "/api/me/totp/setup",
                "/api/me/totp/confirm",
                "/api/me/totp/disable",
                "/api/me/preferences",
            )
        ):
            user = request.state.current_user
            if user is None:
                denied = JSONResponse({"detail": "Sign in to manage the router"}, status_code=401)
            elif user.role != "full":
                denied = JSONResponse(
                    {"detail": "This account has read-only access"}, status_code=403
                )
        if (
            api_request
            and denied is None
            and request.method not in ("GET", "HEAD")
            and request.url.path != "/api/logout"
            and updates.active()
        ):
            denied = JSONResponse(
                {"detail": "Выполняется обновление сервиса. Дождитесь завершения."}, status_code=423
            )
        if api_request and denied is None and request.method not in ("GET", "HEAD"):
            total = 0
            chunks = []
            try:
                async with asyncio.timeout(REQUEST_BODY_SECONDS):
                    async for chunk in request.stream():
                        total += len(chunk)
                        limit = (
                            16 * 1024 * 1024
                            if request.url.path == "/api/configuration/inspect"
                            else 1_048_576
                        )
                        if total > limit:
                            denied = JSONResponse(
                                {"detail": "Request exceeds size limit"}, status_code=413
                            )
                            break
                        chunks.append(chunk)
            except TimeoutError:
                denied = JSONResponse({"detail": "Request body timed out"}, status_code=408)
            request._body = b"".join(chunks)
        if (
            api_request
            and denied is None
            and request.url.path not in ("/api/health", "/api/login", "/api/logout")
            and request.method not in ("GET", "HEAD")
        ):
            # Body streaming is an await boundary: the original token may have been
            # logged out, revoked, expired or demoted while the client supplied it.
            try:
                await run_in_threadpool(authenticated, request)
            except (AuthError, HTTPException) as exc:
                denied = JSONResponse(
                    {"detail": str(exc) if isinstance(exc, AuthError) else exc.detail},
                    status_code=exc.status if isinstance(exc, AuthError) else exc.status_code,
                )
        response = denied if denied is not None else await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        if api_request:
            response.headers["Cache-Control"] = "no-store"
        return response

    def authenticated(request: Request) -> PublicUser | None:
        user = auth.resolve(request.cookies.get("nat_session", ""))
        request.state.current_user = user
        if auth.enabled and user is None:
            raise HTTPException(401, "Sign in to manage the router")
        if (
            auth.enabled
            and user is not None
            and user.role != "full"
            and request.method not in ("GET", "HEAD")
            and request.url.path
            not in (
                "/api/preview",
                "/api/me/totp/setup",
                "/api/me/totp/confirm",
                "/api/me/totp/disable",
                "/api/me/preferences",
            )
        ):
            raise HTTPException(403, "This account has read-only access")
        return user

    def full_access(request: Request) -> PublicUser | None:
        user = authenticated(request)
        if auth.enabled and user is not None and user.role != "full":
            raise HTTPException(403, "Full access is required")
        return user

    app.include_router(application_router(service, applications, authenticated, full_access))
    app.include_router(wireguard_router(service, wireguard_vault, auth, full_access, authenticated))
    app.include_router(backup_router(service, backups, auth, full_access, authenticated))
    app.include_router(
        security_router(service, security_services, auth, full_access, authenticated)
    )

    @app.post("/api/tools/run", dependencies=[Depends(full_access)])
    def diagnostic(body: DiagnosticRequest, request: Request) -> dict[str, Any]:
        result = diagnostics.run(body)
        full_access(request)
        return result

    def live_diagnostic_response(
        iterator: AsyncGenerator[DiagnosticEvent | None, None],
        request: Request,
        *,
        continuous: bool,
    ) -> DiagnosticStreamResponse:
        async def events() -> AsyncGenerator[str, None]:
            try:
                async for event in iterator:
                    if await request.is_disconnected():
                        return
                    if updates.active():
                        raise WireGuardError(
                            "A service update is starting; the live tool was stopped"
                        )
                    # This is a live session, not the cached role from the initial
                    # request. Logout, disablement or demotion stops further output.
                    await run_in_threadpool(full_access, request)
                    if event is not None:
                        yield json.dumps(event, ensure_ascii=False) + "\n"
            except (AuthError, HTTPException, WireGuardError) as exc:
                message = str(exc.detail) if isinstance(exc, HTTPException) else str(exc)
                yield json.dumps({"type": "error", "message": message}, ensure_ascii=False) + "\n"
            finally:
                with anyio.CancelScope(shield=True):
                    await iterator.aclose()

        return DiagnosticStreamResponse(events(), continuous=continuous)

    @app.post("/api/tools/stream", dependencies=[Depends(full_access)])
    def diagnostic_stream(
        body: DiagnosticStreamRequest, request: Request
    ) -> DiagnosticStreamResponse:
        continuous = body.tool == "ping" and body.continuous is not False
        return live_diagnostic_response(
            diagnostics.stream(body, continuous=continuous), request, continuous=continuous
        )

    @app.get("/api/tools/capture/status", dependencies=[Depends(authenticated)])
    def capture_status() -> dict[str, Any]:
        return packet_capture.status()

    @app.post("/api/tools/capture/stream", dependencies=[Depends(full_access)])
    def capture_stream(body: CaptureRequest, request: Request) -> DiagnosticStreamResponse:
        return live_diagnostic_response(packet_capture.stream(body), request, continuous=True)

    @app.exception_handler(AuthError)
    async def auth_handler(_: Request, exc: AuthError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=exc.status)

    @app.exception_handler(UpdateError)
    async def update_handler(_: Request, exc: UpdateError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=exc.status)

    @app.exception_handler(Conflict)
    async def conflict_handler(_: Request, exc: Conflict) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(FirewallError)
    async def firewall_handler(_: Request, exc: FirewallError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=503)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Do not echo inputs (notably passwords) in errors.
        errors = [
            {"field": ".".join(str(v) for v in item["loc"][1:]), "message": item["msg"]}
            for item in exc.errors()
        ]
        return JSONResponse({"detail": errors}, status_code=422)

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        # The browser must follow a restart after its authenticated session expires.
        # Expose only release progress, never job IDs, errors or configuration.
        try:
            job = updates.job()
            update = {"version": job.version, "phase": job.phase} if job else None
        except UpdateError:
            update = {"version": "", "phase": "unavailable"}
        return {"status": "ok", "mode": settings.mode, "version": VERSION, "update": update}

    @app.get("/api/session")
    def session(request: Request) -> SessionResponse:
        return SessionResponse(auth_enabled=auth.enabled, user=request.state.current_user)

    def session_cookie(request: Request, response: Response, token: str | None) -> None:
        # Trust the ASGI scheme, never forwarded headers supplied directly by clients.
        # Logout expires the cookie with the same attributes used for login and rotation.
        response.set_cookie(
            "nat_session",
            token or "",
            httponly=True,
            samesite="strict",
            secure=settings.secure_cookie or request.url.scheme == "https",
            max_age=SESSION_SECONDS if token is not None else 0,
            expires=None if token is not None else 0,
            path="/api",
        )

    def account_actor(request: Request) -> PublicUser:
        user = authenticated(request)
        if user is None:
            raise HTTPException(409, "Enable authentication before managing account security")
        return user

    def client_address(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    @app.get("/api/updates", dependencies=[Depends(full_access)])
    def update_status() -> UpdateStatus:
        return updates.status()

    @app.post("/api/updates/check", dependencies=[Depends(full_access)])
    def update_check() -> UpdateStatus:
        return updates.check()

    @app.post("/api/updates/apply", status_code=202, dependencies=[Depends(full_access)])
    def update_apply(body: UpdateApply, request: Request) -> UpdateJob:
        actor = account_actor(request)
        auth.reauthenticate(
            actor,
            body,
            client_address(request),
            token=request.cookies.get("nat_session", ""),
            required_role="full",
        )
        with service.lock:
            current = service.state()
            if current["pending"] or current["dirty"] or current["runtime_error"]:
                raise Conflict(
                    "Apply or discard the router draft and resolve recovery errors before updating"
                )
            job = updates.queue(body.check_id)
            store.write({}, "update_requested", f"{actor.username}: {job.version}")
            return job

    @app.get("/api/me/totp")
    def totp_status(request: Request) -> TotpStatus:
        return auth.totp_status(account_actor(request))

    @app.get("/api/me/preferences")
    def user_preferences(request: Request) -> UserPreferences:
        return UserPreferences(language=account_actor(request).language)

    @app.put("/api/me/preferences")
    def save_user_preferences(body: UserPreferences, request: Request) -> UserPreferences:
        account_actor(request)
        return auth.set_preferences(request.cookies.get("nat_session", ""), body)

    @app.post("/api/me/totp/setup")
    def totp_setup(body: CredentialProof, request: Request) -> TotpEnrollment:
        return auth.totp_setup(
            account_actor(request),
            body,
            client_address(request),
            token=request.cookies.get("nat_session", ""),
        )

    @app.post("/api/me/totp/confirm")
    def totp_confirm(body: CredentialProof, request: Request, response: Response) -> TotpRecovery:
        actor = account_actor(request)
        result, token = auth.totp_confirm(
            actor,
            body,
            client_address(request),
            token=request.cookies.get("nat_session", ""),
        )
        session_cookie(request, response, token)
        store.write({}, "totp_enabled", actor.username)
        return result

    @app.post("/api/me/totp/disable")
    def totp_disable(body: CredentialProof, request: Request, response: Response) -> TotpStatus:
        actor = account_actor(request)
        token = auth.totp_disable(
            actor,
            body,
            client_address(request),
            token=request.cookies.get("nat_session", ""),
        )
        session_cookie(request, response, token)
        store.write({}, "totp_disabled", actor.username)
        return TotpStatus(enabled=False, recovery_codes_remaining=0)

    @app.post("/api/users/{user_id}/totp/reset", dependencies=[Depends(full_access)])
    def totp_reset(user_id: UUID, body: CredentialProof, request: Request) -> dict[str, bool]:
        actor = account_actor(request)
        auth.totp_reset(
            str(user_id),
            actor,
            body,
            client_address(request),
            token=request.cookies.get("nat_session", ""),
        )
        store.write({}, "totp_reset", f"{actor.username}: {user_id}")
        return {"ok": True}

    @app.post("/api/login")
    def login(body: LoginRequest, request: Request, response: Response) -> LoginResponse:
        client = request.client.host if request.client else "unknown"
        try:
            token, user = auth.login(body.username, body.password, client, body.code)
        except AuthError as exc:
            # Only confirmed invalid credentials count, never throttling, CSRF or server errors.
            if exc.status == 401 and str(exc) in (
                "Incorrect username or password",
                "Incorrect password or authenticator code",
            ):
                security_services.fail2ban.journal.failure(
                    security_services.fail2ban.settings,
                    client,
                    request.headers.get("x-forwarded-for", ""),
                )
            raise
        if token is not None:
            session_cookie(request, response, token)
        return LoginResponse(auth_enabled=auth.enabled, user=user)

    @app.post("/api/logout")
    def logout(request: Request, response: Response) -> dict[str, bool]:
        auth.logout(request.cookies.get("nat_session", ""))
        session_cookie(request, response, None)
        return {"ok": True}

    @app.get("/api/users", dependencies=[Depends(full_access)])
    def users() -> UserList:
        return UserList(users=auth.require_store().list_users())

    @app.post("/api/users", status_code=201, dependencies=[Depends(full_access)])
    def create_user(body: ProtectedUserCreate, request: Request) -> ManagedUser:
        return auth.create(
            body,
            proof=body.proof,
            token=request.cookies.get("nat_session", ""),
            client=client_address(request),
        )

    @app.put("/api/users/{user_id}", dependencies=[Depends(full_access)])
    def update_user(user_id: UUID, body: ProtectedUserUpdate, request: Request) -> ManagedUser:
        return auth.update(
            str(user_id),
            body,
            proof=body.proof,
            token=request.cookies.get("nat_session", ""),
            client=client_address(request),
        )

    @app.delete("/api/users/{user_id}", dependencies=[Depends(full_access)])
    def delete_user(user_id: UUID, body: ProtectedUserDelete, request: Request) -> dict[str, bool]:
        auth.delete(
            str(user_id),
            proof=body.proof,
            token=request.cookies.get("nat_session", ""),
            client=client_address(request),
        )
        return {"ok": True}

    @app.get("/api/state", dependencies=[Depends(authenticated)])
    def state(request: Request) -> dict[str, Any]:
        current = service.state()
        user = request.state.current_user
        if user is not None and user.role == "read" and current["pending"]:
            current["pending"].pop("token", None)
        return {
            **current,
            "mode": settings.mode,
            "hostname": socket.gethostname(),
            "platform": platform.system(),
            "confirm_seconds": service.confirm_seconds,
            "application": "OpenMikroRout",
            "version": VERSION,
            "auth_enabled": auth.enabled,
            "current_user": user,
        }

    @app.put("/api/config", dependencies=[Depends(authenticated)])
    def save(body: SaveRequest) -> dict[str, Any]:
        return service.save(body.config, body.revision)

    @app.post("/api/discard", dependencies=[Depends(authenticated)])
    def discard(body: RevisionRequest) -> dict[str, Any]:
        return service.discard(body.revision)

    @app.post("/api/preview", dependencies=[Depends(authenticated)])
    def preview(request: Request) -> dict[str, Any]:
        user = request.state.current_user
        return service.preview(
            allow_prepare=not auth.enabled or (user is not None and user.role == "full")
        )

    @app.post("/api/apply", dependencies=[Depends(authenticated)])
    def apply(body: ProtectedApply, request: Request) -> dict[str, Any]:
        with service.lock:
            service.check_revision(body.revision)
            if service.state()["security_dirty"]:
                reauthenticate(auth, request, body.proof)
            return service.apply(body.revision)

    @app.post("/api/confirm", dependencies=[Depends(authenticated)])
    def confirm(body: ConfirmRequest) -> dict[str, Any]:
        return service.confirm(body.token)

    @app.post("/api/rollback", dependencies=[Depends(authenticated)])
    def rollback() -> dict[str, Any]:
        return service.rollback()

    @app.get("/api/statistics", dependencies=[Depends(authenticated)])
    def statistics() -> dict[str, Any]:
        return {"counters": service.statistics(), "demo": settings.mode == "demo"}

    @app.get("/api/telemetry", dependencies=[Depends(authenticated)])
    def router_telemetry(fast: bool = False) -> TelemetrySnapshot:
        return telemetry.snapshot(fast=fast)

    @app.get("/api/telemetry/history", dependencies=[Depends(authenticated)])
    def router_telemetry_history(
        seconds: Annotated[int, Query(ge=60, le=3600)] = 60,
        after: Annotated[float | None, Query(ge=0, allow_inf_nan=False)] = None,
        interface: Annotated[str, Query(max_length=15, pattern=r"^[A-Za-z0-9_.:@-]*$")] = "",
    ) -> HistoryResponse:
        return telemetry_history.snapshot(seconds, after, interface)

    @app.get("/api/connections", dependencies=[Depends(authenticated)])
    def incoming_connections(query: Annotated[ConnectionQuery, Query()]) -> ConnectionSnapshot:
        return connections.snapshot(query)

    @app.get("/api/audit", dependencies=[Depends(authenticated)])
    def audit() -> list[dict[str, Any]]:
        return store.audit()

    @app.get("/api/network/status", dependencies=[Depends(authenticated)])
    def network_status() -> dict[str, Any]:
        return service.network_status()

    @app.get("/api/interfaces", dependencies=[Depends(authenticated)])
    def interfaces() -> dict[str, Any]:
        if settings.mode == "demo":
            status = service.network_status()
            active = Configuration.model_validate(store.read("applied")).network
            rows: list[dict[str, Any]] = [
                {"name": "eth0", "address": "203.0.113.10/24", "state": "UP", "role": "WAN"},
                {"name": "eth1", "address": "", "state": "UP", "role": "LAN"},
                {"name": "eth2", "address": "", "state": "UP", "role": "LAN"},
                {"name": "wg0", "address": "10.8.0.1/24", "state": "UP", "role": "VPN"},
            ]
            known = {item["name"] for item in rows}
            for item in status.get("links", []):
                if item["name"] not in known:
                    rows.append(
                        {
                            "name": item["name"],
                            "address": "",
                            "state": "UP" if item["up"] else "DOWN",
                            "role": item["kind"],
                        }
                    )
            for item in rows:
                item.setdefault(
                    "kind", item["role"] if item["role"] in ("bridge", "vlan", "dummy") else "ether"
                )
                item.setdefault("mtu", 1500)
                addresses = [
                    address["address"]
                    for address in status.get("addresses", [])
                    if address["interface"] == item["name"]
                ]
                if addresses:
                    item["address"] = ", ".join(addresses)
                item["master"] = next(
                    (bridge.name for bridge in active.bridges if item["name"] in bridge.members),
                    None,
                )
            return {
                "interfaces": rows,
                "forwarding": status.get("forwarding"),
                "demo": True,
            }
        ip = shutil.which("ip")
        if not ip:
            raise FirewallError("Install iproute2 to list host interfaces")
        rows = json.loads(LinuxDriver.run([ip, "-d", "-j", "address", "show"]))
        items = [
            {
                "name": row["ifname"],
                "state": row.get("operstate", "UNKNOWN"),
                "role": "",
                "master": row.get("master"),
                "kind": row.get("linkinfo", {}).get("info_kind", row.get("link_type", "ether")),
                "mtu": row.get("mtu", 1500),
                "address": ", ".join(
                    f"{addr['local']}/{addr['prefixlen']}"
                    for addr in row.get("addr_info", [])
                    if addr["family"] == "inet"
                ),
            }
            for row in rows
        ]
        forwarding = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1"
        return {"interfaces": items, "forwarding": forwarding, "demo": False}

    # Static files contain no account data. Compress this mount only; authenticated
    # API bodies (including key/2FA exports) deliberately keep their existing transport.
    app.mount(
        "/",
        StaticTextCompression(
            WebAssets(directory=STATIC, html=True), minimum_size=1024, compresslevel=6
        ),
        name="web",
    )
    return app
