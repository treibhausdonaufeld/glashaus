"""Command line: ``glashaus`` (serve), ``glashaus genkey``, ``glashaus verify export.json``,
``glashaus daily`` (run the daily jobs once: expiry, automatic levy, checkpoint)."""

import logging
import sys

from glashaus.config import get_settings


def serve() -> None:
    from nicegui import app, ui

    from glashaus import api, auth, service_api
    from glashaus.bootstrap import bootstrap
    from glashaus.keys import load_master_key

    settings = get_settings()
    problems = []
    if not settings.storage_secret:
        problems.append("GLASHAUS_STORAGE_SECRET is not set.")
    try:
        load_master_key(settings.master_key)
    except Exception as exc:  # noqa: BLE001 - report every configuration problem at once
        problems.append(str(exc))
    if not settings.oidc_enabled and not settings.dev_login:
        problems.append("Set GLASHAUS_OIDC_ISSUER and GLASHAUS_OIDC_CLIENT_ID (Authentik).")
    if problems:
        for problem in problems:
            print(f"Configuration error: {problem}", file=sys.stderr)
        print("Generate keys with: glashaus genkey", file=sys.stderr)
        sys.exit(2)
    if settings.dev_login:
        logging.warning(
            "GLASHAUS_DEV_LOGIN is on: anyone can log in as anyone. Never in production."
        )

    bootstrap(settings)
    app.include_router(auth.router)
    app.include_router(api.router)
    app.include_router(service_api.router)

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict:
        return {"ok": True}

    from pathlib import Path

    import glashaus.ui.house_pages  # noqa: F401 - registers the pages
    import glashaus.ui.pages  # noqa: F401

    app.add_static_files("/static", Path(__file__).parent / "static")

    if settings.jobs_enabled:
        import asyncio

        from glashaus.jobs import scheduler

        @app.on_startup
        def start_jobs() -> None:
            app.state.glashaus_jobs = asyncio.get_running_loop().create_task(scheduler(settings))

    app.docs_url, app.redoc_url, app.openapi_url = "/api/docs", "/api/redoc", "/api/openapi.json"

    ui.run(
        host=settings.host,
        port=settings.port,
        title="Glashaus",
        favicon="🌱",
        language="de",
        storage_secret=settings.storage_secret,
        session_middleware_kwargs={
            "https_only": settings.base_url.startswith("https://"),
            "same_site": "lax",
        },
        fastapi_docs={"title": "Glashaus API", "version": "1"},
        reload=False,
        show=False,
        show_welcome_message=False,
    )


def main() -> None:
    args = sys.argv[1:]
    if args[:1] == ["genkey"]:
        from glashaus.keys import generate_master_key

        print(f"GLASHAUS_MASTER_KEY={generate_master_key()}")
        print(f"GLASHAUS_STORAGE_SECRET={generate_master_key()}")
        return
    if args[:1] == ["verify"]:
        from glashaus.verify import main as verify_main

        sys.exit(verify_main(args[1:]))
    if args[:1] == ["daily"]:
        from glashaus.bootstrap import bootstrap
        from glashaus.jobs import run_daily

        settings = get_settings()
        bootstrap(settings)
        print(run_daily(settings))
        return
    if args and args[0] not in {"serve"}:
        print(__doc__)
        sys.exit(1)
    serve()


if __name__ in {"__main__", "__mp_main__"}:
    main()
