"""Launch the v2 entry point with validated configuration."""

from cf_v2.flags import Switch, load_flags


def main() -> None:
    try:
        flags = load_flags()
    except ValueError as exc:
        raise SystemExit(str(exc)) from None

    import uvicorn

    if flags.verify == Switch.ON:
        from cf_v2.verify_api import configured_app

        app = configured_app(flags)
        uvicorn.run(app, host="127.0.0.1", port=8000)
    else:
        uvicorn.run("chainforensics.api.main:app", host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
