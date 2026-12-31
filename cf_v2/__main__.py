"""Launch the v2 entry point with validated configuration."""

from cf_v2.flags import MonitorMode, Switch, load_flags


def main() -> None:
    try:
        flags = load_flags()
    except ValueError as exc:
        raise SystemExit(str(exc)) from None

    if flags.gateway != MonitorMode.OFF:
        from cf_v2.gateway.launch import run

        try:
            run(flags)
        except (ValueError, OSError, KeyError):
            raise SystemExit("Invalid gateway configuration or unavailable startup resource") from None
        return

    if Switch.ON in (flags.live_monitor, flags.rpc_monitor, flags.alerts):
        raise SystemExit("V5 monitoring requires the protected V4 gateway launcher")
    if flags.wallet_watch == Switch.ON:
        raise SystemExit("V6 wallet monitoring requires the protected V4 gateway launcher")
    if Switch.ON in (flags.correlation, flags.health):
        raise SystemExit("V7 monitoring requires the protected V4 gateway launcher")
    if flags.threat_score == Switch.ON:
        raise SystemExit("V8 threat scoring requires the protected V4 gateway launcher")
    if flags.multicheck_verify == Switch.ON:
        raise SystemExit("V8 recovery status requires the protected V4 gateway launcher")

    import uvicorn

    if flags.verify == Switch.ON:
        from cf_v2.verify_api import configured_app

        app = configured_app(flags)
        uvicorn.run(app, host="127.0.0.1", port=8000)
    else:
        uvicorn.run("chainforensics.api.main:app", host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
