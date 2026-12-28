"""Launch the v2 entry point with validated configuration."""

from cf_v2.flags import load_flags


def main() -> None:
    try:
        load_flags()
    except ValueError as exc:
        raise SystemExit(str(exc)) from None

    import uvicorn

    uvicorn.run("chainforensics.api.main:app", host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
