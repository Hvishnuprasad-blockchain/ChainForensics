"""Additive public API for structured evidence verification."""

from dataclasses import asdict
from uuid import uuid4

from fastapi import APIRouter, FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from cf_v2.anchor_queue import RetryableAnchorError
from cf_v2.canonical import MAX_BYTES
from cf_v2.flags import Flags
from cf_v2.ledger_client import reader_from_environment
from cf_v2.hash_provider import HashProvider
from cf_v2.verification import EvidenceVerifier
from cf_v2.verification_request import VerificationService


def router_for(service: VerificationService) -> APIRouter:
    router = APIRouter()

    @router.post("/v2/verify")
    async def verify(request: Request) -> JSONResponse:
        headers = {"X-Correlation-ID": uuid4().hex, "Cache-Control": "no-store"}
        try:
            raw = bytearray()
            async for block in request.stream():
                if len(raw) + len(block) > MAX_BYTES:
                    return JSONResponse({"valid": False, "reason": "request_too_large"}, status_code=413, headers=headers)
                raw.extend(block)
            result, reference = await run_in_threadpool(service.verify, bytes(raw))
        except ValueError:
            return JSONResponse({"valid": False, "reason": "malformed_request"}, status_code=422, headers=headers)
        except RetryableAnchorError:
            return JSONResponse({"valid": False, "reason": "ledger_unavailable"}, status_code=503, headers=headers)
        return JSONResponse(asdict(result) | {"reference": reference}, headers=headers)

    return router


def configured_app(flags: Flags) -> FastAPI:
    from chainforensics.api.main import app

    provider = HashProvider.from_flags(flags)
    reader, batch_provider = reader_from_environment(provider)
    app.include_router(router_for(VerificationService(
        EvidenceVerifier(provider), EvidenceVerifier(batch_provider), reader,
    )))
    return app
