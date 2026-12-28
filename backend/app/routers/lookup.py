from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Body, HTTPException
from fastapi.responses import Response

from ..dependencies import CredentialsDep, IndicatorDep, ServiceDep
from ..models import BehaviourReport, ClassificationResult, RelationsReport, Report
from ..services.export import reports_to_csv

router = APIRouter(prefix="/api", tags=["lookup"])


@router.get("/classify", response_model=ClassificationResult)
def classify_indicator(ioc: IndicatorDep) -> ClassificationResult:
    """Report how the service interprets a candidate indicator, without querying any provider."""
    return ClassificationResult(
        raw_input=ioc.raw, indicator=ioc.value, ioc_type=ioc.type, family=ioc.family
    )


@router.get("/lookup", response_model=Report)
async def lookup_indicator(
    ioc: IndicatorDep, service: ServiceDep, credentials: CredentialsDep
) -> Report:
    """Return the threat intelligence report for an indicator."""
    return await service.lookup(ioc, credentials)


@router.get("/behaviour", response_model=BehaviourReport)
async def lookup_behaviour(
    ioc: IndicatorDep, service: ServiceDep, credentials: CredentialsDep
) -> BehaviourReport:
    """Return sandbox behaviour and ATT&CK coverage for a file indicator."""
    if ioc.family != "file":
        raise HTTPException(
            status_code=400,
            detail=f"Sandbox behaviour is only available for file hashes, not {ioc.type.value}.",
        )
    return await service.behaviour(ioc, credentials)


@router.get("/relations", response_model=RelationsReport)
async def lookup_relations(
    ioc: IndicatorDep, service: ServiceDep, credentials: CredentialsDep
) -> RelationsReport:
    """Return indicators connected to the one supplied."""
    return await service.relations(ioc, credentials)


@router.post("/export.csv", response_class=Response)
def export_reports(reports: Annotated[list[Report], Body(min_length=1, max_length=50)]) -> Response:
    """Return the supplied reports as a CSV attachment, one row per indicator."""
    return Response(
        content=reports_to_csv(reports),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="ioc-hunter-export.csv"'},
    )
