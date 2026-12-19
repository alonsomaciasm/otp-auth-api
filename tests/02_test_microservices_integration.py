"""
Pruebas de integración entre otp-auth-api y los microservicios auxiliares
(ip-score-api, password-tester-api, email-tester-api).
Requiere que los servicios estén activos (local o Docker Compose).
"""

import pytest
import httpx
from app.core.config import settings


@pytest.mark.asyncio
async def test_ip_score_api_connectivity():
    headers = {"X-API-Key": settings.IP_SCORE_API_KEY} if settings.IP_SCORE_API_KEY else {}
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.get(f"{settings.IP_SCORE_API_URL}/api/v1/health/readiness", headers=headers)
        assert resp.status_code in (200, 503)


@pytest.mark.asyncio
async def test_password_tester_api_connectivity():
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.get(f"{settings.PASSWORD_TESTER_API_URL}/health")
        assert resp.status_code < 500


@pytest.mark.asyncio
async def test_email_tester_api_connectivity():
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.get(f"{settings.EMAIL_TESTER_API_URL}/health")
        assert resp.status_code < 500
