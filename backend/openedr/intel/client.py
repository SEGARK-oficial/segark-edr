"""HTTP calls to the intel service (contract K7). Every call carries the license as a bearer and never
logs it; ``IntelHttpError`` keeps only the status and the intel's error code."""

import base64
import json
from dataclasses import dataclass
from typing import Any

import httpx

from openedr.settings import Settings


class IntelHttpError(Exception):
    def __init__(self, status: int | None, code: str) -> None:
        super().__init__(f"{status} {code}")
        self.status = status
        self.code = code

    @property
    def retryable(self) -> bool:
        # Network failures, rate limits and server errors are retried; a 4xx is the batch's fault.
        return self.status is None or self.status in (408, 429) or self.status >= 500


@dataclass
class IntelClient:
    base_url: str
    license_token: str
    timeout_s: float = 20.0
    transport: httpx.BaseTransport | None = None  # tests

    @classmethod
    def from_settings(cls, s: Settings) -> "IntelClient":
        assert s.intel_url and s.intel_license_token
        return cls(s.intel_url, s.intel_license_token.get_secret_value(), s.intel_http_timeout_s)

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout_s,
            headers={"Authorization": f"Bearer {self.license_token}", "User-Agent": "openedr-intel-exporter/1"},
            transport=self.transport,
            follow_redirects=False,
        )

    @staticmethod
    def _check(resp: httpx.Response) -> dict[str, Any]:
        if resp.status_code >= 400:
            try:
                code = str(resp.json().get("error") or "error")[:64]
            except ValueError:
                code = "error"
            raise IntelHttpError(resp.status_code, code)
        try:
            body = resp.json()
        except ValueError as exc:
            raise IntelHttpError(resp.status_code, "invalid_response") from exc
        if not isinstance(body, dict):
            raise IntelHttpError(resp.status_code, "invalid_response")
        return body

    def _call(self, method: str, url: str, **kw: Any) -> dict[str, Any]:
        try:
            with self._client() as c:
                return self._check(c.request(method, url, **kw))
        except httpx.HTTPError as exc:
            raise IntelHttpError(None, type(exc).__name__) from exc

    def send_metadata(self, env: dict[str, str]) -> dict[str, Any]:
        return self._call("POST", "/v1/intel/batch", json=env)

    def send_sample(self, env: dict[str, str], data: bytes) -> dict[str, Any]:
        header = base64.urlsafe_b64encode(json.dumps(env, separators=(",", ":")).encode()).decode().rstrip("=")
        return self._call(
            "POST",
            "/v1/intel/batch",
            content=data,
            headers={"Content-Type": "application/octet-stream", "X-Intel-Envelope": header},
        )

    def reputation(self, tenant: str, sha256: str) -> dict[str, Any]:
        return self._call("GET", f"/v1/intel/reputation/{sha256}", headers={"X-Intel-Tenant": tenant})

    def delete_tenant(self, tenant: str) -> dict[str, Any]:
        return self._call("DELETE", "/v1/intel/tenant", headers={"X-Intel-Tenant": tenant})
