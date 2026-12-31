"""HTTP client for communicating with the FastAPI backend."""
from __future__ import annotations

import os
from typing import Any

import requests

def get_runtime_config(key: str, default: str = "") -> str:
    """Read config from Streamlit secrets (if present) first, then environment variables."""
    try:
        import streamlit as st

        if key in st.secrets:
            val = st.secrets[key]
            return str(val).strip()
    except Exception:
        pass
    return (os.getenv(key, default) or "").strip()


DEFAULT_API_BASE = (os.getenv("API_BASE_URL") or "http://127.0.0.1:8000").rstrip("/")


class BackendError(RuntimeError):
    """Raised when the FastAPI backend returns an error or is unreachable."""

    def __init__(self, message: str, status_code: int | None = None, detail: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.detail = detail


class APIClient:
    def __init__(
        self,
        base_url: str = DEFAULT_API_BASE,
        timeout: float = 45.0,
        api_token: str = "",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.api_token = (api_token or "").strip()

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = f"{self.base_url}{path}"
        timeout = kwargs.pop("timeout", self.timeout)
        headers = dict(kwargs.pop("headers", None) or {})
        if self.api_token and "authorization" not in {k.lower() for k in headers}:
            headers["Authorization"] = f"Bearer {self.api_token}"
        try:
            resp = requests.request(method, url, timeout=timeout, headers=headers, **kwargs)
        except requests.RequestException as exc:
            raise BackendError(
                f"Cannot reach backend at {self.base_url}. Ensure FastAPI is running. Details: {exc}"
            ) from exc

        if resp.status_code >= 400:
            try:
                payload = resp.json()
                detail = payload.get("detail", payload)
            except ValueError:
                detail = resp.text
            msg = detail.get("message", str(detail)) if isinstance(detail, dict) else str(detail)
            raise BackendError(msg, status_code=resp.status_code, detail=detail)

        content_type = resp.headers.get("content-type", "")
        if "application/json" in content_type:
            return resp.json()
        return resp.content

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/api/health", timeout=5.0)

    def get_dashboard_metrics(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._request("GET", "/api/dashboard/metrics", params=params or {})

    # Projects
    def list_projects(self, include_demo: bool = True) -> list[dict[str, Any]]:
        return self._request("GET", "/api/projects", params={"include_demo": include_demo})

    def create_project(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/projects", json=payload)

    def update_project(self, project_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("PUT", f"/api/projects/{project_id}", json=payload)

    def delete_project(self, project_id: int) -> dict[str, Any]:
        return self._request("DELETE", f"/api/projects/{project_id}")

    # Test cases
    def list_test_cases(self, project_id: int) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/projects/{project_id}/test-cases")

    def create_test_case(self, project_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/projects/{project_id}/test-cases", json=payload)

    def delete_test_case(self, project_id: int, case_id: int) -> dict[str, Any]:
        return self._request("DELETE", f"/api/projects/{project_id}/test-cases/{case_id}")

    # Contracts
    def list_project_contracts(self, project_id: int, include_raw: bool = False) -> list[dict[str, Any]]:
        return self._request(
            "GET", f"/api/projects/{project_id}/contracts", params={"include_raw": include_raw}
        )

    def validate_contract(self, raw_content: str, raw_format: str = "auto") -> dict[str, Any]:
        return self._request(
            "POST", "/api/contracts/validate", json={"raw_content": raw_content, "raw_format": raw_format}
        )

    def upload_contract(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/contracts", json=payload)

    def get_contract(self, contract_id: int, include_raw: bool = True) -> dict[str, Any]:
        return self._request("GET", f"/api/contracts/{contract_id}", params={"include_raw": include_raw})

    def delete_contract(self, contract_id: int) -> dict[str, Any]:
        return self._request("DELETE", f"/api/contracts/{contract_id}")

    def compare_contracts(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/contracts/compare", json=payload)

    # Audits
    def validate_url(self, url: str, allow_http: bool = True) -> dict[str, Any]:
        return self._request(
            "GET", "/api/security/validate-url", params={"url": url, "allow_http": allow_http}
        )

    def preview_cases(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/audits/preview-cases", json=payload)

    def run_contract_free_audit(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/audits/contract-free", json=payload, timeout=90.0)

    def run_contract_based_audit(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/audits/contract-based", json=payload, timeout=90.0)

    def list_audits(self, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        return self._request("GET", "/api/audits", params=params or {})

    def get_audit(self, audit_id: int) -> dict[str, Any]:
        return self._request("GET", f"/api/audits/{audit_id}")

    def delete_audit(self, audit_id: int) -> dict[str, Any]:
        return self._request("DELETE", f"/api/audits/{audit_id}")

    def rerun_audit(self, audit_id: int, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._request("POST", f"/api/audits/{audit_id}/rerun", json=payload or {}, timeout=90.0)

    def compare_audits(self, run_a_id: int, run_b_id: int) -> dict[str, Any]:
        return self._request(
            "GET", "/api/audits/compare", params={"run_a_id": run_a_id, "run_b_id": run_b_id}
        )

    # Reports
    def download_report(self, audit_id: int, fmt: str) -> bytes:
        res = self._request("GET", f"/api/reports/{audit_id}/{fmt}", timeout=60.0)
        if isinstance(res, bytes):
            return res
        import json
        return json.dumps(res, indent=2).encode("utf-8")

    # Settings
    def get_settings(self) -> dict[str, Any]:
        return self._request("GET", "/api/settings")

    def update_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("PUT", "/api/settings", json=payload)

    # Defect Simulation Lab
    def get_lab_catalog(self) -> dict[str, Any]:
        return self._request("GET", "/api/lab/catalog")

    def get_lab_contract(self, filename: str) -> dict[str, Any]:
        return self._request("GET", f"/api/lab/contracts/{filename}")

    def run_lab(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/lab/run", json=payload, timeout=90.0)
