"""
SplunkClient — thin wrapper around the Splunk REST API.

Supports:
  - Submitting search jobs (dispatch)
  - Polling until completion
  - Fetching result rows as plain dicts
  - Extending job TTL
  - Fetching field schemas from datamodels

Authentication supports both username/password and token-based (Bearer).
"""

from __future__ import annotations

import logging
import time
from typing import Any
from urllib.parse import urljoin
import urllib3

import requests
from requests.adapters import HTTPAdapter

logger = logging.getLogger(__name__)

# Suppress InsecureRequestWarning for self-signed Splunk certs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_DEFAULT_POLL_INTERVAL = 2.0   # seconds between status checks
_DEFAULT_POLL_TIMEOUT  = 300   # seconds before giving up


class SplunkClient:
    """
    Communicate with a Splunk instance via its REST API.

    Parameters
    ----------
    base_url:
        e.g. "https://splunk.corp.example.com:8089"
    username / password:
        Basic-auth credentials.  Mutually exclusive with *token*.
    token:
        Splunk HEC / management API token (Bearer auth).
    verify_ssl:
        Set to False to skip certificate verification (useful for dev).
    poll_interval / poll_timeout:
        Controls how frequently and for how long we poll job status.
    """

    def __init__(
        self,
        base_url: str,
        username: str | None = None,
        password: str | None = None,
        token: str | None = None,
        verify_ssl: bool = False,
        poll_interval: float = _DEFAULT_POLL_INTERVAL,
        poll_timeout: float = _DEFAULT_POLL_TIMEOUT,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._verify_ssl = verify_ssl
        self.poll_interval = poll_interval
        self.poll_timeout = poll_timeout

        self._session = requests.Session()
        adapter = HTTPAdapter(max_retries=3)
        self._session.mount("https://", adapter)
        self._session.mount("http://", adapter)

        if token:
            self._session.headers["Authorization"] = f"Bearer {token}"
        elif username and password:
            self._session.auth = (username, password)
        else:
            raise ValueError("Provide either (username, password) or token.")

        logger.debug("SplunkClient initialised (%s)", self.base_url)

    # ------------------------------------------------------------------
    # Core search API
    # ------------------------------------------------------------------

    def submit_search(
        self,
        spl: str,
        earliest: str = "-60m",
        latest: str = "now",
        app: str = "search",
    ) -> str:
        """
        Dispatch a search job and return its SID.

        Parameters
        ----------
        spl:
            The SPL query string.
        earliest / latest:
            Time bounds for the search.
        app:
            Splunk app context for the search.

        Returns
        -------
        str
            The job SID.
        """
        url = f"{self.base_url}/services/search/jobs"
        data = {
            "search": spl if spl.lstrip().startswith("|") else f"search {spl}",
            "earliest_time": earliest,
            "latest_time": latest,
            "output_mode": "json",
            "exec_mode": "normal",
            "app": app,
        }

        # tstats / | commands don't need the 'search' prefix
        if spl.lstrip().startswith("|") or spl.lstrip().lower().startswith("tstats"):
            data["search"] = spl

        resp = self._post(url, data=data)
        sid: str = resp.get("sid", "")
        if not sid:
            raise SplunkError(f"Splunk did not return a SID for the submitted search. Response: {resp}")
        logger.debug("Submitted search job SID=%s", sid)
        return sid

    def wait_for_job(self, sid: str) -> dict[str, Any]:
        """
        Poll *sid* until the job is done (or timeout/failure).

        Returns the final job metadata dict (dispatchState, resultCount, etc.).

        Raises
        ------
        SplunkError
            If the job fails or the poll timeout is exceeded.
        """
        url = f"{self.base_url}/services/search/jobs/{sid}"
        deadline = time.monotonic() + self.poll_timeout

        while time.monotonic() < deadline:
            resp = self._get(url, params={"output_mode": "json"})
            entry = resp.get("entry", [{}])[0]
            content: dict[str, Any] = entry.get("content", {})
            state: str = content.get("dispatchState", "UNKNOWN")

            logger.debug("Job %s state=%s", sid, state)

            if state in ("DONE", "FAILED", "FINALIZED"):
                if state != "DONE":
                    messages = content.get("messages", [])
                    raise SplunkError(
                        f"Splunk job {sid} ended with state={state}. Messages: {messages}"
                    )
                return content

            time.sleep(self.poll_interval)

        raise SplunkError(f"Splunk job {sid} did not complete within {self.poll_timeout}s")

    def get_results(
        self,
        sid: str,
        count: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """
        Fetch result rows from a completed job.

        Parameters
        ----------
        sid:
            The search job SID.
        count:
            Maximum number of rows to fetch.
        offset:
            Row offset (for pagination).

        Returns
        -------
        list[dict]
            Each element is a row keyed by field name.
        """
        url = f"{self.base_url}/services/search/jobs/{sid}/results"
        params = {"output_mode": "json", "count": count, "offset": offset}
        resp = self._get(url, params=params)
        rows: list[dict[str, Any]] = resp.get("results", [])
        logger.debug("Fetched %d result rows from job %s", len(rows), sid)
        return rows

    def extend_job_ttl(self, sid: str, ttl_seconds: int = 600) -> None:
        """
        Extend the TTL of a search job so it survives long enough for
        loadjob-based incremental testing.
        """
        url = f"{self.base_url}/services/search/jobs/{sid}/control"
        data = {"action": "setttl", "ttl": ttl_seconds}
        self._post(url, data=data)
        logger.debug("Extended TTL for job %s to %ds", sid, ttl_seconds)

    # ------------------------------------------------------------------
    # Schema discovery
    # ------------------------------------------------------------------

    def get_datamodel_fields(self, datamodel: str, app: str = "Splunk_SA_CIM") -> dict[str, Any]:
        """
        Fetch field definitions for a CIM data model from the Splunk REST API.

        Returns a dict keyed by field name with metadata.
        """
        url = f"{self.base_url}/services/datamodel/model/{datamodel}"
        try:
            resp = self._get(url, params={"output_mode": "json", "app": app})
            # The REST response embeds a JSON string under entry[0].content.description
            entry = resp.get("entry", [{}])[0]
            content = entry.get("content", {})
            raw_json = content.get("description", "{}")
            if isinstance(raw_json, str):
                import json
                model_data = json.loads(raw_json)
            else:
                model_data = raw_json

            fields: dict[str, Any] = {}
            for obj in model_data.get("objects", []):
                for f in obj.get("fields", []):
                    fname = f.get("fieldName", "")
                    if fname:
                        fields[fname] = {
                            "type": f.get("type", "string"),
                            "comment": f.get("comment", ""),
                            "owner": f.get("owner", ""),
                        }
            return fields

        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not fetch datamodel fields for %s: %s", datamodel, exc)
            return {}

    # ------------------------------------------------------------------
    # Internal HTTP helpers
    # ------------------------------------------------------------------

    def _get(self, url: str, params: dict | None = None) -> dict[str, Any]:
        try:
            resp = self._session.get(url, params=params, verify=self._verify_ssl, timeout=30)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:
            raise SplunkError(f"GET {url} failed: {exc}") from exc

    def _post(self, url: str, data: dict | None = None) -> dict[str, Any]:
        try:
            resp = self._session.post(url, data=data, verify=self._verify_ssl, timeout=30)
            resp.raise_for_status()
            ct = resp.headers.get("Content-Type", "")
            if resp.text and "json" in ct:
                return resp.json()
            return {}
        except requests.RequestException as exc:
            raise SplunkError(f"POST {url} failed: {exc}") from exc


class SplunkError(RuntimeError):
    """Raised when a Splunk API call fails."""
