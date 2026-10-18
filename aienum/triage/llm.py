"""Optional LLM triage backend (OpenAI-compatible chat completions, stdlib only).

Configuration is via environment variables so no key ever lands in a file:

* ``AIENUM_LLM_URL``   - full chat-completions endpoint, e.g.
  ``https://api.example.com/v1/chat/completions``
* ``AIENUM_LLM_KEY``   - bearer token
* ``AIENUM_LLM_MODEL`` - model name (default ``gpt-4o-mini``)

Contract:

* Findings are sent in batches as a JSON ``data`` object with a ``prior``
  from the rules engine. Evidence is sanitized (see :mod:`aienum.triage.sanitize`).
* The model must reply with a single JSON object ``{"results": [...]}``.
* Every result is validated field by field. Any finding whose result is
  missing, malformed, or references an unknown id falls back to the rules
  verdict. The report records which backend produced each row.
* If the endpoint is unconfigured, unreachable, or returns garbage, the whole
  run falls back to rules with a warning. The tool never fails because the
  model did.
"""

from __future__ import annotations

import json
import logging
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from aienum.models import Finding, Severity, TriageResult
from aienum.triage.base import TriageBackend
from aienum.triage.rules import RulesTriage
from aienum.triage.sanitize import MAX_LLM_TITLE, normalize, sanitize_evidence

log = logging.getLogger(__name__)

PROMPT_PATH = Path(__file__).resolve().parent.parent.parent / "prompts" / "triage_system_prompt.md"
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
BATCH_SIZE = 20
MAX_RATIONALE = 400

Transport = Callable[[dict[str, Any]], dict[str, Any]]


class LlmTriage(TriageBackend):
    """Ask an LLM to refine rules-engine priors, with strict validation."""

    name = "llm"

    def __init__(
        self,
        url: str | None = None,
        key: str | None = None,
        model: str | None = None,
        transport: Transport | None = None,
        rules: RulesTriage | None = None,
        timeout: float = 60.0,
    ) -> None:
        self.url = url or os.environ.get("AIENUM_LLM_URL", "")
        self.key = key or os.environ.get("AIENUM_LLM_KEY", "")
        self.model = model or os.environ.get("AIENUM_LLM_MODEL", "gpt-4o-mini")
        self.timeout = timeout
        self.rules = rules or RulesTriage()
        self.transport = transport or self._http_transport
        self.system_prompt = PROMPT_PATH.read_text(encoding="utf-8")
        self.warnings: list[str] = []
        self.flagged_ids: set[str] = set()

    # ------------------------------------------------------------------
    @property
    def configured(self) -> bool:
        """True when both URL and key are available."""
        return bool(self.url and self.key)

    def triage(self, findings: list[Finding]) -> list[TriageResult]:
        """Score findings via the LLM; fall back to rules on any failure."""
        priors = {r.finding.id: r for r in self.rules.triage(findings)}
        if not self.configured:
            self._warn("LLM backend not configured (AIENUM_LLM_URL / AIENUM_LLM_KEY unset); using rules.")
            return self.sort(list(priors.values()))

        results: dict[str, TriageResult] = dict(priors)
        for start in range(0, len(findings), BATCH_SIZE):
            batch = findings[start : start + BATCH_SIZE]
            try:
                payload = self._build_request(batch, priors)
                raw = self.transport(payload)
                parsed = self._extract_json(raw)
            except Exception as exc:  # noqa: BLE001 - any failure means fall back
                self._warn(f"LLM request failed for batch starting at {start}: {exc}; using rules for that batch.")
                continue
            accepted = self._validate(parsed, {f.id: f for f in batch}, priors)
            results.update(accepted)
            missing = len(batch) - len(accepted)
            if missing:
                self._warn(f"LLM returned {missing} invalid/missing result(s) in batch {start // BATCH_SIZE}; rules used for those.")
        return self.sort(list(results.values()))

    # ------------------------------------------------------------------
    def _build_request(self, batch: list[Finding], priors: dict[str, TriageResult]) -> dict[str, Any]:
        items = []
        for f in batch:
            evidence, flagged = sanitize_evidence(f.evidence)
            if flagged:
                self.flagged_ids.add(f.id)
                if "possible-prompt-injection" not in f.tags:
                    f.tags.append("possible-prompt-injection")
                self._warn(f"Evidence for {f.id} ({f.location}) matched prompt-injection heuristics and was redacted.")
            prior = priors[f.id]
            items.append(
                {
                    "id": f.id,
                    "data": {
                        "asset": normalize(f.asset, 120),
                        "port": f.port,
                        "service": normalize(f.service or "", 40),
                        "category": f.category.value,
                        "title": normalize(f.title, MAX_LLM_TITLE),
                        "evidence": evidence,
                        "product": normalize(f.product or "", 60),
                        "version": normalize(f.version or "", 30),
                        "tags": [normalize(t, 30) for t in f.tags[:10]],
                    },
                    "prior": {
                        "score": prior.score,
                        "attack_technique": prior.attack_technique,
                        "rationale": prior.rationale[:200],
                    },
                }
            )
        user_msg = json.dumps({"findings": items}, ensure_ascii=True, separators=(",", ":"))
        return {
            "model": self.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": user_msg},
            ],
        }

    def _http_transport(self, payload: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.key}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - URL is operator-supplied
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"HTTP {exc.code} from LLM endpoint") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"cannot reach LLM endpoint: {exc.reason}") from exc

    @staticmethod
    def _extract_json(raw: dict[str, Any]) -> dict[str, Any]:
        """Pull the assistant message out of a chat-completions response and parse it."""
        try:
            content = raw["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError("response is not a chat-completions object") from exc
        content = content.strip()
        if content.startswith("```"):
            content = content.strip("`")
            if content.lower().startswith("json"):
                content = content[4:]
        parsed = json.loads(content)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("results"), list):
            raise ValueError("response JSON lacks a 'results' list")
        return parsed

    def _validate(
        self,
        parsed: dict[str, Any],
        batch: dict[str, Finding],
        priors: dict[str, TriageResult],
    ) -> dict[str, TriageResult]:
        """Accept only well-formed results whose id belongs to this batch."""
        accepted: dict[str, TriageResult] = {}
        for item in parsed.get("results", []):
            if not isinstance(item, dict):
                continue
            fid = str(item.get("id", ""))
            if fid not in batch or fid in accepted:
                continue
            try:
                score = float(item["score"])
                technique = str(item["attack_technique"]).strip().upper()
                if not 0.0 <= score <= 10.0 or not TECHNIQUE_RE.match(technique):
                    raise ValueError("score or technique out of contract")
                confidence = float(item.get("confidence", 0.7))
                confidence = max(0.0, min(1.0, confidence))
                rationale = normalize(str(item.get("rationale", "")), MAX_RATIONALE)
                remediation = normalize(str(item.get("remediation", "")), MAX_RATIONALE)
                technique_name = normalize(str(item.get("attack_technique_name", "")), 80)
            except (KeyError, TypeError, ValueError):
                continue
            prior = priors[fid]
            if fid in self.flagged_ids:
                # Never let the model lower a score for evidence we had to redact.
                score = max(score, prior.score)
                confidence = min(confidence, 0.3)
            accepted[fid] = TriageResult(
                finding=batch[fid],
                score=round(score, 1),
                severity=Severity.from_score(score),
                rationale=rationale or prior.rationale,
                attack_technique=technique,
                attack_technique_name=technique_name or prior.attack_technique_name,
                remediation=remediation or prior.remediation,
                backend=self.name,
                confidence=confidence,
            )
        return accepted

    def _warn(self, msg: str) -> None:
        self.warnings.append(msg)
        log.warning(msg)
