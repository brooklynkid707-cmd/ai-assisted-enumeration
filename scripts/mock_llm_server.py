#!/usr/bin/env python3
"""Minimal OpenAI-compatible mock endpoint for exercising the ``llm`` backend offline.

It parses the findings sent by ``aienum`` and replies with the deterministic
prior nudged by a fixed delta, plus one deliberately malformed result so the
validator's fallback path is visible. Run it in one terminal::

    python scripts/mock_llm_server.py --port 8765

and in another::

    AIENUM_LLM_URL=http://127.0.0.1:8765/v1/chat/completions AIENUM_LLM_KEY=test \\
        python -m aienum run --scope samples/scope.yaml --nmap samples/nmap.xml --backend llm

Nothing here is a language model; it exists to validate the request/response
contract without network access or credentials.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    """Answer chat-completions requests with contract-shaped JSON."""

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        findings = json.loads(body["messages"][1]["content"])["findings"]

        results = []
        for i, item in enumerate(findings):
            prior = item["prior"]
            if i == 0:
                # Malformed on purpose: score out of range -> aienum must fall back to rules.
                results.append({"id": item["id"], "score": 99, "attack_technique": prior["attack_technique"]})
                continue
            score = max(0.0, min(10.0, prior["score"] - 0.5))
            results.append(
                {
                    "id": item["id"],
                    "score": score,
                    "severity": "high" if score >= 7 else "medium" if score >= 4 else "low",
                    "rationale": f"Mock model agrees with prior ({prior['score']}) minus 0.5 for demonstration.",
                    "attack_technique": prior["attack_technique"],
                    "attack_technique_name": "see prior",
                    "remediation": "Follow the rules-engine remediation.",
                    "confidence": 0.6,
                }
            )
        reply = {"choices": [{"message": {"role": "assistant", "content": json.dumps({"results": results})}}]}
        data = json.dumps(reply).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt: str, *args: object) -> None:  # quieter
        print(f"mock-llm: {fmt % args}")


def main() -> None:
    """Serve forever on the requested port."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    print(f"mock LLM listening on http://127.0.0.1:{args.port}/v1/chat/completions")
    HTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
