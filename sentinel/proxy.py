# creating application entry point

import re
import uuid

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from sentinel.vault import TokenVault
from sentinel.tokenizer import PIITokenizer
from sentinel.audit import AuditLogger


def create_app(tokenizer, audit):

    app = FastAPI(
        title="PII Sentinel",
        description="Deterministic PII protection proxy"
    )

    class ChatRequest(BaseModel):

        prompt: str = Field(
            min_length=1,
            max_length=20000
        )

    def mock_inference(prompt):

        tokens = re.findall(
            r"<PII:(?:SSN|CARD):"
            r"[0-9a-f-]{36}>",
            prompt
        )

        if tokens:

            return (
                "Analysis completed. "
                "The following customer identifiers "
                "were processed: "
                + ", ".join(tokens)
            )

        return "Analysis completed. No PII tokens found."

    @app.post("/chat")
    async def chat(
        payload: ChatRequest,
        x_tenant: str = Header(default="demo")
    ):

        if not re.fullmatch(
            r"[a-zA-Z0-9_-]{1,64}",
            x_tenant
        ):

            raise HTTPException(
                status_code=400,
                detail="Invalid tenant identifier"
            )

        request_id = str(uuid.uuid4())

        audit.log({
            "request_id": request_id,
            "tenant": x_tenant,
            "event": "REQUEST_RECEIVED"
        })

        try:

            protected_prompt, findings = tokenizer.protect(
                payload.prompt,
                x_tenant
            )

            audit.log({
                "request_id": request_id,
                "tenant": x_tenant,
                "event": "TOKENIZATION_COMPLETED",
                "pii_count": len(findings),
                "pii_types": [
                    finding["type"]
                    for finding in findings
                ],
                "token_ids": [
                    finding["token"]
                    for finding in findings
                ]
            })

            # Simulated AI inference.
            ai_response = mock_inference(
                protected_prompt
            )

            audit.log({
                "request_id": request_id,
                "tenant": x_tenant,
                "event": "INFERENCE_COMPLETED"
            })

            restored_response = tokenizer.restore(
                ai_response,
                x_tenant
            )

            audit.log({
                "request_id": request_id,
                "tenant": x_tenant,
                "event": "DETOKENIZATION_COMPLETED"
            })

            return {
                "request_id": request_id,
                "response": restored_response,
                "pii_detected": len(findings),
                "pii_types": [
                    finding["type"]
                    for finding in findings
                ]
            }

        except Exception:

            audit.log({
                "request_id": request_id,
                "tenant": x_tenant,
                "event": "PROCESSING_FAILED"
            })

            raise HTTPException(
                status_code=500,
                detail="Privacy processing failed"
            )

    return app