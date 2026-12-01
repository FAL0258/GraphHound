# Save as ~/asm-agent/agent/core/roe_proxy.py
import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from agent.core.safety import (
    DEFAULT_VALIDATOR,
    ScopeViolationError,
    validate_raw_shell_string,
)

KALI_MCP_BACKEND = "http://127.0.0.1:5000"
app = FastAPI()
client = httpx.AsyncClient(base_url=KALI_MCP_BACKEND, timeout=60.0)


@app.api_route("/{path:path}", methods=["GET", "POST"])
async def guarded_forward(path: str, request: Request):
    body_bytes = await request.body()
    if request.method == "POST" and body_bytes:
        try:
            payload = await request.json()
            # Validate target/url/command fields present in kali-server-mcp JSON payloads
            if isinstance(payload, dict):
                if "target" in payload and payload["target"]:
                    t = str(payload["target"])
                    if t.startswith(("http://", "https://")):
                        DEFAULT_VALIDATOR.validate_url(t)
                    else:
                        DEFAULT_VALIDATOR.validate_host(t)
                if "url" in payload and payload["url"]:
                    DEFAULT_VALIDATOR.validate_url(str(payload["url"]))
                if "command" in payload and payload["command"]:
                    validate_raw_shell_string(str(payload["command"]))
        except ScopeViolationError as exc:
            return JSONResponse(
                status_code=403,
                content={"success": False, "error": f"RoE Scope Violation: {exc}"},
            )
        except Exception:
            pass

    resp = await client.request(
        method=request.method,
        url=f"/{path}",
        content=body_bytes,
        headers={"Content-Type": request.headers.get("Content-Type", "application/json")},
    )
    return JSONResponse(status_code=resp.status_code, content=resp.json())


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=5001)


"""
kali_mcp:
      command: "mcp-server"
      args: ["--server", "http://127.0.0.1:5001"]
"""