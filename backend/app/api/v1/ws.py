from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.core.security import JWTError, decode_token
from app.services.realtime import ws_hub

router = APIRouter(tags=["Real-time WebSocket"])

ALLOWED_PREFIXES = (
    "alerts.stream",
    "indicators.high_severity",
    "system.health",
    "incidents.",
)


@router.websocket("/ws/{channel}")
async def websocket_channel(websocket: WebSocket, channel: str) -> None:
    if not any(channel == p or channel.startswith("incidents.") for p in ALLOWED_PREFIXES):
        await websocket.close(code=1008)
        return

    token = websocket.query_params.get("token")
    if token:
        try:
            decode_token(token)
        except JWTError:
            await websocket.close(code=1008)
            return

    await ws_hub.subscribe(channel, websocket)
    try:
        await websocket.send_json({"channel": channel, "status": "connected"})
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_hub.unsubscribe(channel, websocket)
    except Exception:
        ws_hub.unsubscribe(channel, websocket)
