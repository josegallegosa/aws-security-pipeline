"""
Servidor de Callback simulado (SIEM Dashboard Mock).
Recibe las alertas procesadas por el pipeline y las muestra.
En producción, esto sería Webhook.site, Splunk, o un SIEM real.
"""
import logging
from datetime import datetime
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("callback-server")

app = FastAPI(title="SIEM Dashboard Mock", version="1.0.0")

# In-memory storage for received alerts
alerts_store: list[dict] = []


@app.get("/", response_class=HTMLResponse)
async def dashboard():
    """Dashboard HTML simple para visualizar alertas."""
    alerts_html = ""
    for alert in reversed(alerts_store):
        color = {
            "Amenaza Confirmada": "#ff4444",
            "Posible Amenaza": "#ffaa00",
            "Evento Inusual": "#4488ff",
        }.get(alert.get("classification", ""), "#888888")

        actions_html = "".join(
            f"<li>{a}</li>" for a in alert.get("recommended_actions", [])
        )

        alerts_html += f"""
        <div style="border-left: 4px solid {color}; padding: 15px; margin: 10px 0;
                     background: #1a1a2e; border-radius: 4px;">
            <div style="display: flex; justify-content: space-between; margin-bottom: 8px;">
                <strong style="color: {color};">{alert.get('classification', 'N/A')}</strong>
                <span style="color: #888;">Confianza: {alert.get('confidence', 0):.1%}</span>
            </div>
            <p style="color: #ccc; margin: 5px 0;">
                <strong>Event ID:</strong> {alert.get('event_id', 'N/A')}<br>
                <strong>Tipo:</strong> {alert.get('original_event', {}).get('event_type', 'N/A')}<br>
                <strong>IP Origen:</strong> {alert.get('original_event', {}).get('source_ip', 'N/A')}<br>
                <strong>Severidad:</strong> {alert.get('original_event', {}).get('severity', 'N/A')}
            </p>
            <p style="color: #aaa; font-style: italic; margin: 10px 0;">
                {alert.get('technical_reason', 'N/A')}
            </p>
            <div style="color: #88cc88;">
                <strong>Acciones recomendadas:</strong>
                <ul>{''.join(f'<li>{a}</li>' for a in alert.get('recommended_actions', []))}</ul>
            </div>
            <small style="color: #666;">Recibido: {alert.get('received_at', 'N/A')}</small>
        </div>
        """

    if not alerts_html:
        alerts_html = '<p style="color: #888; text-align: center;">No hay alertas recibidas aún.</p>'

    return f"""
    <html>
    <head>
        <title>SIEM Dashboard Mock</title>
        <meta http-equiv="refresh" content="5">
    </head>
    <body style="background: #0f0f23; color: #eee; font-family: 'Segoe UI', sans-serif;
                 max-width: 900px; margin: 0 auto; padding: 20px;">
        <h1 style="color: #00d4ff;">🛡️ SIEM Dashboard Mock</h1>
        <p style="color: #888;">Total alertas recibidas: <strong style="color: #fff;">{len(alerts_store)}</strong>
           | Auto-refresh: 5s</p>
        <hr style="border-color: #333;">
        {alerts_html}
    </body>
    </html>
    """


@app.post("/api/v1/alerts")
async def receive_alert(request: Request):
    """Endpoint que recibe las alertas procesadas del pipeline."""
    payload = await request.json()
    payload["received_at"] = datetime.utcnow().isoformat()
    alerts_store.append(payload)

    classification = payload.get("classification", "Unknown")
    event_id = payload.get("event_id", "Unknown")

    logger.info(
        f"🔔 ALERTA RECIBIDA | ID: {event_id} | "
        f"Clasificación: {classification} | "
        f"Total almacenadas: {len(alerts_store)}"
    )

    return {
        "status": "received",
        "event_id": event_id,
        "total_alerts": len(alerts_store),
    }


@app.get("/api/v1/alerts")
async def list_alerts():
    """Lista todas las alertas recibidas."""
    return {"total": len(alerts_store), "alerts": alerts_store}
