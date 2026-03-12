#!/usr/bin/env python3
"""
Script de prueba para enviar eventos de seguridad al pipeline.
Uso: python scripts/send_test_events.py
"""
import httpx
import json
import time
import sys

API_URL = "http://localhost:8000/api/v1/events"

TEST_EVENTS = [
    {
        "source_ip": "192.168.1.105",
        "destination_ip": "10.0.0.50",
        "event_type": "port_scan",
        "severity": "high",
        "description": "Escaneo de puertos detectado desde IP interna hacia servidor de base de datos",
        "metadata": {
            "ports_scanned": [22, 80, 443, 3306, 5432],
            "scan_duration_seconds": 15,
            "user_agent": "nmap/7.92"
        }
    },
    {
        "source_ip": "203.0.113.42",
        "destination_ip": "10.0.0.10",
        "event_type": "malware_detected",
        "severity": "critical",
        "description": "Archivo ejecutable malicioso detectado en servidor web principal",
        "metadata": {
            "file_hash": "a1b2c3d4e5f6...",
            "file_name": "payload.exe",
            "detection_engine": "ClamAV"
        }
    },
    {
        "source_ip": "10.0.1.25",
        "destination_ip": "10.0.0.5",
        "event_type": "login_failed",
        "severity": "medium",
        "description": "Múltiples intentos de login fallidos al servidor SSH",
        "metadata": {
            "attempts": 15,
            "username": "admin",
            "protocol": "SSH",
            "time_window_minutes": 5
        }
    },
    {
        "source_ip": "172.16.0.88",
        "event_type": "unusual_traffic",
        "severity": "low",
        "description": "Patrón de tráfico inusual detectado en horario no laboral",
        "metadata": {
            "bytes_transferred": 524288000,
            "time": "03:15:00",
            "destination_country": "RU"
        }
    },
    {
        "source_ip": "10.0.2.100",
        "destination_ip": "10.0.0.1",
        "event_type": "brute_force",
        "severity": "critical",
        "description": "Ataque de fuerza bruta detectado contra el controlador de dominio",
        "metadata": {
            "attempts": 5000,
            "protocol": "LDAP",
            "time_window_minutes": 10,
            "unique_passwords_tried": 4800
        }
    },
]


def send_events():
    print("=" * 60)
    print("🚀 Enviando eventos de prueba al pipeline")
    print(f"   API URL: {API_URL}")
    print("=" * 60)

    for i, event in enumerate(TEST_EVENTS, 1):
        print(f"\n[{i}/{len(TEST_EVENTS)}] Enviando: {event['event_type']} "
              f"(severidad: {event['severity']})")

        try:
            response = httpx.post(API_URL, json=event, timeout=10.0)
            data = response.json()

            if response.status_code == 202:
                print(f"  ✅ Aceptado | Event ID: {data['event_id']}")
                print(f"     SQS Message ID: {data['queue_message_id']}")
            else:
                print(f"  ❌ Error {response.status_code}: {data}")

        except Exception as e:
            print(f"  ❌ Error de conexión: {e}")

        time.sleep(1)  # Espaciar envíos

    print("\n" + "=" * 60)
    print("✅ Todos los eventos enviados.")
    print("   📊 Revisa el dashboard en: http://localhost:8001")
    print("   📋 Lista de alertas: http://localhost:8001/api/v1/alerts")
    print("=" * 60)


if __name__ == "__main__":
    send_events()
