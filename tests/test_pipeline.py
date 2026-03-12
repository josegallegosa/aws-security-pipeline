"""
Tests para el AWS Security Intelligence Pipeline.
"""
import json
import pytest
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient
from app.main import app
from app.models import SecurityEvent, SeverityLevel, ThreatClassification
from app.sagemaker_mock import classify_event
from app.genai_explainer import generate_explanation_mock
from app.callback_service import build_alert_response

client = TestClient(app)


# ============================================================
# Fixtures
# ============================================================
@pytest.fixture
def sample_event():
    return {
        "source_ip": "192.168.1.105",
        "destination_ip": "10.0.0.50",
        "event_type": "port_scan",
        "severity": "high",
        "description": "Port scan detectado desde IP interna",
        "metadata": {"ports_scanned": [22, 80, 443]},
    }


@pytest.fixture
def sample_security_event():
    return SecurityEvent(
        source_ip="10.0.0.1",
        destination_ip="192.168.1.1",
        event_type="malware_detected",
        severity=SeverityLevel.CRITICAL,
        description="Malware detectado en servidor",
    )


# ============================================================
# API Tests
# ============================================================
class TestAPI:
    def test_root_endpoint(self):
        response = client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "operational"

    def test_health_check(self):
        response = client.get("/health")
        assert response.status_code == 200

    def test_sample_event_endpoint(self):
        response = client.get("/api/v1/events/sample")
        assert response.status_code == 200
        data = response.json()
        assert "source_ip" in data
        assert "event_type" in data

    @patch("app.main.app_state", {"sqs_client": MagicMock(), "queue_url": "http://fake"})
    @patch("app.main.send_to_sqs", return_value="mock-message-id")
    def test_ingest_event_success(self, mock_send, sample_event):
        response = client.post("/api/v1/events", json=sample_event)
        assert response.status_code == 202
        data = response.json()
        assert data["status"] == "accepted"
        assert "event_id" in data
        mock_send.assert_called_once()

    def test_ingest_event_validation_error(self):
        bad_event = {"source_ip": "192.168.1.1"}  # Missing required fields
        response = client.post("/api/v1/events", json=bad_event)
        assert response.status_code == 422


# ============================================================
# SageMaker Mock Tests
# ============================================================
class TestSageMakerMock:
    def test_classify_malware_as_confirmed(self, sample_security_event):
        result = classify_event(sample_security_event)
        assert result.classification == ThreatClassification.CONFIRMED_THREAT
        assert 0.0 <= result.confidence <= 1.0
        assert result.event_id == sample_security_event.event_id

    def test_classify_port_scan_as_possible(self):
        event = SecurityEvent(
            source_ip="10.0.0.1",
            event_type="port_scan",
            severity=SeverityLevel.MEDIUM,
            description="Port scan",
        )
        result = classify_event(event)
        assert result.classification == ThreatClassification.POSSIBLE_THREAT

    def test_classify_config_change_as_unusual(self):
        event = SecurityEvent(
            source_ip="10.0.0.1",
            event_type="config_change",
            severity=SeverityLevel.LOW,
            description="Config changed",
        )
        result = classify_event(event)
        assert result.classification == ThreatClassification.UNUSUAL_EVENT

    def test_classify_unknown_event(self):
        event = SecurityEvent(
            source_ip="10.0.0.1",
            event_type="completely_unknown_type",
            severity=SeverityLevel.LOW,
            description="Unknown event",
        )
        result = classify_event(event)
        assert result.classification in list(ThreatClassification)


# ============================================================
# GenAI Explainer Tests
# ============================================================
class TestGenAIExplainer:
    def test_mock_explanation_generation(self, sample_security_event):
        classification = classify_event(sample_security_event)
        explanation = generate_explanation_mock(sample_security_event, classification)

        assert explanation.event_id == sample_security_event.event_id
        assert len(explanation.technical_reason) > 50
        assert len(explanation.recommended_actions) >= 3
        assert explanation.llm_model == "mock-llm-v1.0"

    def test_explanation_contains_event_details(self, sample_security_event):
        classification = classify_event(sample_security_event)
        explanation = generate_explanation_mock(sample_security_event, classification)

        assert sample_security_event.source_ip in explanation.technical_reason
        assert sample_security_event.event_type in explanation.technical_reason


# ============================================================
# Callback Service Tests
# ============================================================
class TestCallbackService:
    def test_build_alert_response(self, sample_security_event):
        classification = classify_event(sample_security_event)
        explanation = generate_explanation_mock(sample_security_event, classification)
        alert = build_alert_response(sample_security_event, classification, explanation)

        assert alert.event_id == sample_security_event.event_id
        assert alert.classification == classification.classification
        assert alert.confidence == classification.confidence
        assert alert.technical_reason == explanation.technical_reason
        assert alert.pipeline_version == "1.0.0"


# ============================================================
# Model Validation Tests
# ============================================================
class TestModels:
    def test_security_event_auto_id(self):
        event = SecurityEvent(
            source_ip="1.2.3.4",
            event_type="test",
            severity=SeverityLevel.LOW,
            description="Test",
        )
        assert event.event_id is not None
        assert len(event.event_id) > 0

    def test_severity_levels(self):
        for level in SeverityLevel:
            event = SecurityEvent(
                source_ip="1.2.3.4",
                event_type="test",
                severity=level,
                description="Test",
            )
            assert event.severity == level
