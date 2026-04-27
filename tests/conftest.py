"""Shared test fixtures for CfCT-Amazon-GuardDuty tests."""
import os
import pytest


@pytest.fixture(autouse=True)
def set_env_vars(monkeypatch):
    """Set required Lambda environment variables for all tests."""
    monkeypatch.setenv('GUARDDUTY_MASTER_ACCOUNT_ID', '111111111111')
    monkeypatch.setenv('LOG_ARCHIVE_ACCOUNT_ID', '222222222222')
    monkeypatch.setenv('ROLE_TO_ASSUME', 'AWSControlTowerExecution')
    monkeypatch.setenv('AWS_DEFAULT_REGION', 'us-east-1')
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'testing')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'testing')
    monkeypatch.setenv('AWS_SECURITY_TOKEN', 'testing')
    monkeypatch.setenv('AWS_SESSION_TOKEN', 'testing')


@pytest.fixture
def guardduty_master_account_id():
    return '111111111111'


@pytest.fixture
def log_archive_account_id():
    return '222222222222'
