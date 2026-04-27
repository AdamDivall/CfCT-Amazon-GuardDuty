"""Tests for get_control_tower_regions()."""
import importlib
import os
import sys

import boto3
import pytest
from botocore.stub import Stubber


def _import_index():
    """Import the index module fresh."""
    if 'index' in sys.modules:
        del sys.modules['index']
    lambda_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'lambda')
    if lambda_dir not in sys.path:
        sys.path.insert(0, lambda_dir)
    import index
    return index


class TestGetControlTowerRegions:
    """Tests for get_control_tower_regions()."""

    def test_returns_regions_from_stackset(self, monkeypatch):
        index = _import_index()

        # Create a stubbed CloudFormation client
        cf_client = boto3.client('cloudformation', region_name='us-east-1')
        stubber = Stubber(cf_client)

        stubber.add_response(
            'list_stack_instances',
            {
                'Summaries': [
                    {'Region': 'us-east-1', 'Account': '111111111111',
                     'StackSetId': 'test', 'Status': 'CURRENT',
                     'StackId': 'arn:aws:cloudformation:us-east-1:111111111111:stack/test/123'},
                    {'Region': 'eu-west-1', 'Account': '111111111111',
                     'StackSetId': 'test', 'Status': 'CURRENT',
                     'StackId': 'arn:aws:cloudformation:eu-west-1:111111111111:stack/test/456'},
                ]
            },
            {'StackSetName': 'AWSControlTowerBP-BASELINE-CLOUDWATCH'}
        )

        # Patch boto3.client to return our stubbed client
        monkeypatch.setattr(boto3, 'client', lambda *args, **kwargs: cf_client)

        with stubber:
            regions = index.get_control_tower_regions()

        assert set(regions) == {'us-east-1', 'eu-west-1'}

    def test_returns_fallback_regions_on_error(self, monkeypatch):
        index = _import_index()

        # Set custom fallback regions
        monkeypatch.setattr(index, 'fallback_regions', ['ap-southeast-2', 'us-west-2'])

        cf_client = boto3.client('cloudformation', region_name='us-east-1')
        stubber = Stubber(cf_client)

        stubber.add_client_error(
            'list_stack_instances',
            service_error_code='StackSetNotFoundException',
            service_message='StackSet not found'
        )

        monkeypatch.setattr(boto3, 'client', lambda *args, **kwargs: cf_client)

        with stubber:
            regions = index.get_control_tower_regions()

        assert set(regions) == {'ap-southeast-2', 'us-west-2'}

    def test_fallback_regions_from_env_var(self, monkeypatch):
        """Test that FALLBACK_REGIONS env var is parsed correctly."""
        monkeypatch.setenv('FALLBACK_REGIONS', 'ap-northeast-1,eu-central-1,us-west-2')

        # Re-import to pick up new env var
        index = _import_index()

        assert index.fallback_regions == ['ap-northeast-1', 'eu-central-1', 'us-west-2']
