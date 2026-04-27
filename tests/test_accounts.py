"""Tests for get_all_accounts()."""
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


class TestGetAllAccounts:
    """Tests for get_all_accounts()."""

    def test_returns_only_active_accounts(self, monkeypatch):
        index = _import_index()

        org_client = boto3.client('organizations', region_name='us-east-1')
        stubber = Stubber(org_client)

        stubber.add_response(
            'list_accounts',
            {
                'Accounts': [
                    {'Id': '111111111111', 'Status': 'ACTIVE',
                     'Email': 'a@test.com', 'Name': 'Account1',
                     'Arn': 'arn:aws:organizations::111:account/o-test/111111111111',
                     'JoinedMethod': 'CREATED', 'JoinedTimestamp': '2023-01-01'},
                    {'Id': '222222222222', 'Status': 'SUSPENDED',
                     'Email': 'b@test.com', 'Name': 'Account2',
                     'Arn': 'arn:aws:organizations::111:account/o-test/222222222222',
                     'JoinedMethod': 'CREATED', 'JoinedTimestamp': '2023-01-01'},
                    {'Id': '333333333333', 'Status': 'ACTIVE',
                     'Email': 'c@test.com', 'Name': 'Account3',
                     'Arn': 'arn:aws:organizations::111:account/o-test/333333333333',
                     'JoinedMethod': 'CREATED', 'JoinedTimestamp': '2023-01-01'},
                ]
            }
        )

        monkeypatch.setattr(boto3, 'client', lambda *args, **kwargs: org_client)

        with stubber:
            accounts = index.get_all_accounts()

        assert len(accounts) == 2
        account_ids = [a['Id'] for a in accounts]
        assert '111111111111' in account_ids
        assert '333333333333' in account_ids
        assert '222222222222' not in account_ids

    def test_handles_pagination(self, monkeypatch):
        index = _import_index()

        org_client = boto3.client('organizations', region_name='us-east-1')
        stubber = Stubber(org_client)

        # First page
        stubber.add_response(
            'list_accounts',
            {
                'Accounts': [
                    {'Id': '111111111111', 'Status': 'ACTIVE',
                     'Email': 'a@test.com', 'Name': 'Account1',
                     'Arn': 'arn:aws:organizations::111:account/o-test/111111111111',
                     'JoinedMethod': 'CREATED', 'JoinedTimestamp': '2023-01-01'},
                ],
                'NextToken': 'page2'
            }
        )
        # Second page
        stubber.add_response(
            'list_accounts',
            {
                'Accounts': [
                    {'Id': '333333333333', 'Status': 'ACTIVE',
                     'Email': 'c@test.com', 'Name': 'Account3',
                     'Arn': 'arn:aws:organizations::111:account/o-test/333333333333',
                     'JoinedMethod': 'CREATED', 'JoinedTimestamp': '2023-01-01'},
                ]
            }
        )

        monkeypatch.setattr(boto3, 'client', lambda *args, **kwargs: org_client)

        with stubber:
            accounts = index.get_all_accounts()

        assert len(accounts) == 2
