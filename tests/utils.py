"""Helpers shared by the transport and provider-client tests."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock, patch

from provider_client_base.data.fields import ReviewCommentFields
from provider_client_base.data.review_comment import ReviewComment


class ClientTimeout(TimeoutError):
    pass


def assert_client_headers_and_timeout(test_case, client, token, timeout):
    test_case.assertEqual(client.headers, {'Authorization': f'Bearer {token}'})
    test_case.assertEqual(client.timeout, timeout)


def build_task(
    task_id='PROJ-1',
    summary='fix it already',
    description='Details',
    branch_name='feature/proj-1',
    tags=None,
    repositories=None,
    repository_branches=None,
    comments=None,
):
    return SimpleNamespace(
        id=task_id,
        summary=summary,
        description=description,
        branch_name=branch_name,
        tags=tags or [],
        repositories=repositories or [],
        repository_branches=repository_branches or {},
        all_comments=comments or [],
    )


def build_review_comment(
    pull_request_id='17',
    comment_id='99',
    author='reviewer',
    body='Please rename this variable.',
    resolution_target_id='',
    resolution_target_type='',
    resolvable=None,
):
    comment = ReviewComment(
        pull_request_id=pull_request_id,
        comment_id=comment_id,
        author=author,
        body=body,
    )
    if resolution_target_id:
        setattr(comment, ReviewCommentFields.RESOLUTION_TARGET_ID, resolution_target_id)
    if resolution_target_type:
        setattr(comment, ReviewCommentFields.RESOLUTION_TARGET_TYPE, resolution_target_type)
    if resolvable is not None:
        setattr(comment, ReviewCommentFields.RESOLVABLE, resolvable)
    return comment


def mock_response(*, json_data=None, status_code=200, text='', content=b''):
    response = Mock(status_code=status_code)
    response.json.return_value = json_data
    response.text = text
    response.content = content
    return response


def implement_task_with_defaults(client, task=None, agent_session_id=''):
    with patch.object(client, '_patch', return_value=mock_response()):
        return client.implement_task(task or build_task(), '')


def test_task_with_defaults(client, task=None):
    with patch.object(client, '_patch', return_value=mock_response()):
        return client.test_task(task or build_task())


test_task_with_defaults.__test__ = False


def fix_review_comment_with_defaults(
    client,
    comment=None,
    branch_name='feature/proj-1',
    agent_session_id='',
    task_id='',
    task_summary='',
):
    with patch.object(client, '_patch', return_value=mock_response()):
        return client.fix_review_comment(
            comment or build_review_comment(),
            branch_name,
            agent_session_id,
            task_id=task_id,
            task_summary=task_summary,
        )
