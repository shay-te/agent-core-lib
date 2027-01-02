"""A plan is never offered for approval past a message the agent has not read."""
import unittest
from unittest import mock

from claude_core_lib.session.streaming import (
    UNREAD_MESSAGE_PLAN_REPLY,
    SessionEvent,
    StreamingClaudeSession,
)


def _plan_request(request_id='r1', tool='ExitPlanMode'):
    return SessionEvent(raw={
        'type': 'control_request', 'request_id': request_id,
        'request': {'subtype': 'can_use_tool', 'tool_name': tool, 'input': {}},
    })


def _tool_result(parent=None):
    return SessionEvent(raw={
        'type': 'user', 'parent_tool_use_id': parent,
        'message': {'role': 'user', 'content': [{'type': 'tool_result', 'tool_use_id': 't'}]},
    })


class PlanWaitsForUnreadMessageTests(unittest.TestCase):
    def setUp(self):
        self.session = StreamingClaudeSession(task_id='T-1', cwd='/tmp')
        self.written = []
        self.session._write_stdin_line = self.written.append
        alive = mock.patch.object(
            StreamingClaudeSession, 'is_alive', new_callable=mock.PropertyMock, return_value=True,
        )
        alive.start()
        self.addCleanup(alive.stop)

    def _arrives(self, event):
        """What the stdout reader does with a request; True when shown."""
        self.session._maybe_capture_control_request(event)
        if self.session._holds_back_unread_plan(event):
            return False
        self.session._publish_event(event)
        return True

    def _denials(self):
        return [e['response']['response'] for e in self.written if e['type'] == 'control_response']

    def test_plan_after_an_unread_message_goes_back(self):
        self.session.send_user_message('plan it')
        self.session.send_user_message('and also this')
        self.assertFalse(self._arrives(_plan_request()))
        self.assertEqual(self._denials(), [{'behavior': 'deny', 'message': UNREAD_MESSAGE_PLAN_REPLY}])
        self.assertEqual(self.session.recent_events()[-1].subtype, 'plan_held_back')

    def test_message_while_the_plan_waits_sends_it_back(self):
        self.session.send_user_message('plan it')
        self.assertTrue(self._arrives(_plan_request()))
        self.session.send_user_message('wait, one more thing')
        self.assertEqual(self._denials()[0]['behavior'], 'deny')
        self.assertEqual(self.session.pending_control_requests(), [])

    def test_a_message_already_read_does_not_hold_the_plan(self):
        self.session.send_user_message('plan it')
        self.session.send_user_message('and also this')
        self.session._publish_event(_tool_result())
        self.assertTrue(self._arrives(_plan_request()))

    def test_a_subagent_result_is_not_the_agent_reading(self):
        self.session.send_user_message('plan it')
        self.session.send_user_message('and also this')
        self.session._publish_event(_tool_result(parent='agent-1'))
        self.assertFalse(self._arrives(_plan_request()))

    def test_the_first_prompt_and_other_tools_are_left_alone(self):
        self.session.send_user_message('plan it')
        self.assertTrue(self._arrives(_plan_request()))
        self.session._publish_event(SessionEvent(raw={'type': 'result'}))
        self.session.send_user_message('next')
        self.session.send_user_message('more')
        self.assertTrue(self._arrives(_plan_request('r2', tool='Write')))


if __name__ == '__main__':
    unittest.main()
