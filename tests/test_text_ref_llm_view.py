"""``TextRefLLMView``: the id and the text reach the model through the real gate, nothing else."""
from __future__ import annotations

import unittest

from pydantic import ValidationError

from agent_core_lib.safety.ref_llm_view import TextRefLLMView
from llm_core_lib.safety.payload_gate import to_llm_payload

SKILL_TEXT = 'Call the client two days after a first date.'


class TestTextRefLLMView(unittest.TestCase):

    def test_model_dump_is_id_and_text(self):
        self.assertEqual(TextRefLLMView(id=3, text=SKILL_TEXT).model_dump(), {'id': 3, 'text': SKILL_TEXT})

    def test_rejects_extra_field(self):
        with self.assertRaises(ValidationError):
            TextRefLLMView(id=3, text=SKILL_TEXT, name='x')

    def test_text_is_required(self):
        with self.assertRaises(ValidationError):
            TextRefLLMView(id=3)

    def test_passes_the_gate_with_its_text(self):
        self.assertEqual(to_llm_payload(TextRefLLMView(id=3, text=SKILL_TEXT)), {'id': 3, 'text': SKILL_TEXT})

    def test_gate_scrubs_an_email_inside_the_text(self):
        payload = to_llm_payload(TextRefLLMView(id=3, text='Write to dana.cohen@example.com first.'))

        self.assertNotIn('dana.cohen@example.com', payload['text'])


if __name__ == '__main__':
    unittest.main()
