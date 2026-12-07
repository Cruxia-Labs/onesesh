"""Original engineering selection, not a scientific training/evaluation corpus.

Run outside inference workers and freeze the returned episodes before execution.
Real tokenizer admission is separate; this function never loads a model.
"""
from dataclasses import replace

from .olmo_scout_v1 import build_scout_episodes, verify_episode


def build_lifecycle_episodes():
    fixtures = build_scout_episodes()
    selected = []
    for episode in (fixtures[0], fixtures[2]):
        questions = episode.questions[:2] + (episode.questions[-3], episode.questions[-1])
        ids = {question.request_id for question in questions}
        compact = replace(episode, questions=questions,
                          outcomes=tuple(o for o in episode.outcomes if o.request_id in ids))
        verify_episode(compact)
        selected.append(compact)
    return tuple(selected)
