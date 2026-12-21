"""The `GOAL/*` checks of design-diff's rules.md, run by design-goals over each goal and Problem text."""
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "design-shared"))
from drafterlib.check import MAX_LINE_WORDS, PAIR_SENTENCES, SENTENCE_WORDS, long_sentences, split_sentences, unexplained, words  # noqa: E402
from drafterlib.svg import plain  # noqa: E402

GOAL_SENTENCES = {"problem": (1, 3), "decision": (1, 2)}   # `GOAL/FLOW`: the Problem tells one case, the Decision the change and its gain
# `GOAL/WHY`: a goal's `source` holds an issue ID, such as CL-294 or #557, or the complaint verbatim in quotes.
SOURCE = r"\b[A-Z][A-Z0-9]*-\d+\b|#\d+|\"[^\"]+\"|“[^”]+”"
# `GOAL/GAIN`: words that promise a gain without saying how much.
VAGUE = r"\b(little|faster|slower|quicker|better|worse|improved?|efficient|scalable|at scale|significant(ly)?)\b"
# `GOAL/DISTINCT`: an effect that only says what the design does not add.
NOTHING_NEW = r"\b(no|without|nothing|zero)( an?| any)? (new|added|extra|additional)\b|\badds? (no|nothing)\b"


class GoalRules:
    """The rules over the texts of one design: `known` names need no gloss, and a goal's problem names no `proposed` part."""

    def __init__(self, known, proposed):
        self.known, self.proposed = known, proposed

    def broken(self, goals, problems, sources):
        """Text key to the rules it breaks, each as the message the Writer gets; a goal's `source` failure is keyed `<goal> source`."""
        titles = Counter(goal.get("title", "").strip().lower() for goal in goals.values())
        found = {key: failures for key, goal in goals.items() if (failures := self.goal(goal, titles))}
        found |= {key: failures for key, problem in problems.items() if (failures := self.problem(problem))}
        for key, source in sources.items():
            if not re.search(SOURCE, source or ""):
                found[f"{key} source"] = [f"GOAL/WHY source is {source!r}; give an issue ID, such as CL-294 or #557, or the complaint verbatim in quotes"]
        return found

    def goal(self, goal, titles):
        failures = []
        if titles[goal.get("title", "").strip().lower()] > 1:
            failures.append(f"GOAL/DISTINCT another goal is titled {goal['title']!r}; each goal names an outcome no other goal names")
        if len(goal.get("title", "").split()) > 2:
            failures.append(f"GOAL/TITLE {goal['title']!r}: a goal's title is its direction in one or two words")
        for side in ("problem", "decision"):
            low, high = GOAL_SENTENCES[side]
            if not low <= len(split_sentences(goal.get(side, ""))) <= high:
                failures.append(f"GOAL/FLOW the {side} has {len(split_sentences(goal.get(side, '')))} sentences; write {low} to {high}, one per step")
            failures += self.prose(side, goal.get(side, ""))
        for name in self.proposed:
            if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", plain(goal.get("problem", ""))):
                failures.append(f"GOAL/WHY the problem names the proposed part {name}; open with what the reviewer saw")
        last = plain((split_sentences(goal.get("decision", "")) or [""])[-1])
        vague = re.search(VAGUE, last, re.I)
        if vague and not re.search(r"\d", last):
            failures.append(f"GOAL/GAIN the decision ends on {vague.group(0)!r} with no number; say how much, or what someone can observe")
        elif not re.search(r"\d", last) and goal.get("gain") != "effect":
            failures.append("GOAL/GAIN the decision's last sentence has no number; give one with its unit, or mark `Gain: effect` when it ends on something a person can observe")
        if (nothing_new := re.search(NOTHING_NEW, last, re.I)) and goal.get("gain") == "effect":
            failures.append(f"GOAL/DISTINCT the decision ends on what the design does not add ({nothing_new.group(0)!r}); name an outcome someone gets")
        return failures

    def problem(self, problem):
        failures = []
        for side in ("problem", "decision"):
            count = len(split_sentences(problem.get(side, "")))
            if not 1 <= count <= PAIR_SENTENCES[side]:
                failures.append(f"LEVEL/DECISION the {side} has {count} sentences; write 1 to {PAIR_SENTENCES[side]}")
            if len(words(plain(problem.get(side, "")))) > MAX_LINE_WORDS:
                failures.append(f"LEVEL/DECISION the {side} has {len(words(plain(problem.get(side, ''))))} words; at most {MAX_LINE_WORDS}")
            failures += self.prose(side, problem.get(side, ""))
        return failures

    def prose(self, side, text):
        failures = [f"GOAL/FLOW the {side} joins two steps with ';'; write one sentence per step"] if ";" in "".join(text.split("`")[::2]) else []
        failures += [f"TEXT/SENTENCE the {side} has a sentence of {count} words, at most {SENTENCE_WORDS}: {sentence[:60]!r}" for count, sentence in long_sentences(text)]
        failures += [f"GOAL/FIRST_USE the {side} uses {name}, which is no spec term, no silver term and no part; say what it is, or replace it"
                     for name in unexplained(text, self.known)]
        return failures
