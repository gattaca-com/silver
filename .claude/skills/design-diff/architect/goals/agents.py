"""The Writer's and the Grader's calls, each a fresh `claude -p`. design-goals and evals.py start them the same way."""
import json
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE.parents[1] / "rules.md"
GRADE_ROW = re.compile(r"^\| (Problem|Decision) \| (.*?) \| *(\d+) *\|(?: *(.*?) *\|)?\s*$")


def grades(text):
    """Goal id to its side grades and the notes beside them, read from the Grader's tables."""
    found, goal = {}, None
    for line in text.splitlines():
        if heading := re.match(r"### (\S+)", line):
            goal = heading[1]
        elif goal and (row := GRADE_ROW.match(line)):
            side = row[1].lower()
            found.setdefault(goal, {"notes": {}})[side] = int(row[3])
            if row[4]:
                found[goal]["notes"][side] = row[4].strip()
    return found


def blocks(reply):
    """The Writer's reply, by the id of each `### <id>` heading."""
    return dict(re.findall(r"^### (\S+).*?\n(.*?)(?=^### |\Z)", reply, re.S | re.M))


def goals_table(rows):
    """The Goals table the Grader sees, text only: one (heading, problem, decision) per goal."""
    return "\n".join(f"{heading}\n\n| Side | Text |\n| --- | --- |\n| Problem | {problem} |\n| Decision | {decision} |\n" for heading, problem, decision in rows)


def rule_sections(*names):
    """The sections of design-diff's rules.md that the Writer follows, such as `GOAL`."""
    text = RULES.read_text()
    return "".join(re.search(rf"^## {name}\b.*?(?=^## )", text, re.S | re.M)[0] for name in names)


class AgentError(RuntimeError):
    """A call that did not return a reply; the caller prints it as one line."""


class Agents:
    """Runs `claude -p` with no MCP servers and no skills, from an empty folder, and adds up what each call cost."""

    def __init__(self, claude, model):
        self.claude, self.model = claude, model
        self.home = tempfile.mkdtemp(prefix="goal-agents-home-")
        self.calls = []

    def ask(self, prompt, read=()):
        """One fresh agent. With `read`, the folders it may read with read-only tools; without, no tools at all."""
        tools = ["--tools", "Read,Grep,Glob", "--add-dir", *map(str, read)] if read else ["--tools", ""]
        command = [self.claude, "-p", "--model", self.model, "--no-session-persistence", *tools,
                   "--output-format", "json", "--strict-mcp-config", "--disable-slash-commands"]
        try:
            run = subprocess.run(command, input=prompt, capture_output=True, text=True, cwd=self.home, timeout=1800)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise AgentError(f"{self.claude} did not run: {error}")
        if run.returncode:
            raise AgentError(f"{self.claude} exited {run.returncode}: {(run.stderr or run.stdout).strip()[:500]}")
        try:
            reply = json.loads(run.stdout)
        except json.JSONDecodeError:
            raise AgentError(f"{self.claude} replied with no JSON: {run.stdout[:500]}")
        if reply.get("is_error"):
            raise AgentError(f"{self.claude} failed: {str(reply.get('result'))[:500]}")
        self.calls.append(reply)
        return reply["result"]

    def grade(self, table):
        """The Grader sees the Goals table and its rules, nothing else."""
        rules = (HERE / "grader.md").read_text()
        return self.ask(f"{rules}\n\nGrade these goals. Reply with only the output the rules describe.\n\n{table}")

    def usage(self):
        if not self.calls:
            return None
        tokens = sum(sum(c.get("usage", {}).get(k, 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens")) for c in self.calls)
        return f"${sum(c.get('total_cost_usd', 0) for c in self.calls):.2f}, {tokens / 1000:.0f}k tokens"
