#!/usr/bin/env python3
"""Exhaust finite state graphs and report deterministic shortest witnesses."""

import argparse
from collections import Counter, deque
from dataclasses import dataclass, fields, replace
from typing import Callable, Optional, Union


@dataclass(frozen=True)
class Event:
    name: str
    agents: tuple[str, ...] = ()

    def __str__(self):
        return f"{self.name}({','.join(self.agents)})" if self.agents else self.name


def step(name, state, *agents):
    return Event(name, agents), state


@dataclass(frozen=True)
class Payload:
    revision: int
    extra: bool = False


@dataclass(frozen=True)
class Store:
    live: Optional[Payload]
    primary: Optional[Payload] = None
    backup: Optional[Payload] = None
    phase: str = "idle"
    damage: str = ""
    staged: Optional[Payload] = None
    prior_backup: Optional[Payload] = None
    reader: Optional[Payload] = None
    reader_linked: bool = False


STORE_INIT = (Store(Payload(0)), Store(Payload(1), Payload(1), Payload(0)))


def store_next(state, alias_reader):
    if state.phase == "offline":
        if state.primary is None:
            yield step("reopen-defaults", replace(state, phase="idle", live=Payload(0)))
        elif not state.damage:
            yield step("reopen-primary", replace(state, phase="idle", live=state.primary))
            for kind in ("syntax", "type"):
                yield step(f"damage-{kind}", replace(state, damage=kind))
        elif state.backup is not None:
            # A syntax error is rejected before decoding. A type error can leave
            # a decoded map entry that the backup's non-nil map does not clear.
            live = replace(state.backup, extra=True) if state.damage == "type" else state.backup
            yield step("reopen-backup", replace(state, phase="idle", live=live,
                                                primary=state.backup, damage=""))
        return

    # Kernel survives this process stop. Temporary files are outside the projection.
    yield step("stop-process", Store(None, state.primary, state.backup, phase="offline"))
    if state.phase == "temp":
        yield step("abort-before-backup", replace(state, phase="idle", staged=None, prior_backup=None))
        yield step("backup-ready", replace(state, phase="backup",
                                           backup=state.primary or state.backup))
        return
    if state.phase == "backup":
        yield step("abort-primary", replace(state, phase="idle", staged=None, prior_backup=None))
        yield step("rename-primary", replace(state, phase="renamed", primary=state.staged))
        return
    if state.phase == "renamed":
        still_linked = state.reader_linked and state.live == state.staged
        yield step("publish", replace(state, phase="idle", live=state.staged, staged=None,
                                      prior_backup=None, reader_linked=still_linked))
        return

    revision = replace(state.live, revision=(state.live.revision + 1) % 3)
    yield step("abort-callback", state)
    yield step("volatile-update", replace(state, live=revision, reader_linked=False))
    yield step("stage-update", replace(state, phase="temp", staged=revision,
                                       prior_backup=state.backup))
    yield step("stage-save", replace(state, phase="temp", staged=state.live,
                                     prior_backup=state.backup))
    yield step("take-snapshot", replace(state, reader=state.live, reader_linked=alias_reader))
    if state.reader is not None:
        edited = replace(state.reader, extra=not state.reader.extra)
        yield step("edit-snapshot", replace(state, reader=edited,
                                            live=edited if state.reader_linked else state.live))


AGENTS = ("A", "B")
AGENT_INDEX = {agent: index for index, agent in enumerate(AGENTS)}
SELECTIONS = (("A",), ("B",), ("A", "A"), ("A", "B"), ("B", "A"))


@dataclass(frozen=True)
class Row:
    status: str
    version: int


@dataclass(frozen=True)
class Lifecycle:
    current: int = 0
    registered: tuple[str, ...] = AGENTS
    targets: tuple[str, ...] = AGENTS
    issue: str = "pending"
    task: str = ""
    issue_worker: bool = False
    deploy: str = "idle"
    rows: tuple[Optional[Row], ...] = (None, None)
    selected: tuple[str, ...] = ()
    todo: tuple[str, ...] = ()
    attempt_version: int = 0

    def row(self, agent):
        return self.rows[AGENT_INDEX[agent]]

    def with_row(self, agent, row):
        return tuple(row if key == agent else self.row(key) for key in AGENTS)


LIFECYCLE_INIT = (Lifecycle(), Lifecycle(current=1, issue="success"))


def complete(state, agents):
    return bool(state.current and agents) and all(
        state.row(agent) == Row("success", state.current) for agent in agents
    )


def issue_next(state, skip_deploy_guard):
    if state.task:
        yield step("duplicate-issue", state)
    elif state.deploy == "running" and not skip_deploy_guard:
        yield step("reject-issue-during-deploy", state)
    else:
        for kind in ("issue", "renew") if state.current else ("issue",):
            yield step(f"claim-{kind}", replace(state, issue="running", task=kind,
                                                 issue_worker=True))
        yield step("claim-issue-unpersisted", state)

    if state.issue_worker:
        if state.current < 2:
            yield step("publish-issue", replace(state, current=state.current + 1, issue="success",
                                                task="", issue_worker=False, rows=(None, None)))
        yield step("finish-issue-failed", replace(state, issue="failed", task="", issue_worker=False))
        yield step("finish-issue-unpersisted", replace(state, issue_worker=False))


def claim_deploy(state, name, request, selected):
    rows = tuple(Row("running", previous.version if previous else 0) if agent in selected else previous
                 for agent, previous in zip(AGENTS, state.rows))
    return step(name, replace(state, deploy="running", rows=rows, selected=selected, todo=selected), *request)


def deploy_next(state):
    if not state.current:
        yield step("reject-deploy-no-current", state)
    elif state.issue == "running":
        yield step("reject-deploy-during-issue", state)
    elif not state.targets:
        yield step("reject-deploy-no-targets", state)
    elif state.deploy == "running":
        yield step("duplicate-deploy", state)
    else:
        yield claim_deploy(state, "claim-all", state.targets, state.targets)
        yield step("reject-selection", state)
        for request in SELECTIONS:
            if all(agent in state.targets and agent in state.registered for agent in request):
                yield claim_deploy(state, "claim-selected", request, tuple(dict.fromkeys(request)))
            else:
                yield step("reject-selection", state, *request)
        yield step("claim-deploy-unpersisted", state)

    if state.todo:
        agent, *rest = state.todo
        advanced = replace(state, todo=tuple(rest), attempt_version=0)
        if state.attempt_version:
            for status in ("success", "failed"):
                row = Row(status, state.attempt_version)
                yield step(f"record-{status}", replace(advanced, rows=state.with_row(agent, row)), agent)
            yield step("record-unpersisted", advanced, agent)
        elif agent in state.registered:
            yield step("read-attempt", replace(state, attempt_version=state.current), agent)
        else:
            yield step("record-missing-agent", replace(advanced, rows=state.with_row(agent, Row("failed", 0))), agent)
            yield step("record-unpersisted", advanced, agent)
    elif state.selected:
        cleared = replace(state, selected=())
        summary = "success" if complete(state, state.selected) else "failed"
        yield step("finish-deploy", replace(cleared, deploy=summary))
        yield step("finish-deploy-unpersisted", cleared)


def lifecycle_next(state, skip_deploy_guard):
    yield from issue_next(state, skip_deploy_guard)
    yield from deploy_next(state)
    for agent in state.registered:
        yield step("delete-agent", replace(state,
                                           registered=tuple(key for key in state.registered if key != agent),
                                           targets=tuple(key for key in state.targets if key != agent),
                                           rows=state.with_row(agent, None)), agent)
    if state.issue == "running" or state.deploy == "running":
        running_deploy = state.deploy == "running"
        rows = tuple(replace(row, status="failed") if running_deploy and row and row.status == "running"
                     else row for row in state.rows)
        yield step("restart", replace(state, issue="failed" if state.issue == "running" else state.issue,
                                      task="", issue_worker=False, deploy="failed" if running_deploy else state.deploy,
                                      rows=rows, selected=(), todo=(), attempt_version=0))


@dataclass(frozen=True)
class Rule:
    name: str
    predicate: Callable
    expected: Optional[int] = None
    mutated: Optional[int] = None
    classification: str = "baseline"


def arc(names, predicate):
    """Lift a pre/post condition over the named transitions, including self-loops."""
    return lambda before, event, after: event.name not in names or predicate(before, event, after)


def inv(predicate):
    return lambda _before, _event, after: predicate(after)


STORE_RULES = (
    Rule("S1 snapshot edits preserve live and disk",
         arc(("edit-snapshot",), lambda b, _, a: (a.live, a.primary, a.backup) == (b.live, b.primary, b.backup)),
         mutated=2, classification="negative control"),
    Rule("S2 a failed commit preserves live and primary",
         arc(("abort-callback", "abort-before-backup", "abort-primary"),
             lambda b, _, a: (a.live, a.primary) == (b.live, b.primary))),
    Rule("S3 a successful commit publishes the renamed payload",
         arc(("publish",), lambda b, _, a: a.live == b.staged == a.primary == b.primary)),
    Rule("S4 a volatile update leaves both disk snapshots unchanged",
         arc(("volatile-update",), lambda b, _, a: (a.primary, a.backup) == (b.primary, b.backup))),
    Rule("S5 reopening an undamaged primary uses that payload",
         arc(("reopen-primary",), lambda b, _, a: a.live == a.primary == b.primary)),
    Rule("S6 fallback promotes the backup payload to primary",
         arc(("reopen-backup",), lambda b, _, a: a.primary == b.backup == a.backup)),
    Rule("S7 fallback loads exactly the backup into memory",
         arc(("reopen-backup",), lambda b, _, a: a.live == b.backup), expected=3),
    Rule("S8 failed primary promotion rewinds the backup too",
         arc(("abort-primary",), lambda b, _, a: a.backup == b.prior_backup),
         expected=3, classification="stronger than contract"),
    Rule("S9 renaming the primary does not publish live state",
         arc(("rename-primary",), lambda b, _, a: a.live == b.live and a.primary == b.staged
             and a.backup == b.backup)),
    Rule("S10 process stop loses live state while preserving visible disk files",
         arc(("stop-process",), lambda b, _, a: a.live is None and (a.primary, a.backup) == (b.primary, b.backup))),
)


def claimed_selection(before, event, after):
    requested = set(event.agents)
    if set(after.selected) != requested:
        return False
    first_positions = [event.agents.index(agent) for agent in after.selected]
    return (after.targets == before.targets and after.selected == after.todo
            and len(after.selected) == len(requested) and first_positions == sorted(first_positions)
            and requested <= set(before.targets) & set(before.registered)
            and all(after.row(agent) is not None and after.row(agent).status == "running" for agent in requested)
            and all(after.row(agent) == before.row(agent) for agent in AGENTS if agent not in requested))


def finished_selection(before, _event, after):
    up_to_date = {agent for agent, row in zip(AGENTS, before.rows)
                  if row and row.status == "success" and row.version == before.current}
    expected_success = bool(before.current and before.selected) and set(before.selected) <= up_to_date
    expected_summary = "success" if expected_success else "failed"
    return not before.todo and not after.selected and after.deploy == expected_summary


def restart_clears_claims(before, _event, after):
    return (after.issue == ("failed" if before.issue == "running" else before.issue)
            and after.deploy == ("failed" if before.deploy == "running" else before.deploy)
            and not after.task and not after.selected and not after.todo and not after.attempt_version
            and (before.deploy != "running" or all(row is None or row.status != "running" for row in after.rows)))


LIFECYCLE_RULES = (
    Rule("L1 issue and deploy claims are mutually exclusive",
         inv(lambda s: not (s.issue == "running" and s.deploy == "running")),
         mutated=2, classification="negative control"),
    Rule("L2 duplicate claims and rejected selections preserve state",
         arc(("duplicate-issue", "duplicate-deploy", "reject-selection", "claim-issue-unpersisted",
              "claim-deploy-unpersisted", "reject-deploy-no-current", "reject-deploy-no-targets",
              "reject-deploy-during-issue", "reject-issue-during-deploy"), lambda b, _, a: a == b)),
    Rule("L3 a selected claim captures just the requested eligible set",
         arc(("claim-selected",), claimed_selection)),
    Rule("L4 queue results advance one item and only write that row",
         arc(("record-success", "record-failed", "record-missing-agent", "record-unpersisted"),
             lambda b, e, a: e.agents == b.todo[:1] and a.todo == b.todo[1:]
             and a.selected == b.selected and not a.attempt_version
             and all(a.row(agent) == b.row(agent) for agent in AGENTS if agent not in e.agents))),
    Rule("L5 committed deploy summary uses the claimed set and current version",
         arc(("finish-deploy",), finished_selection)),
    Rule("L6 issue publish advances the version and clears deployment rows",
         arc(("publish-issue",), lambda b, _, a: a.current == b.current + 1 and not a.task
             and not a.issue_worker and a.issue == "success" and a.rows == (None, None)
             and a.deploy == b.deploy)),
    Rule("L7 committed restart recovery clears running claims",
         arc(("restart",), restart_clears_claims)),
    Rule("L8 deployment rows only refer to registered agents",
         inv(lambda s: all(s.row(agent) is None for agent in AGENTS if agent not in s.registered)),
         expected=3),
    Rule("L9 a running issue always has a live owner",
         inv(lambda s: s.issue != "running" or s.issue_worker), expected=2),
    Rule("L10 a running deployment always has a live owner",
         inv(lambda s: s.deploy != "running" or bool(s.selected)), expected=4),
    Rule("L11 normal finish leaves no running rows in the claimed set",
         arc(("finish-deploy",), lambda b, _, a: all(a.row(agent) is None or a.row(agent).status != "running"
                                                     for agent in b.selected)), expected=4),
    Rule("L12 successful summary means every configured target is current",
         arc(("finish-deploy",), lambda _, __, a: a.deploy != "success" or complete(a, a.targets)),
         expected=4, classification="stronger than contract"),
)


@dataclass(frozen=True)
class Model:
    version: str
    bounds: str
    initial: tuple[Union[Store, Lifecycle], ...]
    successors: Callable
    rules: tuple[Rule, ...]
    mutation: str


MODELS = {
    "store": Model("1.0", "one Store; revisions 0..2; one optional map key and reader; one writer; two seeds",
                   STORE_INIT, store_next, STORE_RULES, "return an aliased reader"),
    "lifecycle": Model("1.0", "one certificate; two agents; versions none/v1/v2; one worker slot per kind; two seeds",
                       LIFECYCLE_INIT, lifecycle_next, LIFECYCLE_RULES, "omit deploy guard on issue claim"),
}


def trace(predecessor, before, event, after):
    edges = [(before, event, after)] if before is not None else []
    current = before if before is not None else after
    while predecessor[current] is not None:
        parent, action = predecessor[current]
        edges.append((parent, action, current))
        current = parent
    return current, tuple(reversed(edges))


def explore(model, mutated):
    initial = set(model.initial)
    predecessor = dict.fromkeys(model.initial)
    frontier = deque(model.initial)
    targets = set()
    actions = Counter()
    depths = dict.fromkeys(model.initial, 0)
    witnesses = {}
    initial_event = Event("init")
    for state in model.initial:
        for rule in model.rules:
            if rule.name not in witnesses and not rule.predicate(None, initial_event, state):
                witnesses[rule.name] = trace(predecessor, None, initial_event, state)

    while frontier:
        before = frontier.popleft()
        for event, after in model.successors(before, mutated):
            actions[event.name] += 1
            targets.add(after)
            if after not in predecessor:
                predecessor[after] = (before, event)
                depths[after] = depths[before] + 1
                frontier.append(after)
            # Check the edge even if this successor was previously reached.
            for rule in model.rules:
                if rule.name not in witnesses and not rule.predicate(before, event, after):
                    witnesses[rule.name] = trace(predecessor, before, event, after)

    reached = set(predecessor)
    closed = reached == initial | targets and all(depths[state] == 0 for state in initial)
    print(f"  reachable={len(reached)} init={len(initial)} next_targets={len(targets)} "
          f"init_only={len(initial - targets)} edges={sum(actions.values())} max_depth={max(depths.values())} "
          f"R=Init∪Next(R)={'PASS' if closed else 'FAIL'}")
    print("  covered actions: " + ", ".join(sorted(actions)))
    return reached, witnesses, closed


def report(model, witnesses, mutated):
    matched = True
    for rule in model.rules:
        expected = rule.mutated if mutated and rule.mutated is not None else rule.expected
        witness = witnesses.get(rule.name)
        observed = len(witness[1]) if witness is not None else None
        status = "PASS" if observed is None else f"COUNTEREXAMPLE length={observed} ({rule.classification})"
        if expected != observed:
            status += f" UNEXPECTED (expected {'PASS' if expected is None else expected})"
            matched = False
        print(f"  {rule.name}: {status}")
        if witness is not None:
            initial, edges = witness
            print(f"    0. {initial}")
            for index, (before, event, after) in enumerate(edges, 1):
                changes = ", ".join(f"{field.name}={getattr(after, field.name)!r}" for field in fields(after)
                                    if getattr(before, field.name) != getattr(after, field.name))
                print(f"    {index}. {event}: {changes or '(unchanged)'}")
    return matched


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", choices=tuple(MODELS), help="check just one model")
    arguments = parser.parse_args()
    success = True
    for name in (arguments.model,) if arguments.model else MODELS:
        model = MODELS[name]
        print(f"{name} v{model.version} | {model.bounds}")
        print(" BASELINE")
        baseline, witnesses, closed = explore(model, mutated=False)
        success = report(model, witnesses, mutated=False) and closed and success
        print(f" NEGATIVE CONTROL: {model.mutation}")
        mutation, witnesses, closed = explore(model, mutated=True)
        success = report(model, witnesses, mutated=True) and closed and success
        print(f"  R comparison: shared={len(baseline & mutation)} "
              f"baseline_only={len(baseline - mutation)} mutation_only={len(mutation - baseline)}")
    print("Expected outcomes matched." if success else "Unexpected verification outcome.")
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
