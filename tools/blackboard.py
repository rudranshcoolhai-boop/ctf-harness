from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

Stage = Literal["recon", "poc", "leak", "primitive", "exploit", "solved"]
NodeStatus = Literal["open", "verified", "rejected"]
Category = Literal["pwn", "rev", "pcap", "crypto", "web", "misc"]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class TargetInfo(BaseModel):
    binary_path: str | None = None
    arch: str | None = None
    protections: list[str] = Field(default_factory=list)
    libc_path: str | None = None
    ld_path: str | None = None
    remote: str | None = None
    web_url: str | None = None
    soft404_baseline: dict[str, Any] | None = None
    recommended_skills: list[str] = Field(default_factory=list)
    available_tools: list[str] = Field(default_factory=list)


class VerifiedFact(BaseModel):
    id: str
    stage: Stage
    claim: str
    proof_script: str
    observed_output: str
    timestamp: str = Field(default_factory=utc_now)


class ChallengeState(BaseModel):
    challenge_name: str = "unnamed"
    category: Category = "pwn"
    target: TargetInfo = Field(default_factory=TargetInfo)
    stage: Stage = "recon"
    verified_facts: list[VerifiedFact] = Field(default_factory=list)
    active_subgoal: str = "Complete initial triage and identify target vulnerability"
    last_good_commit: str = ""


class GraphNode(BaseModel):
    id: str
    parent_id: str | None = None
    hypothesis: str
    status: NodeStatus = "open"
    reason: str = ""
    artifact_refs: list[str] = Field(default_factory=list)
    updated_at: str = Field(default_factory=utc_now)


class ExplorationGraph(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)


def _atomic_write(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(data, encoding="utf-8")
    os.replace(tmp, path)


def load_state(work_dir: Path) -> ChallengeState:
    p = work_dir / "state.json"
    if not p.exists():
        return ChallengeState(challenge_name=work_dir.name)
    return ChallengeState.model_validate_json(p.read_text(encoding="utf-8"))


def save_state(work_dir: Path, state: ChallengeState) -> None:
    _atomic_write(work_dir / "state.json", state.model_dump_json(indent=2) + "\n")


def load_graph(work_dir: Path) -> ExplorationGraph:
    p = work_dir / "graph.json"
    if not p.exists():
        return ExplorationGraph()
    return ExplorationGraph.model_validate_json(p.read_text(encoding="utf-8"))


def save_graph(work_dir: Path, graph: ExplorationGraph) -> None:
    _atomic_write(work_dir / "graph.json", graph.model_dump_json(indent=2) + "\n")


def upsert_graph_node(
    work_dir: Path,
    node_id: str,
    hypothesis: str,
    status: NodeStatus = "open",
    reason: str = "",
    parent_id: str | None = None,
    artifact_refs: list[str] | None = None,
) -> GraphNode:
    graph = load_graph(work_dir)
    for existing in graph.nodes:
        if existing.id == node_id:
            existing.hypothesis = hypothesis or existing.hypothesis
            existing.status = status
            if reason:
                existing.reason = reason
            if artifact_refs:
                existing.artifact_refs = sorted(set(existing.artifact_refs + artifact_refs))
            existing.updated_at = utc_now()
            save_graph(work_dir, graph)
            return existing
    node = GraphNode(
        id=node_id,
        parent_id=parent_id,
        hypothesis=hypothesis,
        status=status,
        reason=reason,
        artifact_refs=artifact_refs or [],
    )
    graph.nodes.append(node)
    save_graph(work_dir, graph)
    return node


def compact_blackboard_summary(work_dir: Path) -> str:
    state = load_state(work_dir)
    graph = load_graph(work_dir)
    payload = {
        "state": state.model_dump(),
        "open_or_rejected_hypotheses": [
            n.model_dump() for n in graph.nodes if n.status in ("open", "rejected")
        ],
    }
    return json.dumps(payload, indent=2)
