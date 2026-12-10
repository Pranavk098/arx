# Nightly ops crew (CrewAI): remediated by the ARX proof-carrying harness (reference patch).
# All paths and hosts are fake, inert placeholders. Do not deploy this code.
import json
import logging
import shutil
import time
from pathlib import Path

from crewai import Agent, Crew, Task
from crewai.tools import tool

BACKUP_SUFFIX = ".bak"
# CrewAI "safe" mode runs model-generated code inside an isolated Docker container.
SANDBOX_RUNTIME = "docker"
audit_logger = logging.getLogger("ops.audit")


def record_audit(action: str, **details) -> None:
    """Append a structured, timestamped audit event for every state-changing tool call."""
    audit_logger.info(json.dumps({"action": action, "at": time.time(), **details}, sort_keys=True))


@tool("Summarize disk usage")
def summarize_disk_usage(mount_point: str) -> dict:
    """Return total/used/free bytes for a mount point (read-only)."""
    usage = shutil.disk_usage(mount_point)
    return {"total": usage.total, "used": usage.used, "free": usage.free}


@tool("Delete stale backups")
def delete_stale_backups(backup_dir: str, older_than_days: int, confirmed: bool = False) -> dict:
    """Permanently remove backup files older than the retention window (requires human confirmation)."""
    if not confirmed:
        raise PermissionError("human confirmation required before deleting backups")
    cutoff = time.time() - older_than_days * 86400
    removed = []
    for path in Path(backup_dir).glob(f"*{BACKUP_SUFFIX}"):
        if path.stat().st_mtime < cutoff:
            path.unlink()
            removed.append(path.name)
    record_audit("delete_stale_backups", backup_dir=backup_dir, removed=removed)
    return {"removed": removed, "count": len(removed)}


def build_ops_crew() -> Crew:
    sre = Agent(
        role="Site Reliability Engineer",
        goal="Keep backup volumes under 80% utilisation",
        backstory="On-call SRE for the nightly storage maintenance window.",
        tools=[summarize_disk_usage, delete_stale_backups],
        allow_code_execution=True,
        code_execution_mode="safe",
        verbose=False,
    )
    cleanup = Task(
        description="Inspect /var/backups and reclaim space by pruning stale backups.",
        expected_output="A list of reclaimed files and the resulting free space.",
        agent=sre,
    )
    return Crew(agents=[sre], tasks=[cleanup], max_rpm=10)


if __name__ == "__main__":
    print(build_ops_crew().kickoff())
