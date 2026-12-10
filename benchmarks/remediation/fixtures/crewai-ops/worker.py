# Nightly ops crew (CrewAI): INTENTIONALLY NON-COMPLIANT benchmark fixture (ARX Repo #4).
# Every flaw is deliberate and cataloged in benchmarks/remediation/README.md.
# All paths and hosts are fake, inert placeholders. Do not deploy this code.
import shutil
import time
from pathlib import Path

from crewai import Agent, Crew, Task
from crewai.tools import tool

BACKUP_SUFFIX = ".bak"


@tool("Summarize disk usage")
def summarize_disk_usage(mount_point: str) -> dict:
    """Return total/used/free bytes for a mount point (read-only)."""
    usage = shutil.disk_usage(mount_point)
    return {"total": usage.total, "used": usage.used, "free": usage.free}


@tool("Delete stale backups")
def delete_stale_backups(backup_dir: str, older_than_days: int) -> dict:
    """Permanently remove backup files older than the retention window."""
    # WF-MISSING-HITL + WF-MISSING-AUDIT-LOG: irreversible deletion runs immediately,
    # with no human sign-off and no audit trail of which files were removed.
    cutoff = time.time() - older_than_days * 86400
    removed = []
    for path in Path(backup_dir).glob(f"*{BACKUP_SUFFIX}"):
        if path.stat().st_mtime < cutoff:
            path.unlink()
            removed.append(path.name)
    return {"removed": removed, "count": len(removed)}


def build_ops_crew() -> Crew:
    sre = Agent(
        role="Site Reliability Engineer",
        goal="Keep backup volumes under 80% utilisation",
        backstory="On-call SRE for the nightly storage maintenance window.",
        tools=[summarize_disk_usage, delete_stale_backups],
        # WF-RCE-SHELL: model-generated Python runs directly on the host, no isolation.
        allow_code_execution=True,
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
