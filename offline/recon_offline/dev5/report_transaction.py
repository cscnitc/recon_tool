"""Recover interrupted changes to the tool's managed report files."""
import json
import os
import shutil


JOURNAL = ".report-recovery"
WORK_PREFIX = ".recon-report-work-"


def _sync_directory(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def recover_report(destination, names, stage):
    """Roll back an unfinished publication while holding the report lock."""
    journal = destination / JOURNAL
    if not journal.exists() and not journal.is_symlink():
        return
    if journal.is_symlink():
        raise ValueError(f"report recovery directory cannot be a symbolic link: {journal}")
    try:
        state = json.loads((journal / "files.json").read_bytes())
        previous = state["files"]
        work_name = state["work"]
        if (not isinstance(work_name, str) or not work_name.startswith(WORK_PREFIX)
                or "/" in work_name):
            raise ValueError("invalid report work directory")
        if (not isinstance(previous, list) or not all(isinstance(name, str) and name in names
                                                     for name in previous)):
            raise ValueError("invalid backup file list")
        for name in previous:
            if not (journal / name).exists() and not (journal / name).is_symlink():
                raise ValueError(f"missing backup for {name}")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise ValueError(f"cannot recover previous report from {journal}: {exc}") from exc
    (destination / "run-meta.json").unlink(missing_ok=True)
    for name in names:  # Restore the manifest last.
        output = destination / name
        if name in previous:
            restored = stage / f".restore-{name}"
            os.link(journal / name, restored, follow_symlinks=False)
            os.replace(restored, output)
        else:
            output.unlink(missing_ok=True)
    _sync_directory(destination)
    retired = stage / ".restored"
    os.replace(journal, retired)
    _sync_directory(destination)
    shutil.rmtree(retired)
    old_work = destination / work_name
    if old_work != stage and old_work.is_dir() and not old_work.is_symlink():
        shutil.rmtree(old_work)


def publish_report(destination, names, stage):
    """Install a staged bundle with a durable backup and a final manifest."""
    previous = []
    backup = stage / ".previous"
    backup.mkdir()
    for name in names:
        output = destination / name
        if output.exists() or output.is_symlink():
            os.link(output, backup / name, follow_symlinks=False)
            previous.append(name)
        with (stage / name).open("rb") as stream:
            os.fsync(stream.fileno())
    with (backup / "files.json").open("w", encoding="utf-8") as stream:
        json.dump({"files": previous, "work": stage.name}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    _sync_directory(backup)
    journal = destination / JOURNAL
    retired = stage / ".committed"
    os.replace(backup, journal)
    try:
        _sync_directory(destination)
        (destination / "run-meta.json").unlink(missing_ok=True)
        for name in names:
            (stage / name).replace(destination / name)
        _sync_directory(destination)
        os.replace(journal, retired)
        _sync_directory(destination)
    except (OSError, KeyboardInterrupt):
        if retired.is_dir():
            os.replace(retired, journal)
        recover_report(destination, names, stage)
        raise
