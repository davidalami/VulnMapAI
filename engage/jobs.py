"""Recovery of background jobs that a server restart cut short.

Discovery and module runs live in threads of the server process, but their job records are saved
with the engagement. After a restart no thread exists for a job still recorded as `running`, so it
would show as in progress forever. Those jobs are marked `interrupted`, which the client offers to
retry. Nothing is restarted here: a scan or a module launch is always the operator's decision.
"""

from __future__ import annotations

from orchestration.run_store import fail_unfinished_run, run_directory

INTERRUPTED = 'interrupted'

DISCOVERY_MESSAGE = 'The server stopped while this scan was running. No results were imported.'
MODULE_MESSAGE = ('The server stopped while this module was running. It may already have reached the '
                  'target, so check the target before running it again.')
SCAN_MESSAGE = 'The server stopped while this scan was running. No results were imported.'


def recover_interrupted_jobs(ctx, report_root=None):
    """
    Marks every job left `running` by an earlier process as `interrupted`.

    Call this before the process starts any job of its own, and only in the process that serves
    the workspace: another process may own jobs that are genuinely running.

    Args:
        ctx (Context): The loaded store.
        report_root (Path): The directory holding scan runs, or None to leave run records alone.

    Returns:
        int: How many jobs were marked.
    """
    recovered = 0
    for doc in ctx.db['engagements'].values():
        for collection, message in (('discoveries', DISCOVERY_MESSAGE), ('scans', SCAN_MESSAGE),
                                    ('moduleRuns', MODULE_MESSAGE)):
            for job in (doc.get(collection) or {}).values():
                if job.get('status') != 'running':
                    continue
                job.update(status=INTERRUPTED, stage='Interrupted',
                           error={'code': INTERRUPTED, 'message': message})
                recovered += 1
                if report_root is not None and job.get('runId'):
                    fail_run(report_root, job['runId'])
    if recovered:
        print('[engage] marked {} unfinished job(s) as interrupted'.format(recovered))
        ctx.save()
    return recovered


def fail_run(report_root, run_id):
    """
    Marks one run as failed when it is still `running` and can be written.

    A run record that cannot be updated is reported and otherwise ignored, so this never hides the
    error that ended the scan.

    Args:
        report_root (Path): The directory holding scan runs.
        run_id (str): Run directory name.
    """
    try:
        fail_unfinished_run(run_directory(report_root, run_id))
    except (OSError, ValueError) as error:
        print('[engage] could not mark run {} as failed: {}'.format(run_id, error))
