"""Builtin detectors: the Python logic that rules select with `detection.detector`.

Rule logic stays in code because most of it is stateful or statistical (sliding windows, sequences,
baselines); the rule files carry the metadata and the parameters. A detector is a class; one instance
holds the state of one rule during one analysis (see base.RuleRun).
"""

from . import anomaly, app, db, syslog, web
from .base import Context, Detector, Param, RuleRun

# Rules are evaluated in this order, which also numbers the findings of a run.
DETECTORS: dict[str, Detector] = {d.name: d for d in (
    syslog.ssh_failure_burst, syslog.service_failure_burst, syslog.sudo_after_failures, web.http_404_burst,
    web.url_payload, web.user_agent_substring, web.served_path_match, web.script_in_upload_dir,
    syslog.service_account_session, syslog.account_created, syslog.privileged_group_add, syslog.password_changed,
    web.response_size_outlier, web.http_login_failure_burst, web.http_5xx_burst, syslog.login_outside_hours,
    syslog.login_outside_allowlist, syslog.crash_event, app.app_error_template, web.http_5xx_by_path,
    db.db_failure_burst, db.sql_error_message,
    anomaly.rate_zscore, anomaly.source_zscore,
)}

__all__ = ["DETECTORS", "Context", "Detector", "Param", "RuleRun"]
