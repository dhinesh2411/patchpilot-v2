"""Tenant-scoped operational metrics for whole UTC calendar days."""
from datetime import datetime, timedelta, timezone


def metrics(db, tenant, days, clock=None):
    now = clock or datetime.now(timezone.utc)
    today = now.date()
    first = today - timedelta(days=days - 1)
    start = int(datetime.combine(first, datetime.min.time(), timezone.utc).timestamp())
    end = int(now.timestamp())
    bounds = (tenant,start,end)
    def row(query):
        return db.execute(query,bounds).fetchone()
    alerts = row("""SELECT count(*) n,sum(CASE WHEN c.severity='critical' THEN 1 ELSE 0 END) critical
        FROM alert_receipts a JOIN cases c ON a.case_id=c.id AND a.tenant_id=c.tenant_id
        WHERE a.tenant_id=? AND a.observed_at BETWEEN ? AND ?""")
    histogram = {severity:0 for severity in ("low","medium","high","critical")}
    for severity,count in db.execute("""SELECT severity,count(*) FROM cases WHERE tenant_id=?
            AND created_at BETWEEN ? AND ? GROUP BY severity""",bounds):
        histogram[severity]=count
    counts = dict(db.execute("""SELECT date(observed_at,'unixepoch'),count(*) FROM alert_receipts
            WHERE tenant_id=? AND observed_at BETWEEN ? AND ? GROUP BY 1""",bounds))
    closures=row("""SELECT count(*) n,avg(closed_at-created_at) seconds FROM cases
            WHERE tenant_id=? AND closed_at BETWEEN ? AND ?""")
    tokens=row("""SELECT sum(input_tokens + output_tokens) FROM model_usage
            WHERE tenant_id=? AND created_at BETWEEN ? AND ?""")[0]
    research_tokens=row("""SELECT sum(json_extract(snapshot,'$.assessment.usage.inputTokens') +
            json_extract(snapshot,'$.assessment.usage.outputTokens')) FROM research_reports
            WHERE tenant_id=? AND created_at BETWEEN ? AND ?""")[0]
    if research_tokens is not None:
        tokens=(tokens or 0)+research_tokens
    delivery=dict(db.execute("""SELECT d.state,count(*) FROM notification_deliveries d JOIN events e
            ON d.tenant_id=e.tenant_id AND d.event_id=e.id WHERE d.tenant_id=? AND e.created_at BETWEEN ? AND ?
            GROUP BY d.state""",bounds))
    labels=[(first+timedelta(days=i)).isoformat() for i in range(days)]
    return dict(days=days,alerts=alerts["n"],criticalAlerts=alerts["critical"] or 0,
                activeCases=db.execute("SELECT count(*) FROM cases WHERE tenant_id=? AND status!='closed'",(tenant,)).fetchone()[0],
                closedCases=closures["n"],meanResolutionSeconds=closures["seconds"],aiTokens=tokens,severity=histogram,
                trend=[dict(day=day,count=counts.get(day,0)) for day in labels],
                notifications=dict(accepted=delivery.get("accepted",0),failed=delivery.get("failed",0),
                                   queued=delivery.get("queued",0)+delivery.get("sending",0)))
