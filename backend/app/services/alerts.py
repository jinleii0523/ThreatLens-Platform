from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Alert, AlertRule, Incident, IncidentAlert, IncidentIndicator, IncidentTimeline, Indicator, User
from app.services.scoring import severity_label_for_score

ALLOWED_ALERT_STATUSES = ("new", "acknowledged", "in_progress", "resolved", "closed")


def evaluate_alert_rules_for_indicator(
    db: Session,
    indicator: Indicator,
    feed_slug: str = "manual",
) -> List[Alert]:
    """Evaluate all enabled alert rules against an indicator and raise/update alerts."""
    if indicator.status in ("whitelisted", "expired"):
        return []

    rules = db.execute(select(AlertRule).where(AlertRule.enabled.is_(True))).scalars().all()
    raised: List[Alert] = []

    for rule in rules:
        if indicator.severity_score < rule.min_severity:
            continue
        if rule.indicator_types and indicator.type not in rule.indicator_types:
            continue
        if rule.categories and indicator.category not in rule.categories:
            continue
        if rule.feed_slugs and feed_slug not in rule.feed_slugs:
            continue

        # Avoid duplicating open alerts for the same (indicator, rule)
        existing = db.execute(
            select(Alert).where(
                Alert.indicator_id == indicator.id,
                Alert.rule_id == rule.id,
                Alert.status.in_(["new", "acknowledged", "in_progress"]),
            )
        ).scalar_one_or_none()

        sev_label = severity_label_for_score(indicator.severity_score)
        if existing is not None:
            existing.severity_score = indicator.severity_score
            existing.severity_label = sev_label
            existing.correlation_count = indicator.sightings_count
            raised.append(existing)
            continue

        alert = Alert(
            title=f"[{sev_label.upper()}] {indicator.type.upper()} {indicator.value} ({indicator.category})",
            description=(
                f"Rule '{rule.name}' triggered for {indicator.value} "
                f"(score {indicator.severity_score}/100, sightings {indicator.sightings_count})."
            ),
            indicator_id=indicator.id,
            rule_id=rule.id,
            severity_score=indicator.severity_score,
            severity_label=sev_label,
            status="new",
            assignee_id=rule.route_to_user_id,
            correlation_count=indicator.sightings_count,
            extra_metadata={"feed_slug": feed_slug, "tlp": indicator.tlp},
        )
        db.add(alert)
        db.flush()
        raised.append(alert)

        from app.services.realtime import publish_alert_event

        publish_alert_event(alert, indicator)

    return raised


def transition_alert(
    db: Session,
    alert: Alert,
    *,
    status: Optional[str] = None,
    assignee_id: Optional[str] = None,
    actor: Optional[User] = None,
    note: Optional[str] = None,
) -> Alert:
    if status is not None:
        if status not in ALLOWED_ALERT_STATUSES:
            raise ValueError(f"Unsupported alert status: {status}")
        alert.status = status
    if assignee_id is not None:
        alert.assignee_id = assignee_id or None

    # Propagate alert update to any linked incident timelines
    inc_ids = (
        db.execute(
            select(IncidentAlert.incident_id).where(IncidentAlert.alert_id == alert.id)
        )
        .scalars()
        .all()
    )
    for inc_id in inc_ids:
        tl = IncidentTimeline(
            incident_id=inc_id,
            event_type="alert_updated",
            summary=f"Alert '{alert.title}' updated -> status={alert.status}"
            + (f" ({note})" if note else ""),
            details={"alert_id": alert.id, "status": alert.status, "assignee_id": alert.assignee_id},
            actor_id=actor.id if actor else None,
            source="analyst_action",
        )
        db.add(tl)

    db.flush()
    from app.services.realtime import publish_alert_event

    indicator = db.get(Indicator, alert.indicator_id) if alert.indicator_id else None
    publish_alert_event(alert, indicator)
    return alert


def escalate_alert_to_incident(
    db: Session,
    alert: Alert,
    *,
    actor: User,
    incident_id: Optional[str] = None,
    incident_title: Optional[str] = None,
    kill_chain_stage: str = "Command and Control",
) -> Incident:
    """Escalate an alert into an existing or newly created Incident with auto-populated timeline."""
    if incident_id:
        incident = db.get(Incident, incident_id)
        if incident is None:
            raise ValueError("Target incident not found")
    else:
        incident = Incident(
            title=incident_title or f"Incident: {alert.title}",
            description=alert.description,
            severity=alert.severity_label,
            status="open",
            commander_id=actor.id,
            kill_chain_stage=kill_chain_stage,
            diamond_model={
                "adversary": "Unattributed Cluster",
                "capability": "C2 / Malware Infrastructure",
                "infrastructure": alert.title,
                "victim": "Enterprise SOC Telemetry",
            },
            containment_checklist=[
                {"step": "Verify internal sightings and affected hosts", "done": False},
                {"step": "Export STIX/CSV IOCs to firewall & EDR blocklists", "done": False},
                {"step": "Isolate compromised endpoints via EDR", "done": False},
                {"step": "Rotate potentially exposed credentials", "done": False},
            ],
        )
        db.add(incident)
        db.flush()

    link_alert = db.execute(
        select(IncidentAlert).where(
            IncidentAlert.incident_id == incident.id, IncidentAlert.alert_id == alert.id
        )
    ).scalar_one_or_none()
    if link_alert is None:
        db.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id))

    if alert.indicator_id:
        link_ind = db.execute(
            select(IncidentIndicator).where(
                IncidentIndicator.incident_id == incident.id,
                IncidentIndicator.indicator_id == alert.indicator_id,
            )
        ).scalar_one_or_none()
        if link_ind is None:
            db.add(IncidentIndicator(incident_id=incident.id, indicator_id=alert.indicator_id))

    alert.status = "in_progress"
    tl = IncidentTimeline(
        incident_id=incident.id,
        event_type="alert_escalated",
        summary=f"Alert '{alert.title}' escalated to incident by {actor.full_name}",
        details={"alert_id": alert.id, "severity_score": alert.severity_score},
        actor_id=actor.id,
        source="analyst_escalation",
    )
    db.add(tl)
    db.flush()

    from app.services.realtime import publish_alert_event, publish_incident_timeline

    indicator = db.get(Indicator, alert.indicator_id) if alert.indicator_id else None
    publish_alert_event(alert, indicator)
    publish_incident_timeline(incident.id, tl)
    return incident
