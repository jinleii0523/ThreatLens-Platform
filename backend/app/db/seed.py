from datetime import datetime, timedelta, timezone
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import ROLE_PERMISSIONS, Permission, RoleName
from app.core.security import hash_password
from app.db.models import (
    AlertRule,
    AttackTechnique,
    Feed,
    Incident,
    IncidentAlert,
    IncidentIndicator,
    IncidentTimeline,
    Indicator,
    IndicatorRelationship,
    PermissionModel,
    Role,
    RolePermission,
    SecurityEvent,
    SavedHunt,
    User,
    Alert,
)
from app.services.alerts import evaluate_alert_rules_for_indicator
from app.services.correlation import correlate_indicator_with_events
from app.services.enrichment.providers import enrich_indicator
from app.services.ingestion.pipeline import poll_all_enabled_feeds

ATTACK_TECHNIQUES = [
    ("T1190", "Exploit Public-Facing Application", "Initial Access", "Delivery"),
    ("T1566.002", "Spearphishing Link", "Initial Access", "Delivery"),
    ("T1059.001", "PowerShell", "Execution", "Exploitation"),
    ("T1204.002", "Malicious File", "Execution", "Exploitation"),
    ("T1547.001", "Registry Run Keys / Startup Folder", "Persistence", "Installation"),
    ("T1027", "Obfuscated Files or Information", "Defense Evasion", "Installation"),
    ("T1110.001", "Password Guessing", "Credential Access", "Exploitation"),
    ("T1539", "Steal Web Session Cookie", "Credential Access", "Actions on Objectives"),
    ("T1595", "Active Scanning", "Reconnaissance", "Reconnaissance"),
    ("T1021.001", "Remote Desktop Protocol", "Lateral Movement", "Actions on Objectives"),
    ("T1071.001", "Web Protocols", "Command and Control", "Command and Control"),
    ("T1071.004", "DNS", "Command and Control", "Command and Control"),
    ("T1090.003", "Multi-hop Proxy", "Command and Control", "Command and Control"),
    ("T1105", "Ingress Tool Transfer", "Command and Control", "Delivery"),
    ("T1568.002", "Domain Generation Algorithms", "Command and Control", "Command and Control"),
    ("T1573", "Encrypted Channel", "Command and Control", "Command and Control"),
    ("T1486", "Data Encrypted for Impact", "Impact", "Actions on Objectives"),
]

DEFAULT_FEEDS = [
    ("Feodo Tracker (abuse.ch)", "feodo-tracker", "csv", "https://feodotracker.abuse.ch/downloads/ipblocklist.csv", None, 30, "clear", 90),
    ("URLhaus (abuse.ch)", "urlhaus", "csv", "https://urlhaus.abuse.ch/downloads/csv_recent/", None, 30, "green", 88),
    ("ThreatFox (abuse.ch)", "threatfox", "json", "https://threatfox-api.abuse.ch/api/v1/", None, 30, "amber", 92),
    ("MalwareBazaar (abuse.ch)", "malwarebazaar", "json", "https://mb-api.abuse.ch/api/v1/", None, 60, "amber", 91),
    ("AlienVault OTX", "alienvault-otx", "json", "https://otx.alienvault.com/api/v1/pulses/subscribed", None, 60, "green", 82),
    ("AbuseIPDB Blacklist", "abuseipdb", "json", "https://api.abuseipdb.com/api/v2/blacklist", None, 60, "amber", 86),
    ("CISA KEV Catalog", "cisa-kev", "json", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", None, 120, "clear", 98),
    ("MITRE ATT&CK TAXII 2.1", "mitre-taxii", "taxii", "https://attack-taxii.mitre.org/api/v21/", "95ecc380-afe9-11e4-9b6c-751b66dd541e", 180, "clear", 95),
]


def seed_database(db: Session) -> None:
    """Idempotently seed roles, permissions, users, ATT&CK, 8 feeds, events, and baseline data."""
    # 1. Roles & Permissions
    perm_map: dict[str, PermissionModel] = {}
    for perm in Permission:
        existing = db.execute(select(PermissionModel).where(PermissionModel.code == perm.value)).scalar_one_or_none()
        if existing is None:
            existing = PermissionModel(code=perm.value, description=perm.name.replace("_", " ").title())
            db.add(existing)
            db.flush()
        perm_map[perm.value] = existing

    for role_enum, perms in ROLE_PERMISSIONS.items():
        role_row = db.execute(select(Role).where(Role.name == role_enum.value)).scalar_one_or_none()
        if role_row is None:
            role_row = Role(name=role_enum.value, description=role_enum.name.replace("_", " ").title())
            db.add(role_row)
            db.flush()
        for p in perms:
            pm = perm_map[p.value]
            rp = db.execute(
                select(RolePermission).where(
                    RolePermission.role_id == role_row.id, RolePermission.permission_id == pm.id
                )
            ).scalar_one_or_none()
            if rp is None:
                db.add(RolePermission(role_id=role_row.id, permission_id=pm.id))

    # 2. Users (matching PRD Section 5 personas + Admin + Security Engineer)
    demo_users = [
        ("admin@threatlens.sec", "Jordan Vance", RoleName.ADMIN.value, "ThreatLensAdmin!2026"),
        ("alex.rivera@threatlens.sec", "Alex Rivera", RoleName.SECURITY_ENGINEER.value, "ThreatLensEng!2026"),
        ("priya.nair@threatlens.sec", "Priya Nair", RoleName.SOC_ANALYST.value, "ThreatLensAnalyst!2026"),
        ("daniel.okafor@threatlens.sec", "Daniel Okafor", RoleName.INCIDENT_RESPONDER.value, "ThreatLensIR!2026"),
        ("mei.tan@threatlens.sec", "Mei Lin Tan", RoleName.THREAT_HUNTER.value, "ThreatLensHunt!2026"),
        ("rachel.adeyemi@threatlens.sec", "Rachel Adeyemi", RoleName.EXECUTIVE.value, "ThreatLensCISO!2026"),
    ]
    user_map: dict[str, User] = {}
    for email, name, role, pwd in demo_users:
        u = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if u is None:
            u = User(
                email=email,
                full_name=name,
                role=role,
                hashed_password=hash_password(pwd),
                status="active",
            )
            db.add(u)
            db.flush()
        user_map[email] = u

    # 3. MITRE ATT&CK Reference Techniques
    for tid, name, tactic, kc in ATTACK_TECHNIQUES:
        if db.execute(select(AttackTechnique).where(AttackTechnique.technique_id == tid)).scalar_one_or_none() is None:
            db.add(AttackTechnique(technique_id=tid, name=name, tactic=tactic, kill_chain_phase=kc))

    # 4. Feeds (>= 6 sources)
    for name, slug, transport, url, col_id, interval, tlp, rel in DEFAULT_FEEDS:
        if db.execute(select(Feed).where(Feed.slug == slug)).scalar_one_or_none() is None:
            db.add(
                Feed(
                    name=name,
                    slug=slug,
                    transport=transport,
                    url=url,
                    taxii_collection_id=col_id,
                    poll_interval_minutes=interval,
                    default_tlp=tlp,
                    source_reliability=rel,
                    enabled=True,
                )
            )

    # 5. Alert Rules
    default_rules = [
        ("Critical Threat Intel Score >= 80", "Triggers on critical severity IOCs", 80, [], [], user_map["priya.nair@threatlens.sec"].id),
        ("Ransomware & C2 Infrastructure", "High-confidence ransomware or C2 callbacks", 65, ["c2", "ransomware", "kev"], [], user_map["daniel.okafor@threatlens.sec"].id),
        ("Credential Phishing Domain Match", "Phishing and AitM domains", 60, ["phishing"], ["domain", "url"], user_map["priya.nair@threatlens.sec"].id),
    ]
    for rname, rdesc, min_sev, cats, types, route_uid in default_rules:
        if db.execute(select(AlertRule).where(AlertRule.name == rname)).scalar_one_or_none() is None:
            db.add(
                AlertRule(
                    name=rname,
                    description=rdesc,
                    min_severity=min_sev,
                    categories=cats,
                    indicator_types=types,
                    route_to_user_id=route_uid,
                    enabled=True,
                )
            )

    # 6. Internal Security Events (for correlation sightings)
    now = datetime.now(timezone.utc)
    if db.execute(select(SecurityEvent.id)).first() is None:
        events = [
            SecurityEvent(
                source_system="siem-splunk",
                event_type="firewall_outbound_c2",
                src_ip="10.24.18.42",
                dst_ip="185.220.101.4",
                asset_name="fin-workstation-04",
                severity="critical",
                observed_at=now - timedelta(hours=3),
                raw_payload={"bytes_out": 48920, "port": 443},
            ),
            SecurityEvent(
                source_system="edr-crowdstrike",
                event_type="process_network_connect",
                src_ip="10.24.18.42",
                dst_ip="91.214.124.142",
                asset_name="fin-workstation-04",
                severity="critical",
                observed_at=now - timedelta(hours=2),
                raw_payload={"process": "powershell.exe"},
            ),
            SecurityEvent(
                source_system="dns-zeek",
                event_type="dns_query",
                src_ip="10.24.9.11",
                domain="login-microsoft-auth-verify.top",
                asset_name="exec-laptop-02",
                severity="high",
                observed_at=now - timedelta(hours=1),
                raw_payload={"qtype": "A"},
            ),
            SecurityEvent(
                source_system="edr-crowdstrike",
                event_type="file_write",
                file_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                asset_name="build-runner-07",
                severity="critical",
                observed_at=now - timedelta(minutes=45),
                raw_payload={"path": "C:\\ProgramData\\update.bin"},
            ),
        ]
        db.add_all(events)
        db.flush()

    db.commit()

    # 7. Run initial feed ingestion if no indicators exist yet
    if db.execute(select(Indicator.id)).first() is None:
        poll_all_enabled_feeds(db)
        indicators = db.execute(select(Indicator)).scalars().all()
        for ind in indicators[:6]:
            enrich_indicator(db, ind)
            correlate_indicator_with_events(db, ind)
            evaluate_alert_rules_for_indicator(db, ind, "seed")

        # Create IOC relationships for the Threat Hunting relationship graph
        ip1 = db.execute(select(Indicator).where(Indicator.value == "185.220.101.4")).scalar_one_or_none()
        ip2 = db.execute(select(Indicator).where(Indicator.value == "91.214.124.142")).scalar_one_or_none()
        dom1 = db.execute(select(Indicator).where(Indicator.value == "cdn-telemetry-sync.xyz")).scalar_one_or_none()
        dom2 = db.execute(select(Indicator).where(Indicator.value == "login-microsoft-auth-verify.top")).scalar_one_or_none()
        h1 = db.execute(
            select(Indicator).where(
                Indicator.value == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            )
        ).scalar_one_or_none()

        rels = [
            (dom1, ip1, "resolves-to", 92),
            (dom2, ip2, "resolves-to", 88),
            (h1, ip2, "communicates-with", 95),
            (h1, dom1, "communicates-with", 85),
        ]
        for src, dst, rtype, conf in rels:
            if src and dst:
                db.add(
                    IndicatorRelationship(
                        source_indicator_id=src.id,
                        target_indicator_id=dst.id,
                        relationship_type=rtype,
                        confidence=conf,
                    )
                )

        # Create a sample active Incident with chronological timeline
        ir_user = user_map["daniel.okafor@threatlens.sec"]
        inc = Incident(
            title="INC-2026-041: Emotet / Cobalt Strike C2 Beaconing on Finance Subnet",
            description="Correlated outbound C2 traffic from fin-workstation-04 to corroborated Feodo/ThreatFox infrastructure.",
            severity="critical",
            status="investigating",
            commander_id=ir_user.id,
            kill_chain_stage="Command and Control",
            diamond_model={
                "adversary": "FIN-Cluster / Emotet Affiliate",
                "capability": "PowerShell Loader + Encrypted C2 Channel (T1071.001)",
                "infrastructure": "185.220.101.4, 91.214.124.142, cdn-telemetry-sync.xyz",
                "victim": "fin-workstation-04 (10.24.18.42)",
            },
            containment_checklist=[
                {"step": "Isolate fin-workstation-04 via EDR network containment", "done": True},
                {"step": "Block C2 IPs (185.220.101.4, 91.214.124.142) at perimeter firewall", "done": True},
                {"step": "Sweep finance subnet for hash e3b0c442...", "done": False},
                {"step": "Force Kerberos/SSO token revocation for workstation user", "done": False},
            ],
        )
        db.add(inc)
        db.flush()

        for ind in [x for x in (ip1, ip2, dom1, h1) if x is not None]:
            db.add(IncidentIndicator(incident_id=inc.id, indicator_id=ind.id))

        first_alert = db.execute(select(Alert).limit(1)).scalar_one_or_none()
        if first_alert:
            db.add(IncidentAlert(incident_id=inc.id, alert_id=first_alert.id))

        db.add_all(
            [
                IncidentTimeline(
                    incident_id=inc.id,
                    event_type="incident_created",
                    summary="Incident opened by Daniel Okafor after SIEM/EDR C2 correlation",
                    actor_id=ir_user.id,
                    source="incident_commander",
                    occurred_at=now - timedelta(hours=2),
                ),
                IncidentTimeline(
                    incident_id=inc.id,
                    event_type="correlation_match",
                    summary="Matched internal telemetry on fin-workstation-04 communicating with 185.220.101.4 and 91.214.124.142",
                    source="correlation_engine",
                    occurred_at=now - timedelta(hours=1, minutes=30),
                ),
                IncidentTimeline(
                    incident_id=inc.id,
                    event_type="containment_action",
                    summary="Host fin-workstation-04 placed into EDR containment; STIX blocklist exported",
                    actor_id=ir_user.id,
                    source="edr_playbook",
                    occurred_at=now - timedelta(minutes=40),
                ),
            ]
        )

        # Saved Hunt for Threat Hunter persona
        hunter = user_map["mei.tan@threatlens.sec"]
        db.add(
            SavedHunt(
                name="High-Confidence C2 & Ransomware Beacons",
                description="Active C2/ransomware indicators corroborated by >=1 internal sighting or score >= 75",
                query_dsl={"min_score": 75, "category": "c2", "status": "active"},
                owner_id=hunter.id,
                is_shared=True,
                hit_count=3,
                last_run_at=now,
            )
        )
        db.commit()
