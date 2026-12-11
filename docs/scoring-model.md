# ThreatLens 0–100 Severity Scoring Model (v1.0)

Every canonical indicator is assigned a deterministic, reproducible score in `[0, 100]` persisted alongside its exact `score_breakdown` JSON (`backend/app/services/scoring.py`):

| Component | Max Weight | Calculation |
| :--- | :---: | :--- |
| Source Reputation & Corroboration | 35 pts | Weighted average source confidence (up to 27 pts) + multi-feed corroboration bonus (+4 pts per additional feed, max +8 pts). |
| Enrichment Verdicts | 25 pts | Highest malicious verdict confidence (`malicious` up to 25 pts, `suspicious` up to 16 pts). GreyNoise RIOT / `benign` verdicts apply up to -15 pts offset. |
| Internal Sightings (Correlation) | 20 pts | `0` sightings = 0 pts; `1` = 10 pts; `2–4` = 15 pts; `>= 5` = logarithmic up to 20 pts. |
| Recency / Freshness | 10 pts | 10 pts within 24 hours of `last_seen`, decaying linearly to 1 pt at 30 days. |
| Category, ATT&CK & KEV Criticality | 10 pts | Category base (`kev`=10, `ransomware`/`c2`/`apt`=9, `exploit`=8.5, `botnet`=8, `phishing`=7.5, `malware`=7) + 1 pt per mapped ATT&CK technique (capped at 10 pts). |

- **Overrides**: `whitelisted` indicators always score `0`; `expired` indicators are scaled by `0.4`.
- **Bands**: `80–100` Critical, `60–79` High, `35–59` Medium, `0–34` Low.
