# Digital Ads & Paid Social Performance Skill Pipeline

An end-to-end, security-vetted **3-stage Digital Ads & Paid Social Performance AI skill pipeline** built from **charlie-hills-skills-book-repos-v1.xlsx (Book 11: Ads)**.

## Pipeline Architecture

```mermaid
flowchart LR
    S1["1. Ad Library & Angle Intel"] --> S2["2. Static & UGC Video Ads"]
    S2 --> S3["3. Policy, Spend & ROAS QA"]
```

## Quickstart

```bash
python3 scripts/pipeline.py status
python3 scripts/pipeline.py plan --project "My Campaign" --type paid-social
# Supported types: paid-social | ugc-video-ads | audit-roas
python3 scripts/pipeline.py fetch --stage all --tier B --dry-run
python3 scripts/pipeline.py fetch --stage all --tier B
python3 scripts/pipeline.py audit
```
