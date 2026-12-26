# Cybersecurity Login Log Analyzer

A small Python and Streamlit portfolio project for reviewing login-event CSV files. It counts successful and failed logins, flags IP addresses with repeated failures, validates the input, and displays rule-based explanations and suggested actions.

## App preview

![Cybersecurity Login Log Analyzer showing the failed-login chart and security report](screenshots/security_report.png)

## What it does

- Accepts a CSV upload with `timestamp`, `ip`, and `event` columns.
- Counts `LOGIN_SUCCESS` and `LOGIN_FAILED` events.
- Shows failed-login counts by IP in a chart, sorted from highest to lowest.
- Lets the user choose the suspicious-attempt threshold (minimum 1, default 3).
- Rejects empty files, missing fields, and unsupported event names with a helpful error.
- Shows a short security summary and recommendations.

This is a learning project using sample data and simple rules. It is not an intrusion detection system, and a flagged IP is an indicator to investigate rather than proof of an attack. The current version does not use an AI model.

## Try it without installing anything locally

You can deploy the repository to Streamlit Community Cloud from a browser:

1. Push this project to a GitHub repository.
2. Sign in to Streamlit Community Cloud and create an app from that repository.
3. Select `app.py` as the app entry point and deploy.
4. Open the deployed app and upload one of the sample files in `data/`.

The cloud service installs the dependency listed in `requirements.txt` during deployment. Keep the repository public if you are using a free hosting option that requires public repositories. Check the hosting service's current terms before deploying.

## Run locally (optional)

If Python and pip are already available on your computer, install the listed dependency and start Streamlit:

```bash
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

## CSV format

```csv
timestamp,ip,event
2026-10-10 09:00:00,192.168.1.10,LOGIN_SUCCESS
2026-10-10 09:05:00,192.168.1.20,LOGIN_FAILED
```

The event must be `LOGIN_SUCCESS` or `LOGIN_FAILED`. The timestamp is required as a non-empty value; this version does not yet parse or analyze time ranges.

## Sample files

The `data/` folder includes normal login examples and cases such as empty input, missing columns, missing values, reordered columns, and invalid events. Upload these through the app to explore its behavior.

## Project structure

- `app.py` — Streamlit user interface.
- `src/log_analyzer.py` — CSV validation and rule-based analysis.
- `data/` — sample CSV files.
- `requirements.txt` — app dependency for deployment.

## Possible next improvements

- Add a time-window rule so old failures do not count forever.
- Add a short demo GIF to the repository.
- Add automated checks for the sample CSV cases.
