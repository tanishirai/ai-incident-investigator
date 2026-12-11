# Deployment

## Local / self-hosted

For the intended continuous-monitoring behaviour, run the Streamlit process on an always-on machine or host with persistent storage. The monitoring thread is part of that process and stops when the process stops.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python scripts\load_demo.py
streamlit run app.py
```

Configure `GEMINI_API_KEY`, `GEMINI_MODEL`, optional `GITHUB_TOKEN`, and (for webhook use) `MONITOR_WEBHOOK_SECRET`. The webhook endpoint defaults to port 8765. Put it behind TLS, a reverse proxy and a firewall; never expose it directly without network controls.

## Streamlit Community Cloud

Streamlit Community Cloud currently offers free deployment for public portfolio applications. Set `app.py` as the entrypoint and choose Python 3.11 or another currently supported version. Add secrets in TOML form. The config layer reads `st.secrets` as well as environment variables.

```toml
GEMINI_API_KEY = "your-key"
GEMINI_MODEL = "gemini-3.8-flash"
DATABASE_URL = "sqlite:///incident_investigator.db"
```

Important constraints: Community Cloud apps hibernate after 12 hours without traffic; the background monitoring worker is therefore not a reliable always-on service. Custom inbound webhook ports are not exposed. Its filesystem should not be treated as a durable database for operational records. Use it for the public demo, not production monitoring.

Official docs:

- https://docs.streamlit.io/deploy/streamlit-community-cloud
- https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy
- https://docs.streamlit.io/deploy/streamlit-community-cloud/manage-your-app
- https://docs.streamlit.io/deploy/streamlit-community-cloud/status
