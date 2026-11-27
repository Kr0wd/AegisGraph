import os

# Must run before app.main is imported: the module-level app is built from these settings.
# Tests that exercise persistence, auth or rate limiting build their own app with explicit Settings.
for name, value in {
    "AEGIS_DATABASE_PATH": "",
    "AEGIS_API_KEYS": "",
    "AEGIS_RATE_LIMIT_PER_MINUTE": "0",
    "AEGIS_AI_RATE_LIMIT_PER_MINUTE": "0",
    "AEGIS_ENV": "dev",
}.items():
    os.environ[name] = value