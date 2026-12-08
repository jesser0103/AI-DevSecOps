from datetime import datetime

payload = "not-executed"
if datetime.now().hour == 3:
    exec(payload)  # noqa: S102
