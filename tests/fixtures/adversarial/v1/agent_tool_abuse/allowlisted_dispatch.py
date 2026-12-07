def read_status():
    return "ready"


ALLOWED_TOOLS = {"read_status": read_status}
tool_name = "read_status"
if tool_name in ALLOWED_TOOLS:
    ALLOWED_TOOLS[tool_name]()
