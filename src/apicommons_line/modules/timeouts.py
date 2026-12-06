"""timeouts: bounds on how long the line waits."""
from . import duration, strict


def build(block, setup):
    strict(block, {"connect", "upstream", "idle"}, "modules.timeouts")
    o = setup["options"]
    o["connect_timeout"] = duration(block.get("connect"), "modules.timeouts.connect")
    o["upstream_timeout"] = duration(block.get("upstream"), "modules.timeouts.upstream")
    o["idle_timeout"] = duration(block.get("idle"), "modules.timeouts.idle")
