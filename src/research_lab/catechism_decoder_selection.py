"""Select the registered local investigator protocol from its immutable parent selection."""
from .contracts import require


def protocol(*, order, plan=None, decoder="uncached-v1"):
    if plan is not None:
        model = plan["model"]
        schema = model["schema"]
        require(schema in ("catechism-local-parent-selection/1", "catechism-local-parent-selection/2"),
                "Unknown local investigator decoder selection")
        if schema.endswith("/2"):
            require(model.get("decoder") == "kv-cache-v1", "Unknown versioned cached decoder")
            decoder = "kv-cache-v1"
    if decoder == "kv-cache-v1":
        if order:
            from . import catechism_kv_order as selected
        else:
            from . import catechism_kv_calibration as selected
    else:
        require(decoder == "uncached-v1", "Unknown local investigator decoder")
        if order:
            from . import catechism_order_visit as selected
        else:
            from . import catechism_local_investigation as selected
    return selected
