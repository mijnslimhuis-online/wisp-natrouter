"""Optional numeric WISP diagnostics for Home Assistant."""
import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import sensor
from esphome.components.wisp_port_forwarding import WispPortForwarding

DEPENDENCIES = ["wisp_port_forwarding"]
CONF_PARENT = "wisp_port_forwarding_id"
# Positional ABI with publish_count_ in the C++ component. Append or reorder
# only together with the slots in the parent and both publishers.
COUNTERS = (
    "connected_clients", "configured_forwards", "active_forwards",
    "inactive_forwards", "disabled_forwards", "conflicting_forwards",
    "reserved_forwards",
)

CONFIG_SCHEMA = cv.All(cv.Schema({
    cv.GenerateID(CONF_PARENT): cv.use_id(WispPortForwarding),
    **{
        cv.Optional(key): sensor.sensor_schema(
            accuracy_decimals=0, entity_category="diagnostic",
            state_class="measurement", icon="mdi:counter",
        )
        for key in COUNTERS
    },
}), cv.has_at_least_one_key(*COUNTERS))


async def to_code(config):
    """Bind requested numeric entities to the parent using stable COUNTERS indices."""
    parent = await cg.get_variable(config[CONF_PARENT])
    for index, key in enumerate(COUNTERS):
        if key in config:
            entity = await sensor.new_sensor(config[key])
            cg.add(parent.set_count_sensor(index, entity))
