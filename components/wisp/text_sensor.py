"""Native WISP diagnostic text sensors."""
import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import text_sensor
from esphome.components.wisp_port_forwarding import WispPortForwarding

DEPENDENCIES = ["wisp_port_forwarding"]
CONF_PARENT = "wisp_port_forwarding_id"

CONFIG_SCHEMA = cv.All(cv.Schema({
    cv.GenerateID(CONF_PARENT): cv.use_id(WispPortForwarding),
    cv.Optional("forward_status"): text_sensor.text_sensor_schema(
        entity_category="diagnostic", icon="mdi:router-network"),
    cv.Optional("client_status"): text_sensor.text_sensor_schema(
        entity_category="diagnostic", icon="mdi:devices"),
}), cv.has_at_least_one_key("forward_status", "client_status"))


async def to_code(config):
    """Attach only the requested status entities to the resolved forwarding parent."""
    parent = await cg.get_variable(config[CONF_PARENT])
    if "forward_status" in config:
        var = await text_sensor.new_text_sensor(config["forward_status"])
        cg.add(parent.set_forward_status(var))
    if "client_status" in config:
        var = await text_sensor.new_text_sensor(config["client_status"])
        cg.add(parent.set_client_status(var))
