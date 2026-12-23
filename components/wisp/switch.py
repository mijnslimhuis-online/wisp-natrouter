"""Native switch platform for the WISP access point controller."""

import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import switch
from esphome.components.wisp_port_forwarding import WispAPSwitch, WispPortForwarding

DEPENDENCIES = ["wisp_port_forwarding"]
CONF_WISP_PORT_FORWARDING_ID = "wisp_port_forwarding_id"

CONFIG_SCHEMA = switch.switch_schema(
    WispAPSwitch, block_inverted=True, default_restore_mode="ALWAYS_ON"
).extend({
    cv.GenerateID(CONF_WISP_PORT_FORWARDING_ID): cv.use_id(WispPortForwarding),
})


async def to_code(config):
    """Create the configured AP switch and let the parent restore it during setup."""
    # ESPHome resolves the parent ID before its runtime setup is executed.
    parent = await cg.get_variable(config[CONF_WISP_PORT_FORWARDING_ID])
    var = await switch.new_switch(config)
    cg.add(parent.set_ap_switch(var))
