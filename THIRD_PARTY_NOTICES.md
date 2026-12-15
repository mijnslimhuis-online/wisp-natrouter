# Third-party notices

WISP NAT Router integrates with ESPHome 2026.11.2 (Copyright (c) 2019 ESPHome). ESPHome's C++ runtime is GPLv3; its Python and other code are MIT licensed. See https://github.com/esphome/esphome/blob/2026.11.2/LICENSE for the complete upstream notices. The optional offline web interface embeds and adapts the installed ESPHome V3 frontend at build time; its upstream notices and dependency licenses remain applicable.

The component uses ESP-IDF and its lwIP networking stack, including native NAPT and port mapping APIs. See https://github.com/espressif/esp-idf and https://github.com/espressif/esp-lwip for upstream source and license notices. These dependencies are obtained through ESPHome rather than bundled as source in this repository. Distributors of compiled firmware must satisfy the applicable licenses and notices for the complete build, including the frontend and framework dependencies.
