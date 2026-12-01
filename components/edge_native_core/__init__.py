"""Header-only, platform-independent native automation execution primitives."""

import esphome.config_validation as cv

AUTO_LOAD = ["edge_net_core"]  # native_program.h uses its bounded Vec.

CONFIG_SCHEMA = cv.Schema({})
