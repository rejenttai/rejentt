"""Exact no-video notice files accepted in local packages."""

from opentui_no_video_notices import COMMON, WINDOWS

NATIVE_NOTICE_DIR = "notices/opentui"
NATIVE_NOTICE_FILES = {f"{NATIVE_NOTICE_DIR}/{name}" for name in COMMON | {"NOTICE-INVENTORY.json": ""}}
WINDOWS_NATIVE_NOTICE_FILES = NATIVE_NOTICE_FILES | {f"{NATIVE_NOTICE_DIR}/{name}" for name in WINDOWS}
