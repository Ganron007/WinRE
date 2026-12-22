"""winre.debug._shared — shared imports & constants for debug_loops (v2.0.0)."""
from __future__ import annotations

import json

import os

import re

import time

from typing import Any

from winre.mcp import X64DbgClient

_ENDED_POLLS = 2  # consecutive no-target polls (~4s) before "session ended"

