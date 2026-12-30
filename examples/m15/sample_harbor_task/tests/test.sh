#!/usr/bin/env bash
set -euo pipefail
python3 -c 'import json; d=json.load(open("/work/normalized.json")); assert d["count"]==2 and d["total_qty"]==8'
