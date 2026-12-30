#!/usr/bin/env bash
set -euo pipefail
python3 -c 'import json; src=json.load(open("/work/inventory.json"))["items"]; src.sort(key=lambda x: x["sku"]); json.dump({"count":len(src),"total_qty":sum(i["qty"] for i in src),"items":src}, open("/work/normalized.json","w"))'
