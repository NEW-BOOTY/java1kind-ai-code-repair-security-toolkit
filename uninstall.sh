#!/usr/bin/env bash
# Copyright © Devin B. Royal. All Rights Reserved.
DATA_DIR="${HOME}/.java1kind/crs"
read -r -p "Remove all AI Code Repair & Security Toolkit data and virtual environment? [y/N] " confirm
if [[ "$confirm" =~ ^[Yy]$ ]]; then
  ./stop.sh 2>/dev/null || true
  rm -rf "$DATA_DIR"
  echo "AI Code Repair & Security Toolkit uninstalled."
fi
# Copyright © Devin B. Royal. All Rights Reserved.
