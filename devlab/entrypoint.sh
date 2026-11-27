#!/bin/sh
set -eu

ENV_NAME="${OBX_LAB_ENV:-prod}"

if [ ! -f /etc/obx/config.yaml ]; then
  echo "[obx-lab] initializing jumpbox env=${ENV_NAME}..."
  /usr/local/bin/obx init --env "${ENV_NAME}" --non-interactive
fi

cleanup() {
  if [ -n "${DAEMON_PID:-}" ]; then
    kill -TERM "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  exit 0
}
trap cleanup INT TERM

# Supervision loop allows seamless in-container `obxd` restart during `obx upgrade` tests.
while true; do
  /usr/local/sbin/obxd --config /etc/obx/config.yaml &
  DAEMON_PID=$!
  wait "${DAEMON_PID}" || true
  sleep 1
done
