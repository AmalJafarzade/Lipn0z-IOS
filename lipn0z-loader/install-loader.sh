#!/bin/bash
# Lipn0z post-jailbreak loader installer
# Replaces palera1n loader with Lipn0z loader on device via USB SSH

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEB="$SCRIPT_DIR/lipn0z-loader.deb"
SSH_PORT=2222
SSH_PASS="alpine"
DEVICE_PORT=44

echo "[Lipn0z] Make sure you have installed bootstrap from the loader app first!"
echo "[Lipn0z] Press Enter to continue, or Ctrl+C to cancel..."
read -r

if [ ! -f "$DEB" ]; then
    echo "[Lipn0z] lipn0z-loader.deb not found"
    exit 1
fi

echo "[Lipn0z] Waiting for device to boot..."

# Wait for device to appear via usbmuxd
for i in $(seq 1 60); do
    if idevice_id -l 2>/dev/null | grep -q .; then
        break
    fi
    sleep 2
done

if ! idevice_id -l 2>/dev/null | grep -q .; then
    echo "[Lipn0z] Device not found after 2 minutes"
    exit 1
fi

echo "[Lipn0z] Device detected, waiting for SSH..."
sleep 5

# Start iproxy in background
iproxy $SSH_PORT $DEVICE_PORT &
IPROXY_PID=$!
sleep 2

# Wait for SSH to be ready
for i in $(seq 1 30); do
    if sshpass -p "$SSH_PASS" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 -p $SSH_PORT root@localhost "echo ok" 2>/dev/null | grep -q ok; then
        break
    fi
    sleep 3
done

# Copy .deb to device
echo "[Lipn0z] Installing Lipn0z loader..."
sshpass -p "$SSH_PASS" scp -o StrictHostKeyChecking=no -P $SSH_PORT "$DEB" root@localhost:/var/root/lipn0z-loader.deb 2>/dev/null

if [ $? -ne 0 ]; then
    echo "[Lipn0z] Failed to copy .deb to device"
    kill $IPROXY_PID 2>/dev/null
    exit 1
fi

# Install on device
sshpass -p "$SSH_PASS" ssh -o StrictHostKeyChecking=no -p $SSH_PORT root@localhost \
    "dpkg -r in.palera.loader 2>/dev/null; dpkg -i /var/root/lipn0z-loader.deb && uicache -p /Applications/Lipn0zLoader.app && rm /var/root/lipn0z-loader.deb && echo DONE" 2>/dev/null

if [ $? -eq 0 ]; then
    echo "[Lipn0z] Lipn0z loader installed successfully!"
else
    echo "[Lipn0z] Installation failed - you can install manually:"
    echo "  ssh root@localhost -p $SSH_PORT"
    echo "  dpkg -i /var/root/lipn0z-loader.deb"
fi

kill $IPROXY_PID 2>/dev/null
