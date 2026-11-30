#!/bin/sh
# Lipn0z SAST - IPA Install Helper (runs as root via setuid)
# Usage: lipn0z-install /path/to/file.ipa

IPA="$1"
if [ -z "$IPA" ] || [ ! -f "$IPA" ]; then
    echo "ERROR: IPA not found"
    exit 1
fi

TMPDIR="/tmp/lipn0z-install-$$"
mkdir -p "$TMPDIR"

cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

# Extract
/usr/bin/unzip -q -o "$IPA" -d "$TMPDIR" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "ERROR: Failed to extract IPA"
    exit 2
fi

# Find .app
APP=$(ls -d "$TMPDIR/Payload/"*.app 2>/dev/null | head -1)
if [ -z "$APP" ]; then
    echo "ERROR: No .app in Payload"
    exit 3
fi

APPNAME=$(basename "$APP")
DEST="/Applications/$APPNAME"

# Remove old
[ -d "$DEST" ] && rm -rf "$DEST"

# Copy
cp -Rf "$APP" "$DEST"
if [ $? -ne 0 ]; then
    echo "ERROR: Copy failed"
    exit 4
fi

# Fix ownership/permissions
chown -R root:wheel "$DEST"
chmod -R 755 "$DEST"

# Sign with ldid
EXEC=$(plutil -key CFBundleExecutable "$DEST/Info.plist" 2>/dev/null)
if [ -z "$EXEC" ]; then
    # Try alternative extraction
    EXEC=$(grep -A1 CFBundleExecutable "$DEST/Info.plist" 2>/dev/null | grep string | sed 's/.*<string>//;s/<\/string>.*//')
fi

if [ -n "$EXEC" ] && [ -f "$DEST/$EXEC" ]; then
    if [ -x /usr/bin/ldid ]; then
        /usr/bin/ldid -S "$DEST/$EXEC"
    elif [ -x /usr/local/bin/ldid ]; then
        /usr/local/bin/ldid -S "$DEST/$EXEC"
    fi
fi

# Refresh UI cache
if [ -x /usr/bin/uicache ]; then
    /usr/bin/uicache -p "$DEST" 2>/dev/null
elif [ -x /var/jb/usr/bin/uicache ]; then
    /var/jb/usr/bin/uicache -p "$DEST" 2>/dev/null
fi

echo "OK: $APPNAME installed"
exit 0
