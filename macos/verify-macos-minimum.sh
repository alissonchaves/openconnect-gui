#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 /path/to/app minimum-macos-version" >&2
    exit 2
fi

bundle="$1"
minimum="$2"

declared="$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$bundle/Contents/Info.plist")"
if [ "$declared" != "$minimum" ]; then
    echo "error: app plist declares macOS $declared, expected $minimum" >&2
    exit 1
fi

version_is_compatible() {
    awk -v actual="$1" -v required="$2" 'BEGIN {
        split(actual, a, "."); split(required, r, ".");
        for (i = 1; i <= 3; i++) {
            av = a[i] + 0; rv = r[i] + 0;
            if (av > rv) exit 0;
            if (av < rv) exit 1;
        }
        exit 0;
    }'
}

find "$bundle" -type f -print | while IFS= read -r file; do
    description="$(/usr/bin/file -b "$file" 2>/dev/null || true)"
    case "$description" in
        *Mach-O*) ;;
        *) continue ;;
    esac

    /usr/bin/otool -l "$file" 2>/dev/null | /usr/bin/awk '
        $1 == "cmd" && ($2 == "LC_BUILD_VERSION" || $2 == "LC_VERSION_MIN_MACOSX") { load = $2 }
        load == "LC_BUILD_VERSION" && $1 == "minos" { print $2; load = "" }
        load == "LC_VERSION_MIN_MACOSX" && $1 == "version" { print $2; load = "" }
    ' | while IFS= read -r binary_minimum; do
        if ! version_is_compatible "$minimum" "$binary_minimum"; then
            echo "error: $file requires macOS $binary_minimum, above declared minimum $minimum" >&2
            exit 1
        fi
    done || exit 1
done

echo "Verified bundled Mach-O files support macOS $minimum"
