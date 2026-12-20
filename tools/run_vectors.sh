#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Runs the oracle on every golden vector and compares its line and exit status.
#
#   tools/run_vectors.sh ORACLE [VECTORS_DIR]
#
# Each vector is NAME.hex (the request frame, as hex) and NAME.expected (the line, then the exit
# status). Large .nested cases store depth and width for amplify.py.

set -u

oracle=${1:?usage: run_vectors.sh ORACLE [VECTORS_DIR]}
dir=${2:-vectors}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

passed=0
failed=0
shopt -s nullglob
for frame in "$dir"/*.hex "$dir"/*.nested; do
    name=$(basename "${frame%.*}")
    expected="$dir/$name.expected"
    if [[ $frame == *.nested ]]; then
        read -r depth width < "$frame" || exit 1
        python3 "$dir/../tools/amplify.py" "$depth" "$width" --raw > "$scratch/frame" || exit 1
    else
        printf '%b' "$(tr -d '\n' < "$frame" | sed 's/../\\x&/g')" > "$scratch/frame"
    fi
    timeout 30 prlimit --as=3221225472 --cpu=30 "$oracle" < "$scratch/frame" > "$scratch/out"
    status=$?
    want_line=$(sed -n 1p "$expected")
    want_status=$(sed -n 2p "$expected")
    printf '%s\n' "$want_line" > "$scratch/want"
    if cmp -s "$scratch/out" "$scratch/want" && [ "$status" = "$want_status" ]; then
        passed=$((passed + 1))
    else
        failed=$((failed + 1))
        echo "FAIL $name"
        echo "  want: $want_line [$want_status]"
        echo "  got:  $(head -c 400 "$scratch/out") [$status]"
    fi
done

echo "$passed passed, $failed failed"
[ "$passed" -gt 0 ] && [ "$failed" -eq 0 ]
