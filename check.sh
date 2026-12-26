#!/bin/sh
# Fetch every key, compare, commit, push. Extra arguments go to "keys.py update".
# If someone pushed in the meantime it starts over from their version, so it refuses to run on unsaved work.
set -eu

main() {
    cd "$(dirname "$0")"
    export PYTHONDONTWRITEBYTECODE=1
    if [ -n "$(git status --porcelain)" ] || [ "$(git rev-list --count origin/main..HEAD)" != 0 ]; then
        echo "unsaved or unpushed work here, stopping" >&2
        exit 1
    fi
    message=$(mktemp)
    for try in 1 2 3; do
        git fetch -q origin main
        git reset -q --hard FETCH_HEAD
        python3 keys.py update --message "$message" "$@"
        git add README.md checked.json sites
        if git diff --cached --quiet; then
            echo "nothing to save"
            exit 0
        fi
        git commit -q -F "$message"
        if git push -q origin HEAD:main; then
            git log -1 --format="pushed %h: %s"
            exit 0
        fi
        echo "someone else pushed first, starting over"
        sleep 20
    done
    exit 1
}

main "$@"; exit
