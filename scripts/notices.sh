#!/bin/bash
# Run in the native builder with the same target and build constraints as upyard.
set -euo pipefail
printf 'Go runtime and standard library (%s)\n' "$(go env GOVERSION)"
root=$(go env GOROOT)
# Some packaged Go installations keep LICENSE beside libexec.
if [[ -f "$root/LICENSE" ]]; then
    cat "$root/LICENSE"
else
    cat "$root/../LICENSE"
fi
for file in "$root"/src/vendor/golang.org/x/*/LICENSE; do
    [[ -f "$file" ]] || continue
    printf '\nGo vendored dependency %s\n' "${file#"$root"/src/vendor/}"
    cat "$file"
done

modules=$(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/upyard | sort -u)
while read -r module version dir; do
    [[ -n "$module" ]] || continue
    printf '\n\n%s %s\n' "$module" "$version"
    found=false
    for file in "$dir"/{LICENSE,LICENCE,NOTICE,COPYING}{,.md,.txt}; do
        [[ -f "$file" ]] || continue
        cat "$file"
        printf '\n'
        case "${file##*/}" in LICENSE*|LICENCE*|COPYING*) found=true ;; esac
    done
    if ! $found; then
        echo "Missing license for $module" >&2
        exit 1
    fi
done <<< "$modules"
