#!/usr/bin/env bash
# Print the design tree's facts from code, with file:line. Output is a candidate
# list: grep finds call sites, not meanings. Run from the repository root.
set -euo pipefail

SPINE=crates/common/src/spine.rs
IDS=crates/common/src/spine/tcache/id.rs
MAIN=crates/bin/src/main.rs

# First line of a file's inline test module, or a huge number.
test_start() {
    awk 'prev ~ /^#\[cfg\(test\)\]$/ && /^(pub(\([a-z]+\))? )?mod [a-z_]+ \{/ { print NR; found=1; exit } { prev=$0 }
         END { if (!found) print 1000000000 }' "$1"
}

# grep over non-test source: test files, examples, benches and inline test modules are dropped.
src() {
    grep -rn --include='*.rs' "$@" crates | grep -Ev '/tests?(/|\.rs)|/examples/|/benches/|^--$' \
        | while IFS= read -r hit; do
            file=${hit%%.rs[:-]*}.rs
            rest=${hit#"$file"?}
            line=${rest%%[:-]*}
            [ "${cut[$file]:=$(test_start "$file")}" -gt "$line" ] && printf '%s\n' "$hit"
        done || true
}
declare -A cut

# One file's non-test lines, numbered as grep -n would.
body() { awk -v stop="$(test_start "$1")" 'NR < stop { print NR ":" $0 }' "$1"; }

system() {
    echo "## tiles"
    src -E 'impl Tile<SilverSpine> for' | grep -v '^.*:[0-9]*:    ' | sed -E 's/^([^:]+:[0-9]+):impl Tile<SilverSpine> for ([A-Za-z]+).*/\2\t\1/'

    echo; echo "## queues  (field, message, size, $SPINE:line)"
    awk '/#\[queue\(size\(/ { match($0, /size\(.*\)\)\)/); size=substr($0, RSTART+5, RLENGTH-7) }
         /pub [a-z0-9_]+: SpineQueue</ { f=$2; sub(":","",f); m=$3; gsub(/SpineQueue<|>,/,"",m); print f "\t" m "\t" size "\t" FILENAME ":" NR }' "$SPINE"

    echo; echo "## queue consumers  (message <- file:line)"
    src -E 'consume\(\|[a-z_]+: [A-Za-z]+' | sed -E 's/^([^:]+:[0-9]+):.*consume\(\|[a-z_]+: ([A-Za-z]+).*/\2\t<- \1/' | sort

    echo; echo "## queue producers  (candidates: produce( lines naming the message)"
    for m in $(grep -oE 'SpineQueue<[A-Za-z]+>' "$SPINE" | sed -E 's/SpineQueue<|>//g' | sort -u); do
        src -E "produce\(.*\b$m\b" | sed -E "s/^([^:]+:[0-9]+):.*/$m\t-> \1/"
    done

    echo; echo "## tcaches  (id, producer created at)"
    for id in $(awk '/pub enum TCacheId/{on=1;next} on&&/}/{exit} on{gsub(/[ ,]/,"");print}' "$IDS"); do
        made=$(grep -n -A1 'TCache::producer(' "$MAIN" | grep -E "TCacheId::$id\b" | head -1 | sed -E 's/^([0-9]+).*/\1/')
        if [ -n "$made" ]; then echo -e "$id\t$MAIN:$made"; else echo -e "$id\tNO PRODUCER IN $MAIN"; fi
    done

    echo; echo "## tcache readers  (id <- file:line mode)"
    src -A4 -E '\.open(_forwarder)?\($|\.open(_forwarder)?\(.*TCacheId::|TCacheReader::single\(' \
        | grep -E 'TCacheId::[A-Za-z]+' \
        | sed -E 's/^([^:]+)[:-]([0-9]+)[:-].*TCacheId::([A-Za-z]+).*/\3\t<- \1:\2/' | sort -u
}

tile() {
    local file=$1 name
    name=$(grep -E '^impl Tile<SilverSpine> for' "$file" | head -1 | sed -E 's/.*for ([A-Za-z]+).*/\1/')
    echo "## $name fields  ($file)"
    awk -v n="$name" '$0 ~ "^pub struct " n "( |<|\\{)" {on=1; next} on && /^}/ {exit}
         on && /^    (pub(\([a-z]+\))? )?[a-z_]+:/ { line=$0; sub(/^ +/,"",line); sub(/,$/,"",line); print line "\t" FILENAME ":" NR }' "$file"
    echo; echo "## $name queue ports in"
    body "$file" | grep -E 'consume\(\|[a-z_]+: [A-Za-z]+|subscribe_broadcast::<' | sed -E "s|^([0-9]+):\s*(.*)|\2\t$file:\1|"
    echo; echo "## $name tcache ports"
    body "$file" | grep -E 'TCacheId::[A-Za-z]+' | sed -E "s|^([0-9]+):\s*(.*)|\2\t$file:\1|"
}

type_() {
    local file=$1 name=$2
    echo "## $name  ($file)"
    grep -nE "^(pub(\([a-z]+\))? )?(struct|enum) $name\b" "$file" || echo "NOT FOUND"
    echo; echo "## methods"
    awk -v n="$name" '$0 ~ "^impl(<.*>)? (.* for )?" n "( |<|\\{)" {on=1} on && /^}/ {on=0}
         on && /^    (pub(\([a-z]+\))? )?(const )?(unsafe )?fn / { line=$0; sub(/^ +/,"",line); sub(/ *\{$/,"",line); print line "\t" FILENAME ":" NR }' "$file"
    echo; echo "## asserts"
    body "$file" | grep -E '(debug_)?assert(_eq|_ne)?!\(' | sed -E "s|^([0-9]+):\s*(.*)|\2\t$file:\1|" || true
}

case "${1:-}" in
    system) system ;;
    tile) tile "$2" ;;
    type) type_ "$2" "$3" ;;
    *) echo "usage: facts.sh system | tile <tile.rs> | type <file.rs> <Type>" >&2; exit 2 ;;
esac
