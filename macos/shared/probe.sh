#!/bin/bash
# Proves that the administrator step ignores the environment its app was opened with (AdminStep.swift), as this user and
# without a prompt: test builds only (-D DEBUG). Each variable below leaves a marker file if it ever runs.
#   macos/shared/probe.sh <folder> <test build of the monitor or of the setup window> …
# "bare": the app's environment kept and no `env -i`; "env-i": kept, with `env -i`; "now": as it ships, which must leave none.
set -u
T=$1; shift; mkdir -p "$T/lib"; T=$(cd "$T" && pwd -P)
printf 'package Probe; open(my $f, ">", "%s/mark-perl5opt"); 1;\n' "$T" > "$T/lib/Probe.pm"
bad=0
for app in "$@"; do
  for way in "bare --keep-env --bare-shell" "env-i --keep-env" "now"; do
    set -- $way; name=$1; shift
    rm -rf "$T"/mark-* "$T/d"; mkdir "$T/d"
    said=$(env "BASH_FUNC_printf%%=() { : > '$T/mark-function'; builtin printf \"\$@\"; }" "PERL5OPT=-I$T/lib -MProbe" \
      SHELLOPTS=xtrace "PS4=\$(: > '$T/mark-ps4')" "$app" --admin-probe "$T/d" "$@" 2>/dev/null)
    ran=$(cd "$T" && ls -d mark-* 2>/dev/null | tr '\n' ' ')
    echo "$(basename "$app") $name: ran: ${ran:-nothing}| it answered: $(echo "$said" | tr '\n' ' ' | cut -c1-90)| left: $(cd "$T/d" && ls -A | tr '\n' ' ')"
    [ "$name" = now ] && [ -n "$ran" ] && bad=1
  done
done
exit $bad
