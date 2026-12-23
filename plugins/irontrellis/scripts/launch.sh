#!/bin/sh
exec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c '
registration_required() {
  case "$event" in
    PreToolUse|"")
      printf "%s\n" "IronTrellis could not verify this project'"'"'s hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal." >&2
      exit 2 ;;
    SessionStart)
      printf "%s\n" "IronTrellis needs a new hook installation for this account. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal." >&2 ;;
    *) printf "%s\n" "IronTrellis could not verify the plugin installation." >&2 ;;
  esac
  exit 1
}
# Check before dispatch. Shells can add PWD, SHLVL or _ themselves.
# Compare with the same shell started from only the two fixed entries.
if [ "${PATH-}" != /usr/bin:/bin ] || [ "${LC_ALL-}" != C ] ||
   [ "${NODE_OPTIONS+x}" = x ] ||
   ! launch_env=$(/usr/bin/env) ||
   ! clean_env=$(/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c "/usr/bin/env") ||
   [ -z "$clean_env" ] || [ "$launch_env" != "$clean_env" ]; then
  event=PreToolUse
  registration_required
fi
unset launch_env clean_env
event=${1-}
case "$event" in
  SessionStart|PreToolUse|Stop|SessionEnd) ;;
  "") registration_required ;;
  *) exit 1 ;;
esac
case "$#:$0" in
  1:/*) ;;
  *) registration_required ;;
esac
case "$(/usr/bin/uname -s 2>/dev/null)" in
  Darwin) format=mac ;;
  Linux) format=linux ;;
  MINGW*|MSYS*|CYGWIN*)
    printf "%s\n" "The IronTrellis plugin is unsupported on Windows. Use the hook route." >&2
    if [ "$event" = PreToolUse ]; then exit 2; fi
    exit 1 ;;
  *) registration_required ;;
esac
fail() {
  [ "$event" = PreToolUse ] || exit 1
  printf "%s\n" "IronTrellis could not confirm a hook answer. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying." >&2
  exit 2
}
finish() {
  trap "" TERM INT HUP
  case "$1" in 0|2) exit "$1" ;; *) exit 2 ;; esac
}
forward() {
  trap "" TERM INT HUP
  [ -z "$result" ] || finish "$result"
  p=${child:-$!}
  [ -n "$p" ] || fail
  if kill -"$1" "$p" 2>/dev/null; then
    for i in 1 2 3 4 5 6 7 8; do
      kill -0 "$p" 2>/dev/null || break
      /bin/sleep 0.075 </dev/null >/dev/null 2>&1 || break
    done
    if kill -0 "$p" 2>/dev/null; then kill -KILL "$p" 2>/dev/null; fi
  fi
  wait "$p" 2>/dev/null
  finish "$?"
}
run() {
  if [ "$event" != PreToolUse ]; then
    "$@" plugin claude-code "$event" --entry=plugin.v1
    code=$?
    if [ "$code" -eq 2 ]; then exit 1; fi
    exit "$code"
  fi
  child=; result=
  trap "forward TERM" TERM
  trap "forward INT" INT
  trap "forward HUP" HUP
  exec 3<&0
  "$@" plugin claude-code "$event" --entry=plugin.v1 <&3 3<&- &
  child=$!
  exec 3<&-
  wait "$child" 2>/dev/null
  result=$?
  finish "$result"
}
# The login is obtained from the OS. Only the checked login name enters
# the literal tilde expansion. Never evaluate a home directory or a pin.
login=$(/usr/bin/id -un 2>/dev/null) || registration_required
case "$login" in '"'"''"'"'|-*|*[!A-Za-z0-9._-]*) registration_required ;; esac
eval "account_home=~$login" || registration_required
case "$account_home" in /|*/|*'"'"'
'"'"'*) registration_required ;; /*) ;; *) registration_required ;; esac
uid=$(/usr/bin/id -u 2>/dev/null) || registration_required
case "$uid" in '"'"''"'"'|*[!0-9]*) registration_required ;; esac
metadata() {
  if [ "$format" = mac ]; then /usr/bin/stat -f '"'"'%u:%Lp:%l:%z'"'"' "$1" 2>/dev/null
  else /usr/bin/stat -c '"'"'%u:%a:%h:%s'"'"' "$1" 2>/dev/null; fi
}
guard=$account_home/.irontrellis/guard
for dir in "$account_home" "$account_home/.irontrellis" "$guard"; do
  [ -d "$dir" ] && [ ! -L "$dir" ] || registration_required
  meta=$(metadata "$dir") || registration_required
  case "$meta" in "$uid":7[0145][0145]:*) ;; *) registration_required ;; esac
done
case "$meta" in "$uid":700:*) ;; *) registration_required ;; esac
pin=$guard/plugin-runtime
for file in "$guard/account.json" "$pin"; do
  [ -f "$file" ] && [ ! -L "$file" ] && [ -s "$file" ] || registration_required
  meta=$(metadata "$file") || registration_required
  case "$meta" in "$uid":600:1:*) ;; *) registration_required ;; esac
done
[ "${meta##*:}" -le 65536 ] || registration_required
read_pin() {
  IFS= read -r node && IFS= read -r launcher || return 1
  extra=
  if IFS= read -r extra || [ -n "$extra" ]; then return 1; fi
  [ "$((${#node} + ${#launcher} + 2))" -eq "${meta##*:}" ]
}
read_pin 2>/dev/null < "$pin" || registration_required
case "$node" in /*) ;; *) registration_required ;; esac
case "$launcher" in /*/bin/irontrellis-hook.mjs) ;; *) registration_required ;; esac
[ -f "$node" ] && [ ! -L "$node" ] && [ -x "$node" ] || fail
[ -f "$launcher" ] && [ ! -L "$launcher" ] || fail
bin=${launcher%/*}
[ "$(cd -P "$bin" 2>/dev/null && pwd -P)" = "$bin" ] || fail
manifest="${bin%/*}/package.json"
[ -f "$manifest" ] && [ ! -L "$manifest" ] || fail
/usr/bin/grep -Eq '"'"'"name"[[:space:]]*:[[:space:]]*"@ramex-labs/irontrellis-hooks"'"'"' "$manifest" 2>/dev/null || fail
if /usr/bin/grep -Eq '"'"'"version"[[:space:]]*:[[:space:]]*"1[.]0[.]0-rc[.][0-3]([.][0-9]+)*"'"'"' "$manifest" 2>/dev/null; then
  if [ "$event" = PreToolUse ]; then
    printf "%s\n" "The IronTrellis plugin requires a newer version of @ramex-labs/irontrellis-hooks. The call is refused. Upgrade the package with npm in your own terminal. Upgrading means reinstalling. Run irontrellis-hook install claude-code --plugin with the appropriate scope." >&2
    exit 2
  fi
  printf "%s\n" "Upgrade @ramex-labs/irontrellis-hooks with npm in your own terminal." >&2
  exit 1
fi
# Only this release'"'"'s entry form is qualified with the installed script.
/usr/bin/grep -Eq '"'"'"version"[[:space:]]*:[[:space:]]*"1[.]0[.]0-rc[.]4"'"'"' "$manifest" 2>/dev/null || registration_required
run /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C "$node" "$launcher"
' "$0" "$@"
