#!/bin/sh
# STAND-IN for Claude Code, in the screen test image only: a turn shows its prompt in an xterm on the sandbox's display,
# with a clock, for 40 s, then ends. It calls no model and does no work.
if [ -n "$DISPLAY" ]; then
  xterm -geometry 92x26+60+60 -fa DejaVuSansMono -fs 13 -T "stand-in agent turn" -e sh -c 'echo "A stand-in agent turn (screen test image), not Claude Code."; echo; cat /work/.pavilion/prompt 2>/dev/null; echo; while :; do date -u +%H:%M:%S; sleep 1; done' &
  xclock -geometry 260x260+980+80 -update 1 &
fi
sleep 40
echo "stand-in turn done"
