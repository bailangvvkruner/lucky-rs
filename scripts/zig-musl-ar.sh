#!/bin/bash
ZIG="${LUCKY_ZIG:-/workspace/luajit-arena/bin/zig}"
exec "$ZIG" ar "$@"
