#!/usr/bin/env bash

# Compile against the isolated build; callers own markers and execution.
probe_build () {
    local build_output worktree pc_dir probe_flags

    build_output="$(tools/build-driver 2>&1)" || {
        printf '%s\n' "$build_output" >&2
        return 1
    }

    worktree="$(printf '%s\n' "$build_output" | sed -n 's/^worktree=//p')"
    if [[ -z "$worktree" || ! -d "$worktree/builddir" ]]; then
        echo "${0##*/}: could not locate isolated build" >&2
        return 1
    fi

    pc_dir="$worktree/builddir/meson-uninstalled"
    probe_flags="$(PKG_CONFIG_PATH="$pc_dir${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" \
        pkg-config --cflags --libs libfprint-2-uninstalled)" || return 1
    PKG_CONFIG_PATH="$pc_dir${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" \
        cc -std=gnu11 -Wall -Wextra -Werror \
           "$1" $probe_flags -o "$2" || return

    probe_library_path="$worktree/builddir/libfprint"
}
