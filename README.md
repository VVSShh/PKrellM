# pkrellm.pl - a GKrellM-style system monitor for the terminal (Linux, /proc)

Pure text interface: ANSI escapes + Unicode block characters, no CPAN
modules needed (only Perl core modules).

Panels: clock, CPU, memory/swap, network, disk I/O, filesystems, ZFS pools,
        top processes, system (uptime, load, temperature, battery)

Usage:  perl pkrellm.pl [--interval SECS] [--width COLS] [--top-n N] [--mono] [--once]

Keys:   q quit       + / -  faster / slower updates
        1..9 toggle panels   t top sort (CPU/MEM)
        [ / ] top count      k toggle kernel threads
        p pause      Ctrl-C quit
