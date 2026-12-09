#!/usr/bin/env perl
#
# pkrellm.pl - a GKrellM-style system monitor for the terminal (Linux, /proc)
#
# Pure text interface: ANSI escapes + Unicode block characters, no CPAN
# modules needed (only Perl core modules).
#
# Panels: clock, CPU, memory/swap, network, disk I/O, filesystems, ZFS pools,
#         top processes, system (uptime, load, temperature, battery)
#
# Usage:  perl pkrellm.pl [--interval SECS] [--width COLS] [--top-n N] [--mono] [--once]
#
# Keys:   q quit       + / -  faster / slower updates
#         1..9 toggle panels   t top sort (CPU/MEM)
#         [ / ] top count      k toggle kernel threads
#         p pause      Ctrl-C quit

use strict;
use warnings;
use utf8;
use POSIX qw(:termios_h floor strftime waitpid);
use Time::HiRes qw(time sleep alarm);
use IO::Select;
use List::Util qw(sum max min);
use Getopt::Long qw(GetOptions);
use Sys::Hostname qw(hostname);

binmode(STDOUT, ':encoding(UTF-8)');

# Resolve TIOCGWINSZ without spawning external processes
my $TIOCGWINSZ = do {
    my $val;
    eval {
        require 'sys/ioctl.ph';
        $val = &TIOCGWINSZ if defined &TIOCGWINSZ;
    };
    $val // 0x5413; # Linux x86_64/arm64 standard TIOCGWINSZ
};

use constant PF_KTHREAD => 0x00200000;

# ------------------------------------------------------------------ config

my %cfg = (
    interval      => 1.0,
    width         => 0,
    mono          => 0,
    once          => 0,
    hist          => 600,
    top_n         => 3,
    hide_kthreads => 0,
    top_iv        => 1.0,
    fs_iv         => 10,
    fs_fail_iv    => 30,
    zfs_iv        => 10,
    zfs_fail_iv   => 30,
    scrub_iv      => 60,
    sys_glob_iv   => 30,
    cmd_timeout   => 2.0,
);

sub usage {
    print "usage: $0 [--interval SECS] [--width COLS] [--top-n N] [--mono] [--once]\n";
    exit 0;
}
GetOptions(
    'interval|i=f' => \$cfg{interval},
    'width|w=i'    => \$cfg{width},
    'top-n|n=i'    => \$cfg{top_n},
    'mono'         => \$cfg{mono},
    'once'         => \$cfg{once},
    'help|h'       => \&usage,
) or exit 1;
$cfg{interval} = 1.0 if $cfg{interval} < 0.1;
$cfg{top_n}    = max(1, min(15, $cfg{top_n}));
$cfg{mono}     = 1 unless -t STDOUT;

die "pkrellm: needs a Linux /proc filesystem\n" unless -r '/proc/stat';

my $PAGE_SIZE = do {
    my $sc = eval { POSIX::sysconf(POSIX::_SC_PAGESIZE()) };
    ($sc && $sc > 0) ? $sc : 4096;
};

sub has_cmd {
    my ($bin) = @_;
    for my $dir (split /:/, $ENV{PATH} // '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin') {
        next unless length $dir;
        my $p = "$dir/$bin";
        return 1 if -x $p && !-d $p;
    }
    return 0;
}

my $HAS_ZPOOL = has_cmd('zpool');

my %C = (
    user   => [63, 185, 80],    sys    => [210, 153, 34],  io     => [248, 81, 73],
    rx     => [88, 166, 255],   tx     => [240, 136, 62],  rd     => [163, 113, 255],
    wr     => [224, 95, 166],   mem    => [63, 185, 80],   cache  => [47, 122, 59],
    swap   => [210, 153, 34],   fs     => [88, 166, 255],  zfs    => [57, 197, 207],
    zfs_ok => [63, 185, 80],    zfs_sc => [88, 166, 255],  zfs_dg => [248, 81, 73],
    top    => [163, 113, 255],  text   => [208, 216, 224], dim    => [125, 133, 144],
    rule   => [75, 82, 98],     title  => [150, 170, 205],
);

my @PANELS = (
    [clock => 'Clock'],
    [cpu   => 'CPU'],
    [mem   => 'Memory'],
    [net   => 'Network'],
    [disk  => 'Disk I/O'],
    [fs    => 'Filesystems'],
    [zfs   => 'ZFS'],
    [top   => 'Top'],
    [sys   => 'System'],
);
my %show = map { $_->[0] => 1 } @PANELS;
$show{zfs} = 0 unless $HAS_ZPOOL;

my $top_mode = 'cpu'; # 'cpu' or 'mem'

# ---------------------------------------------------------------- helpers

sub paint {
    my ($c, $s) = @_;
    return $s if $cfg{mono};
    return sprintf("\e[38;2;%d;%d;%dm%s\e[0m", @$c, $s);
}
sub bold { my $s = shift; $cfg{mono} ? $s : "\e[1m$s\e[0m" }

# Unicode display width (handles 2-column Wide/Fullwidth & 0-column combining chars).
# prop_invmap() loads a large table, so defer it until a non-ASCII character
# actually needs an East_Asian_Width lookup (ASCII-only/mono runs never pay for it).
my ($EAW_STARTS, $EAW_VALS, $EAW_TRIED);
my %CHAR_W_CACHE;

sub load_eaw {
    return if $EAW_TRIED;
    $EAW_TRIED = 1;
    my $ok = eval {
        require Unicode::UCD;
        ($EAW_STARTS, $EAW_VALS) = Unicode::UCD::prop_invmap('East_Asian_Width');
        1;
    };
    warn "pkrellm: Unicode width table unavailable: $@" unless $ok;
}

sub char_width {
    my ($ch) = @_;
    my $cp = ord $ch;
    return 1 if $cp >= 0x20 && $cp <= 0x7E;
    return 0 if $cp < 0x20 || ($cp >= 0x7F && $cp <= 0x9F);
    return $CHAR_W_CACHE{$cp} if exists $CHAR_W_CACHE{$cp};
    return ($CHAR_W_CACHE{$cp} = 0) if $ch =~ /\p{M}|\p{Cf}/;

    load_eaw();
    return ($CHAR_W_CACHE{$cp} = 1) unless defined $EAW_STARTS;

    my ($lo, $hi) = (0, $#$EAW_STARTS);
    while ($lo <= $hi) {
        my $mid = ($lo + $hi) >> 1;
        if ($EAW_STARTS->[$mid] <= $cp) { $lo = $mid + 1 }
        else                           { $hi = $mid - 1 }
    }
    my $prop = $hi >= 0 ? $EAW_VALS->[$hi] : 'N';
    my $w = ($prop eq 'W' || $prop eq 'F') ? 2 : 1;
    return ($CHAR_W_CACHE{$cp} = $w);
}

sub vlen {
    my $s = shift;
    $s =~ s/\e\[[0-9;]*m//g;
    return length($s) if $s !~ /[^\x20-\x7E]/;
    my $w = 0;
    $w += char_width($_) for split //, $s;
    return $w;
}

# Truncate to N visible terminal columns, keeping ANSI escape sequences intact
sub trunc {
    my ($s, $n) = @_;
    $n = 0 if $n < 0;
    my ($out, $v) = ('', 0);
    while ($s =~ /\G(\e\[[0-9;]*m|.)/gcs) {
        my $t = $1;
        if (substr($t, 0, 1) eq "\e") { $out .= $t; next }
        my $cw = char_width($t);
        last if $v + $cw > $n;
        $out .= $t;
        $v += $cw;
    }
    return $out . ($cfg{mono} ? '' : "\e[0m");
}

sub center {
    my ($s, $w) = @_;
    my $l = int(($w - vlen($s)) / 2);
    $l = 0 if $l < 0;
    return (' ' x $l) . $s;
}

# left text + right text on one line, never exceeding $w columns
sub lr {
    my ($l, $r, $w) = @_;
    return '' if $w <= 0;
    my $rw = vlen($r);
    if ($rw >= $w) {
        return trunc($r, $w);
    }
    my $max_lw = $w - $rw - 1;
    if ($max_lw <= 0) {
        return (' ' x ($w - $rw)) . $r;
    }
    if (vlen($l) > $max_lw) {
        $l = trunc($l, $max_lw);
    }
    my $gap = $w - vlen($l) - $rw;
    $gap = 1 if $gap < 1;
    return $l . (' ' x $gap) . $r;
}

sub slurp {
    my $f = shift;
    open(my $fh, '<', $f) or return '';
    local $/;
    my $d = <$fh>;
    close $fh;
    return defined $d ? $d : '';
}

sub terminate_pgrp {
    my ($pid) = @_;
    return unless defined $pid && $pid > 0;
    kill 'TERM', -$pid;
    my $deadline = time + 0.15;
    while (time < $deadline) {
        my $res = waitpid($pid, &POSIX::WNOHANG);
        return if $res == $pid || $res < 0;
        sleep(0.02);
    }
    kill 'KILL', -$pid;
    waitpid($pid, 0);
}

# Run an external command with a timeout so hung calls don't block,
# cleanly terminating and reaping timed-out children.
# Returns (ok, output_string).
sub run_cmd_timeout {
    my ($timeout, @cmd) = @_;
    return (0, undef) unless @cmd;

    my $pid;
    my $timed_out = 0;
    my $out = '';
    my $status = -1;

    eval {
        local $SIG{ALRM} = sub {
            $timed_out = 1;
            terminate_pgrp($pid);
            die "alarm\n";
        };
        alarm($timeout);

        $pid = open(my $fh, '-|');
        if (!defined $pid) {
            alarm(0);
            die "fork failed: $!\n";
        }

        if ($pid == 0) {
            setpgrp(0, 0);
            open(STDERR, '>', '/dev/null');
            { exec @cmd; }
            POSIX::_exit(127);
        }

        setpgrp($pid, $pid);
        local $/;
        $out = <$fh>;
        close $fh;
        $status = $?;

        my $waited = waitpid($pid, 0);
        $status = $? if $waited == $pid && $? != -1;
        $pid = undef;
        alarm(0);
        1;
    } or do {
        alarm(0);
        terminate_pgrp($pid) if defined $pid;
        return (0, undef);
    };

    return (0, undef) if $timed_out || !defined $out || $status != 0;
    return (1, $out);
}

sub fmt_bytes {
    my $b = shift;
    $b = 0 if !defined $b || $b < 0;
    my @u = qw(B K M G T P);
    my $i = 0;
    while ($b >= 1024 && $i < $#u) { $b /= 1024; $i++ }
    return sprintf('%d%s', $b, $u[0]) if $i == 0;
    return sprintf($b < 10 ? '%.1f%s' : '%.0f%s', $b, $u[$i]);
}

sub blend {
    my ($a, $b, $t) = @_;
    $t = 0 if $t < 0;
    $t = 1 if $t > 1;
    return [map { int($a->[$_] + ($b->[$_] - $a->[$_]) * $t) } 0 .. 2];
}
sub heat {
    my $p = shift;
    return $p < 50 ? blend($C{user}, $C{sys}, $p / 50)
                   : blend($C{sys}, $C{io}, ($p - 50) / 50);
}

sub nice_max {
    my ($v, $floor) = @_;
    $v *= 1.1;
    $v = $floor if $v < $floor;
    my $mag = 10 ** floor(log($v) / log(10));
    for my $m (1, 2, 5, 10) { return $m * $mag if $m * $mag >= $v }
    return $v;
}

# ---------------------------------------------------------------- drawing

my @BLOCKS = (' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█');

# Stacked history chart using 1/8-height block characters.
sub chart {
    my ($hist, $colors, $w, $h, $max) = @_;
    return (('') x $h) if $w <= 0;
    my @cols = @$hist;
    shift @cols while @cols > $w;
    my $off   = $w - @cols;
    my $units = $h * 8;
    my @grid  = map { [(' ') x $w] } 1 .. $h;

    for my $ci (0 .. $#cols) {
        my @v = @{ $cols[$ci] };
        my ($s, @cum) = (0);
        for (@v) { $s += $_; push @cum, $s }
        my $total = $max > 0 ? int($s / $max * $units + 0.5) : 0;
        $total = $units if $total > $units;
        $total = 1 if $total == 0 && $s > 0;
        for my $r (0 .. $h - 1) {
            my $fill = $total - 8 * $r;
            last if $fill <= 0;
            $fill = 8 if $fill > 8;
            my $pos = ($r * 8 + $fill / 2) / $units * $max;
            my $si = $#cum;
            for my $i (0 .. $#cum) { if ($pos <= $cum[$i]) { $si = $i; last } }
            $grid[$h - 1 - $r][$off + $ci] = paint($colors->[$si], $BLOCKS[$fill]);
        }
    }
    return map { join('', @$_) } @grid;
}

# horizontal bar made of segments [fraction, color]
sub bar {
    my ($w, @segs) = @_;
    return '' if $w <= 0;
    my ($out, $used) = ('', 0);
    for my $s (@segs) {
        my $n = int($s->[0] * $w + 0.5);
        $n = 1 if $n == 0 && $s->[0] > 0.004 && $used < $w;
        $n = $w - $used if $used + $n > $w;
        next if $n <= 0;
        $out .= paint($s->[1], '█' x $n);
        $used += $n;
    }
    $out .= paint($C{dim}, '░' x ($w - $used)) if $used < $w;
    return $out;
}

# "Label [bar] text", degrading gracefully when $w is narrow
sub meter {
    my ($label, $lw, $segs, $text, $w) = @_;
    my $tw = vlen($text);
    my $bw = $w - $lw - 1 - $tw - 1;
    if ($bw >= 1) {
        return paint($C{dim}, sprintf('%-*s', $lw, $label)) . ' '
             . bar($bw, @$segs) . ' ' . paint($C{text}, $text);
    }
    return lr(paint($C{dim}, $label), paint($C{text}, $text), $w);
}

# GKrellM-style bottom delimiter line for a panel
sub panel_footer_rule {
    my ($title, $w) = @_;
    return () unless defined $title && length $title;
    return () if $w <= 0;
    my $label = " $title ";
    my $prefix = '──';
    if ($w <= vlen($prefix) + vlen($label)) {
        return (paint($C{title}, trunc($title, $w)));
    }
    my $rem = $w - vlen($prefix) - vlen($label);
    return (paint($C{rule}, $prefix) . paint($C{title}, $label) . paint($C{rule}, '─' x $rem));
}

# ---------------------------------------------------------------- samplers

my (%prev, %hist, %tot, %cpu, %mem, %net, %disk, @core_vals, @fs_rows, @zfs_rows, %zfs_arc, @top_rows, @top_all_procs, %sys);
my ($fs_next_t, $zfs_next_t, $scrub_next_t, $sys_glob_t, $top_t) = (0, 0, 0, 0, 0);
my ($total_jiffies_cum, $top_last_jiffies) = (0, 0);
my (%scrubbing_pools, %prev_proc_ticks, %proc_name_cache, @temp_sensors, $bat_dir);
%tot = (rx => 0, tx => 0, dr => 0, dw => 0);

sub push_hist {
    my ($id, $v) = @_;
    my $h = ($hist{$id} //= []);
    push @$h, $v;
    shift @$h while @$h > $cfg{hist};
}

sub sample_cpu {
    my @cores;
    my $stat = slurp('/proc/stat');
    for my $line (split /\n/, $stat) {
        next unless $line =~ /^(cpu\d*)\s+(.+)$/;
        my ($name, $rest) = ($1, $2);
        my @f = (split ' ', $rest)[0 .. 7];
        $_ //= 0 for @f;
        if (my $p = $prev{"cpu,$name"}) {
            my @d = map { max(0, $f[$_] - $p->[$_]) } 0 .. 7;
            my $total = sum(@d);
            if ($total > 0) {
                my ($u, $n, $s, $i, $w, $q, $sq) = @d;
                my $busy = 100 * ($total - $i - $w) / $total;
                if ($name eq 'cpu') {
                    $total_jiffies_cum += $total;
                    %cpu = (
                        user => 100 * ($u + $n) / $total,
                        sys  => 100 * ($s + $q + $sq) / $total,
                        io   => 100 * $w / $total,
                        busy => $busy,
                    );
                    push_hist('cpu', [@cpu{qw(user sys io)}]);
                } else {
                    push @cores, $busy;
                }
            }
        }
        $prev{"cpu,$name"} = \@f;
    }
    @core_vals = @cores;
}

sub sample_mem {
    my %m;
    for my $line (split /\n/, slurp('/proc/meminfo')) {
        $m{$1} = $2 * 1024 if $line =~ /^(\w+):\s+(\d+)/;
    }
    $_ //= 0 for @m{qw(MemTotal MemFree Buffers Cached SReclaimable SwapTotal SwapFree)};
    return unless $m{MemTotal};
    # MemAvailable already accounts for page cache/reclaimable slab, so Cached
    # (which includes SReclaimable on modern kernels) must not be added again.
    my $cache = exists $m{MemAvailable}
        ? max(0, $m{MemAvailable} - $m{MemFree})
        : $m{Buffers} + $m{Cached} + $m{SReclaimable};
    my $used  = exists $m{MemAvailable} ? $m{MemTotal} - $m{MemAvailable}
                                         : $m{MemTotal} - $m{MemFree} - $cache;
    $used = 0 if $used < 0;
    my $sused = max(0, $m{SwapTotal} - $m{SwapFree});
    %mem = (total => $m{MemTotal}, used => $used, cache => $cache,
            stotal => $m{SwapTotal}, sused => $sused);
}

sub sample_net {
    my $dt = shift;
    my ($rx, $tx) = (0, 0);
    for my $line (split /\n/, slurp('/proc/net/dev')) {
        next unless $line =~ /^\s*([^:\s]+):\s*(.*)$/;
        my ($ifc, $rest) = ($1, $2);
        next if $ifc eq 'lo' || $ifc =~ /^(docker|veth|br-|virbr)/;
        my @f = split ' ', $rest;
        $rx += $f[0] // 0;
        $tx += $f[8] // 0;
    }
    if ($prev{net} && $dt > 0) {
        my $drx = max(0, $rx - $prev{net}[0]);
        my $dtx = max(0, $tx - $prev{net}[1]);
        $tot{rx} += $drx;
        $tot{tx} += $dtx;
        %net = (rx => $drx / $dt, tx => $dtx / $dt);
        push_hist('net', [$net{rx}, $net{tx}]);
    }
    $prev{net} = [$rx, $tx];
}

# Whole-disk name for a partition, if it is one of the tracked families.
sub disk_parent_dev {
    my ($name) = @_;
    return $1 if $name =~ /^((?:sd|vd|xvd|hd)[a-z]+)\d+$/;
    return $1 if $name =~ /^(nvme\d+n\d+)p\d+$/;
    return $1 if $name =~ /^(mmcblk\d+)p\d+$/;
    return undef;
}

sub sample_disk {
    my $dt = shift;
    my (%dev, %has_part);
    for my $line (split /\n/, slurp('/proc/diskstats')) {
        my @f = split ' ', $line;
        next if @f < 10;
        my $name = $f[2];
        next unless $name =~ /^(?:(?:sd|vd|xvd|hd)[a-z]+\d*|nvme\d+n\d+(?:p\d+)?|mmcblk\d+(?:p\d+)?)$/;
        $dev{$name} = [$f[5] * 512, $f[9] * 512];
        my $parent = disk_parent_dev($name);
        $has_part{$parent} = 1 if defined $parent;
    }
    # /proc/diskstats reports a whole disk and its partitions separately, with
    # the same I/O. Count only partitions when present so nothing is doubled.
    my ($r, $w) = (0, 0);
    for my $name (keys %dev) {
        next if $has_part{$name};
        $r += $dev{$name}[0];
        $w += $dev{$name}[1];
    }
    if ($prev{disk} && $dt > 0) {
        my $dr = max(0, $r - $prev{disk}[0]);
        my $dw = max(0, $w - $prev{disk}[1]);
        $tot{dr} += $dr;
        $tot{dw} += $dw;
        %disk = (r => $dr / $dt, w => $dw / $dt);
        push_hist('disk', [$disk{r}, $disk{w}]);
    }
    $prev{disk} = [$r, $w];
}

sub fallback_fs_from_mounts {
    my (@rows, %seen);
    for my $line (split /\n/, slurp('/proc/mounts')) {
        my ($dev, $mnt) = (split ' ', $line)[0, 1];
        next unless defined $dev && defined $mnt;
        next unless $dev =~ m{^/dev/} && $dev !~ m{^/dev/loop};
        next if $seen{$dev}++;
        $mnt =~ s/\\040/ /g;
        push @rows, { mnt => $mnt, pct => 0, used => 0, size => 0 };
    }
    @fs_rows = @rows ? @rows[0 .. min(7, $#rows)] : ();
}

sub sample_fs {
    return unless $show{fs};
    my $now = time;
    return if $now < $fs_next_t;

    # -l restricts df to local filesystems so stalled NFS/FUSE mounts don't hang
    my ($ok, $out) = run_cmd_timeout($cfg{cmd_timeout}, 'df', '-P', '-l', '-k');
    if (!$ok || !defined $out || !length $out) {
        $fs_next_t = $now + $cfg{fs_fail_iv};
        fallback_fs_from_mounts();
        return;
    }

    $fs_next_t = $now + $cfg{fs_iv};
    my (@rows, %seen);
    for my $line (split /\n/, $out) {
        next unless $line =~ m{^(/dev/\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+(.+)$};
        my ($dev, $blocks, $used, $avail, $pct, $mnt) = ($1, $2, $3, $4, $5, $6);
        next if $dev =~ m{^/dev/loop} || $seen{$dev}++;
        my $size = ($used + $avail) * 1024;
        push @rows, {
            mnt  => $mnt,
            pct  => $pct,
            used => $used * 1024,
            size => $size,
        };
    }
    @fs_rows = @rows ? @rows[0 .. min(7, $#rows)] : ();
}

sub sample_zfs_arc {
    my $raw = slurp('/proc/spl/kstat/zfs/arcstats');
    if (!length $raw) {
        %zfs_arc = ();
        return;
    }
    my %a;
    for my $line (split /\n/, $raw) {
        $a{$1} = $2 if $line =~ /^(size|c_max|hits|misses)\s+\d+\s+(\d+)/;
    }
    return unless defined $a{size};
    my $hits   = $a{hits}   // 0;
    my $misses = $a{misses} // 0;
    my $total  = $hits + $misses;
    my $hit_pct = $total > 0 ? (100.0 * $hits / $total) : 0;
    %zfs_arc = (
        size    => $a{size},
        c_max   => $a{c_max} // 0,
        hit_pct => $hit_pct,
    );
}

sub refresh_zfs_scrub_status {
    my $now = time;
    return if $now < $scrub_next_t;

    my ($ok, $st) = run_cmd_timeout($cfg{cmd_timeout}, 'zpool', 'status');
    if (!$ok || !defined $st || !length $st) {
        $scrub_next_t = $now + $cfg{zfs_fail_iv};
        %scrubbing_pools = ();
        return;
    }

    $scrub_next_t = $now + $cfg{scrub_iv};
    my %scanning;
    my $cur_pool = '';
    for my $line (split /\n/, $st) {
        if ($line =~ /^\s*pool:\s+(\S+)/) {
            $cur_pool = $1;
        } elsif ($cur_pool ne ''
                 && $line =~ /^\s*scan:\s+(scrub|resilver)\s+in progress/i) {
            # zpool status reports both "scrub in progress" and
            # "resilver in progress"; completed/canceled scans are ignored.
            $scanning{$cur_pool} = lc $1;
        }
    }
    %scrubbing_pools = %scanning;
}

sub sample_zfs {
    return unless $show{zfs};
    sample_zfs_arc();
    return unless $HAS_ZPOOL;

    refresh_zfs_scrub_status();
    my $now = time;
    return if $now < $zfs_next_t;

    my ($ok, $out) = run_cmd_timeout($cfg{cmd_timeout}, 'zpool', 'list', '-H', '-p', '-o', 'name,alloc,free,health');
    if (!$ok || !defined $out) {
        $zfs_next_t = $now + $cfg{zfs_fail_iv};
        @zfs_rows = ();
        return;
    }

    $zfs_next_t = $now + $cfg{zfs_iv};
    if ($out eq '') {
        @zfs_rows = ();
        return;
    }

    my @rows;
    for my $line (split /\n/, $out) {
        my @f = split /\t/, $line;
        next if @f < 3;
        my ($name, $used, $avail, $health) = ($f[0], $f[1], $f[2], $f[3] // 'ONLINE');
        next unless $used =~ /^\d+$/ && $avail =~ /^\d+$/;
        my $total = $used + $avail;
        my $pct = $total > 0 ? int(($used * 100 / $total) + 0.5) : 0;

        my $scan = $scrubbing_pools{$name};
        my $color;
        if ($health =~ /^(DEGRADED|FAULTED|UNAVAIL|REMOVED|OFFLINE|SUSPENDED)$/i) {
            $color = $C{zfs_dg};
        } elsif (defined $scan || $health =~ /\b(?:SCRUB|RESILVER)(?:ING)?\b/i) {
            $color = $C{zfs_sc};
        } elsif ($pct >= 90) {
            $color = $C{io};
        } else {
            $color = $C{zfs_ok};
        }

        push @rows, {
            mnt   => $name,
            pct   => min(100, max(0, $pct)),
            used  => $used,
            size  => $total,
            color => $color,
            scan  => $scan,
        };
    }
    @zfs_rows = @rows[0 .. min(7, $#rows)];
}

sub proc_name_for_pid {
    my ($pid, $comm) = @_;
    # Key the cache on comm as well: a recycled PID (or an exec) must not
    # inherit the previous process's display name.
    my $cached = $proc_name_cache{$pid};
    return $cached->[0] if $cached && defined $cached->[1] && $cached->[1] eq $comm;
    my $cmd = slurp("/proc/$pid/cmdline");
    $cmd =~ tr/\0/ /;
    $cmd =~ s/\s+$//;
    my $name = length($cmd) ? (split ' ', $cmd)[0] : $comm;
    $name =~ s{^.*/}{};
    $name = $comm unless length $name;
    $proc_name_cache{$pid} = [$name, $comm];
    return $name;
}

sub sort_and_slice_top {
    my @procs = @top_all_procs;
    if ($top_mode eq 'mem') {
        @procs = sort { $b->{mem} <=> $a->{mem} || $b->{cpu} <=> $a->{cpu} } @procs;
    } else {
        @procs = sort { $b->{cpu} <=> $a->{cpu} || $b->{mem} <=> $a->{mem} } @procs;
    }
    my $limit = min($cfg{top_n} - 1, $#procs);
    @top_rows = $limit >= 0 ? @procs[0 .. $limit] : ();
}

sub sample_top {
    my ($force) = @_;
    return unless $show{top};

    my $now = time;
    if (!$force && $top_t && ($now - $top_t) < $cfg{top_iv}) {
        sort_and_slice_top();
        return;
    }
    $top_t = $now;

    my $mem_total = $mem{total} || 0;
    my $tot_j = $total_jiffies_cum - $top_last_jiffies;
    # A forced refresh straight after a regular sample has a ~0 jiffy delta;
    # recomputing from it would blank the Top CPU column for a whole interval.
    # Require a meaningful delta instead of keying off the force flag (--once
    # also forces samples, and there the delta is a full interval).
    my $do_cpu = $tot_j >= 10 && %prev_proc_ticks;
    # Seed the baselines on the very first scan even though there is no delta
    # yet, so the next scan has something to compare against.
    my $seed = $do_cpu || !%prev_proc_ticks;
    $top_last_jiffies = $total_jiffies_cum if $seed;

    my (%next_ticks, %alive_pids, %grouped);

    opendir(my $dh, '/proc') or return;
    my @pids = grep { /^\d+$/ } readdir($dh);
    closedir($dh);

    for my $pid (@pids) {
        my $stat = slurp("/proc/$pid/stat");
        next unless length $stat;

        # Extract pid, comm (up to last ')'), and targeted fields from /proc/<pid>/stat:
        # After ') ':
        #  1:state  2:ppid  3:pgrp  4:session  5:tty_nr  6:tpgid
        #  7:flags (field 9)  8..11:faults  12:utime (14)  13:stime (15)
        #  14..21:cutime..vsize  22:rss (24)
        next unless $stat =~ /^(\d+)\s+\((.*)\)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\d+)\s+\S+\s+\S+\s+\S+\s+\S+\s+(\d+)\s+(\d+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(-?\d+)/s;
        my ($p, $comm, $flags, $utime, $stime, $rss_pages) = ($1, $2, $3, $4, $5, $6);
        $alive_pids{$p} = 1;

        my $ticks = $utime + $stime;
        $next_ticks{$p} = $ticks;

        next if $cfg{hide_kthreads} && ($flags & PF_KTHREAD);

        my $cpu_pct = 0;
        if ($do_cpu && defined $prev_proc_ticks{$p}) {
            my $dticks = max(0, $ticks - $prev_proc_ticks{$p});
            $cpu_pct = 100.0 * $dticks / $tot_j;
        }

        my $rss_bytes = max(0, $rss_pages) * $PAGE_SIZE;
        my $mem_pct = $mem_total > 0 ? (100.0 * $rss_bytes / $mem_total) : 0;
        my $name = proc_name_for_pid($p, $comm);

        my $g = ($grouped{$name} //= {
            name  => $name,
            count => 0,
            cpu   => 0.0,
            mem   => 0.0,
            rss   => 0,
        });
        $g->{count}++;
        $g->{cpu} += $cpu_pct;
        $g->{mem} += $mem_pct;
        $g->{rss} += $rss_bytes;
    }

    %prev_proc_ticks = %next_ticks if $seed;
    delete $proc_name_cache{$_} for grep { !$alive_pids{$_} } keys %proc_name_cache;

    @top_all_procs = values %grouped;
    sort_and_slice_top();
}

sub refresh_sys_paths {
    my $now = time;
    return if $sys_glob_t && ($now - $sys_glob_t) < $cfg{sys_glob_iv};
    $sys_glob_t = $now;
    @temp_sensors = (
        glob('/sys/class/thermal/thermal_zone*/temp'),
        glob('/sys/class/hwmon/hwmon*/temp1_input'),
    );
    my ($bat) = glob('/sys/class/power_supply/BAT*');
    $bat_dir = $bat;
}

sub sample_sys {
    return unless $show{sys};
    refresh_sys_paths();

    my $up = (split ' ', slurp('/proc/uptime'))[0];
    if (defined $up) {
        my $s = int $up;
        $sys{uptime} = sprintf('%dd %02d:%02d', int($s / 86400), int($s % 86400 / 3600),
                               int($s % 3600 / 60));
    } else {
        $sys{uptime} = 'n/a';
    }
    my @la = (split ' ', slurp('/proc/loadavg'))[0 .. 2];
    $sys{load} = join('  ', grep { defined } @la);

    my $tmax;
    for my $f (@temp_sensors) {
        my $v = slurp($f);
        $v =~ s/\s+//g;
        next unless $v =~ /^-?\d+$/;
        $tmax = $v if !defined $tmax || $v > $tmax;
    }
    $sys{temp} = defined $tmax ? $tmax / 1000 : undef;

    if ($bat_dir && -d $bat_dir) {
        my ($cap, $st) = (slurp("$bat_dir/capacity"), slurp("$bat_dir/status"));
        s/\s+//g for $cap, $st;
        $sys{bat} = length $cap ? [$cap, lc $st] : undef;
    } else {
        $sys{bat} = undef;
    }
}

# ----------------------------------------------------------------- panels

sub hist_max {
    my ($id, $w, $floor) = @_;
    my @h = @{ $hist{$id} || [] };
    shift @h while @h > $w;
    my $mx = 0;
    for my $row (@h) { my $s = sum(@$row); $mx = $s if $s > $mx }
    return nice_max($mx, $floor);
}

sub panel_clock {
    my $w = shift;
    my @t = localtime;
    return (
        center(bold(paint($C{text}, strftime('%H:%M:%S', @t))), $w),
        center(paint($C{dim}, hostname() . '  ' . strftime('%a %d %b %Y', @t)), $w),
    );
}

sub panel_cpu {
    my $w = shift;
    my @l = chart($hist{cpu} || [], [@C{qw(user sys io)}], $w, 4, 100);
    my $left = join '  ',
        paint($C{user}, sprintf('user %2.0f%%', $cpu{user} // 0)),
        paint($C{sys},  sprintf('sys %2.0f%%',  $cpu{sys}  // 0)),
        paint($C{io},   sprintf('io %2.0f%%',   $cpu{io}   // 0));
    push @l, lr($left, bold(paint($C{text}, sprintf('%3.0f%%', $cpu{busy} // 0))), $w);
    if (@core_vals > 1) {
        my $cores = '';
        for my $v (@core_vals) {
            last if vlen($cores) >= $w - 6;
            my $i = int($v / 100 * 8 + 0.5);
            $i = 1 if $i == 0 && $v > 0.5;
            $cores .= paint(heat($v), $BLOCKS[$i] eq ' ' ? '▁' : $BLOCKS[$i]);
        }
        push @l, paint($C{dim}, 'Cores ') . $cores;
    }
    return @l;
}

sub panel_mem {
    my $w = shift;
    return (paint($C{dim}, 'no data')) unless $mem{total};
    my $fu = $mem{used} / $mem{total};
    my $fc = min($mem{cache} / $mem{total}, 1 - $fu);
    my @l = meter('Mem', 5, [[$fu, $C{mem}], [$fc, $C{cache}]],
        sprintf('%s/%s %2.0f%%', fmt_bytes($mem{used}), fmt_bytes($mem{total}), $fu * 100), $w);
    if ($mem{stotal} > 0) {
        my $fs = $mem{sused} / $mem{stotal};
        push @l, meter('Swap', 5, [[$fs, $C{swap}]],
            sprintf('%s/%s %2.0f%%', fmt_bytes($mem{sused}), fmt_bytes($mem{stotal}), $fs * 100), $w);
    } else {
        push @l, paint($C{dim}, 'Swap  none');
    }
    return @l;
}

sub io_panel {
    my ($id, $w, $floor, $colors, $rates, $totals, $glyphs) = @_;
    my $max = hist_max($id, $w, $floor);
    my @l = chart($hist{$id} || [], $colors, $w, 3, $max);
    my $left = join '  ',
        paint($colors->[0], sprintf('%s %s/s', $glyphs->[0], fmt_bytes($rates->[0] // 0))),
        paint($colors->[1], sprintf('%s %s/s', $glyphs->[1], fmt_bytes($rates->[1] // 0)));
    push @l, lr($left, paint($C{dim}, 'max ' . fmt_bytes($max) . '/s'), $w);
    push @l, paint($C{dim}, sprintf('Σ %s %s  %s %s', $glyphs->[0], fmt_bytes($totals->[0]),
                                    $glyphs->[1], fmt_bytes($totals->[1])));
    return @l;
}

sub panel_net {
    my $w = shift;
    return io_panel('net', $w, 8192, [@C{qw(rx tx)}], [$net{rx}, $net{tx}],
                    [$tot{rx}, $tot{tx}], ['▼', '▲']);
}

sub panel_disk {
    my $w = shift;
    return io_panel('disk', $w, 65536, [@C{qw(rd wr)}], [$disk{r}, $disk{w}],
                    [$tot{dr}, $tot{dw}], ['R', 'W']);
}

sub render_mount_rows {
    my ($rows, $w, $default_color, $empty_msg) = @_;
    return (paint($C{dim}, $empty_msg)) unless @$rows;
    my $lw = min(14, max(map { vlen($_->{mnt}) } @$rows));
    $lw = 4 if $lw < 4;
    my @l;
    for my $r (@$rows) {
        my $m = $r->{mnt};
        if (vlen($m) > $lw) {
            my $tail = $m;
            $tail = substr($tail, 1) while length($tail) > 1 && vlen('…' . $tail) > $lw;
            $m = '…' . $tail;
        }
        my $pad = max(0, $lw - vlen($m));
        my $seg_col = $r->{color} // ($r->{pct} >= 90 ? $C{io} : $default_color);
        if ($r->{size} > 0) {
            my $text = sprintf('%3d%% %s/%s', $r->{pct}, fmt_bytes($r->{used}), fmt_bytes($r->{size}));
            $text .= " ($r->{scan})" if defined $r->{scan} && length $r->{scan};
            my $bw = $w - $lw - 1 - vlen($text) - 1;
            if ($bw >= 1) {
                push @l, paint($C{dim}, $m . (' ' x $pad)) . ' '
                       . bar($bw, [$r->{pct} / 100, $seg_col]) . ' ' . paint($C{text}, $text);
            } else {
                push @l, lr(paint($C{dim}, $m), paint($C{text}, $text), $w);
            }
        } else {
            push @l, lr(paint($C{dim}, $m . (' ' x $pad)), paint($C{dim}, 'mounted'), $w);
        }
    }
    return @l;
}

sub panel_fs {
    my $w = shift;
    return render_mount_rows(\@fs_rows, $w, $C{fs}, 'no filesystems');
}

sub panel_zfs {
    my $w = shift;
    my @l = render_mount_rows(\@zfs_rows, $w, $C{zfs_ok}, 'no zfs pools');
    if (defined $zfs_arc{size}) {
        my $arc_txt = fmt_bytes($zfs_arc{size});
        $arc_txt .= '/' . fmt_bytes($zfs_arc{c_max}) if $zfs_arc{c_max} > 0;
        my $hit_txt = sprintf('hit %.1f%%', $zfs_arc{hit_pct});
        push @l, lr(
            paint($C{dim}, 'ARC ') . paint($C{zfs}, $arc_txt),
            paint($C{text}, $hit_txt),
            $w,
        );
    }
    return @l;
}

sub panel_top {
    my $w = shift;
    return (paint($C{dim}, 'no process data')) unless @top_rows;
    my @l;
    for my $p (@top_rows) {
        my $stat = $top_mode eq 'mem'
            ? sprintf('%4.1f%% %s', $p->{mem}, fmt_bytes($p->{rss}))
            : sprintf('%4.1f%% cpu', $p->{cpu});
        my $cnt = $p->{count} > 1 ? paint($C{dim}, " (x$p->{count})") : '';
        my $left = paint($C{text}, $p->{name}) . $cnt;
        my $right = paint($C{top}, $stat);
        push @l, lr($left, $right, $w);
    }
    return @l;
}

sub panel_sys {
    my $w = shift;
    my @l = (
        lr(paint($C{dim}, 'Uptime'), paint($C{text}, $sys{uptime} // 'n/a'), $w),
        lr(paint($C{dim}, 'Load'),   paint($C{text}, $sys{load}   // ''),    $w),
    );
    if (defined $sys{temp}) {
        push @l, lr(paint($C{dim}, 'Temp'),
            paint(heat(($sys{temp} - 30) * 2), sprintf("%.0f\x{b0}C", $sys{temp})), $w);
    }
    if ($sys{bat}) {
        my ($cap, $st) = @{ $sys{bat} };
        push @l, lr(paint($C{dim}, 'Battery'),
            paint($cap < 15 ? $C{io} : $C{text}, "$cap%  $st"), $w);
    }
    return @l;
}

# --------------------------------------------------------------- terminal

my ($termios, $old_lflag, $old_vmin, $old_vtime, $raw) = (undef, 0, 0, 0, 0);

sub raw_on {
    $termios = POSIX::Termios->new;
    $termios->getattr(0) or return;
    $old_lflag = $termios->getlflag;
    $old_vmin  = $termios->getcc(VMIN);
    $old_vtime = $termios->getcc(VTIME);
    $termios->setlflag($old_lflag & ~(ECHO | ICANON));
    $termios->setcc(VMIN, 1);
    $termios->setcc(VTIME, 0);
    $termios->setattr(0, TCSANOW);
    $raw = 1;
    print "\e[?1049h\e[?25l\e[2J";
}

sub raw_off {
    return unless $raw;
    $raw = 0;
    print "\e[?7h\e[?25h\e[?1049l";
    $termios->setlflag($old_lflag);
    $termios->setcc(VMIN, $old_vmin);
    $termios->setcc(VTIME, $old_vtime);
    $termios->setattr(0, TCSANOW);
}

sub term_size {
    my $winsize = pack('SSSS', 0, 0, 0, 0);
    for my $fh (\*STDOUT, \*STDIN) {
        if (-t $fh && ioctl($fh, $TIOCGWINSZ, $winsize)) {
            my ($rows, $cols) = unpack('SSSS', $winsize);
            return ($rows, $cols) if $rows > 0 && $cols > 0;
        }
    }
    return ($ENV{LINES} || 24, $ENV{COLUMNS} || 80);
}

my ($paused, $last_t, $next_t, $resized, $resize_settle_t) = (0, 0, 0, 0, 0);

sub sample_all {
    my ($force_top) = @_;
    my $now = time;
    my $dt = $last_t ? $now - $last_t : 0;
    $last_t = $now;
    for my $s (
        \&sample_cpu,
        \&sample_mem,
        sub { sample_net($dt) },
        sub { sample_disk($dt) },
        \&sample_fs,
        \&sample_zfs,
        sub { sample_top($force_top) },
        \&sample_sys,
    ) {
        eval { $s->(); 1 } or warn "pkrellm: sampler failed: $@";
    }
}

sub frame {
    my ($cols) = @_;
    # Leave a 1-column right safety margin so terminals with strict right-edge
    # auto-wrap quirks (e.g., Zutty) never clip or overwrite the final cell.
    my $avail = $cols > 1 ? $cols - 1 : 1;
    my $W = $cfg{width} || min($avail, 64);
    $W = $avail if $W > $avail;
    $W = 1 if $W < 1;

    my %fn = (
        clock => \&panel_clock,
        cpu   => \&panel_cpu,
        mem   => \&panel_mem,
        net   => \&panel_net,
        disk  => \&panel_disk,
        fs    => \&panel_fs,
        zfs   => \&panel_zfs,
        top   => \&panel_top,
        sys   => \&panel_sys,
    );

    my @out;
    for my $p (@PANELS) {
        my ($key, $base_title) = @$p;
        next unless $show{$key};
        my $title;
        if ($key eq 'clock') {
            $title = '';
        } elsif ($key eq 'top') {
            $title = $top_mode eq 'mem' ? 'Top (MEM)' : 'Top (CPU)';
            $title .= ' [no-k]' if $cfg{hide_kthreads};
        } else {
            $title = $base_title;
        }
        # Enforce the panel width on every emitted line: a few panel helpers
        # (Cores, Σ totals, empty-state messages) build free-form strings.
        push @out, map { trunc($_, $W) } $fn{$key}->($W);
        push @out, panel_footer_rule($title, $W);
    }
    return @out;
}

sub footer {
    my $n_panels = scalar @PANELS;
    my $f = " q quit  +/- speed  1-${n_panels} panels  t/[/]/k top  p pause";
    $f .= '  [paused]' if $paused;
    $f .= sprintf('  %.2gs', $cfg{interval});
    return paint($C{dim}, $f);
}

sub render {
    my ($clear) = @_;
    my ($rows, $cols) = term_size();
    my $avail = $cols > 1 ? $cols - 1 : 1;
    my @out = frame($cols);
    my $max = max(0, $rows - 1);
    splice(@out, $max) if @out > $max;
    push @out, footer() if $rows > 0;
    $_ = trunc($_, $avail) for @out;
    print($clear ? "\e[2J" : '', "\e[H", join("\e[K\r\n", @out), "\e[K\e[J");
}

# -------------------------------------------------------------------- main

if ($cfg{once}) {
    sample_all(1);
    sleep($cfg{interval} < 0.5 ? 0.5 : $cfg{interval});
    sample_all(1);
    # frame() derives its width from (cols - 1); pass width + 1 so an explicit
    # --width is honoured exactly, then truncate every line to that width just
    # like the interactive renderer does.
    my $w = $cfg{width} || 64;
    $w = 1 if $w < 1;
    my @out = frame($w + 1);
    $_ = trunc($_, $w) for @out;
    print "$_\n" for @out;
    exit 0;
}

die "pkrellm: stdin must be a terminal (use --once for a single snapshot)\n" unless -t STDIN;

$SIG{INT}   = sub { exit 0 };
$SIG{TERM}  = sub { exit 0 };
$SIG{WINCH} = sub { $resized = 1; $resize_settle_t = time + 0.06 };
END { raw_off() }

raw_on();
$| = 1;
my $sel = IO::Select->new(\*STDIN);
my @steps = (0.25, 0.5, 1, 2, 5);

while (1) {
    my $now = time;
    my $dirty = 0;
    my $clear = 0;
    if (!$paused && $now >= $next_t) {
        sample_all(0);
        $next_t = time + ($next_t == 0 ? 0.3 : $cfg{interval});
        $dirty = 1;
    }
    if ($resized) {
        $resized = 0;
        $clear = 1;
        $dirty = 1;
    } elsif ($resize_settle_t && $now >= $resize_settle_t) {
        $resize_settle_t = 0;
        $clear = 1;
        $dirty = 1;
    }
    render($clear) if $dirty;

    my $wait = $paused ? 1 : $next_t - time;
    if ($resize_settle_t) {
        my $sw = $resize_settle_t - time;
        $wait = $sw if $sw < $wait;
    }
    $wait = 0 if $wait < 0;
    next unless $sel->can_read($wait);

    my $n = sysread(STDIN, my $buf, 64);
    exit 0 unless $n;
    for my $k (split //, $buf) {
        if    ($k eq 'q' || $k eq 'Q') { exit 0 }
        elsif ($k eq 'p' || $k eq 'P') {
            $paused = !$paused;
            if (!$paused) { delete @prev{qw(net disk)}; $last_t = 0; $next_t = 0 }
        }
        elsif ($k eq 't' || $k eq 'T') {
            $top_mode = ($top_mode eq 'cpu') ? 'mem' : 'cpu';
            sort_and_slice_top();
        }
        elsif ($k eq ']') {
            $cfg{top_n} = min(15, $cfg{top_n} + 1);
            sort_and_slice_top();
            $clear = 1;
        }
        elsif ($k eq '[') {
            $cfg{top_n} = max(1, $cfg{top_n} - 1);
            sort_and_slice_top();
            $clear = 1;
        }
        elsif ($k eq 'k' || $k eq 'K') {
            $cfg{hide_kthreads} = !$cfg{hide_kthreads};
            sample_top(1);
            $clear = 1;
        }
        elsif ($k eq '+' || $k eq '=') {
            my @f = grep { $_ < $cfg{interval} - 1e-9 } @steps;
            if (@f) { $cfg{interval} = $f[-1]; $next_t = time + $cfg{interval} }
        }
        elsif ($k eq '-' || $k eq '_') {
            my @s = grep { $_ > $cfg{interval} + 1e-9 } @steps;
            if (@s) { $cfg{interval} = $s[0]; $next_t = time + $cfg{interval} }
        }
        elsif ($k =~ /^[1-9]$/) {
            my $idx = $k - 1;
            if ($idx <= $#PANELS) {
                my $key = $PANELS[$idx][0];
                $show{$key} = !$show{$key};
                $clear = 1;
                # Only Top needs seeding when re-shown; re-running every
                # sampler here would produce near-zero-dt rate noise.
                sample_top(1) if $show{$key} && $key eq 'top';
            }
        }
    }
    render($clear);
}
