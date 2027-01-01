package TestUtils;

use warnings;
use strict;
use POSIX qw(:sys_wait_h getpwuid getgrgid);
use IO::Socket::INET;
require File::Temp;
require Exporter;
our @ISA = qw(Exporter);
our @EXPORT = qw(start_child reap_children wait_for_type wait_for_port make_config find_free_port test_user test_group test_ids log_tempfile config_tempfile);
# Not by default, as some tests have ones of their own
our @EXPORT_OK = qw(proxy worker cpu_seconds name_server lines own_dump_dir
        connection_dump_files show_deaths);
our $VERSION = '0.01';

$SIG{CHLD} = \&REAPER;

# curl would ask a proxy for localhost as well
delete @ENV{grep(/^(https?|all)_proxy$/i, keys %ENV)};

my %children;
my %early_exits; # status of children that exited before start_child registered them
my $MAIN_PID = $$;

# A test that dies before reap_children() would leave its proxy and
# servers running. Stop whatever is left when the test process exits;
# the children run END as well, so only the test process does this.
END {
    if ($$ == $MAIN_PID) {
        local $?;
        for my $signal (15, 9) {
            my @left = grep($children{$_}->{'running'}, keys %children);
            last unless @left;
            kill $signal, @left;
            sleep 1;
            REAPER();
        }
    }
}

sub REAPER {
    # A second SIGCHLD can be dispatched between the waitpid below and the
    # read of $?, and the nested call leaves $? at -1 when its own waitpid
    # finds nothing, which decodes as "signal 127, with coredump". Saving
    # $? here makes the nested call restore it before we look at it.
    local $!;
    local $?;
    my $stiff;
    while (($stiff = waitpid(-1, &WNOHANG)) > 0) {
        my $status = $?;
        if (exists $children{$stiff}) {
            $children{$stiff}->{'running'} = undef;
            $children{$stiff}->{'exit_code'} = $status >> 8;
            $children{$stiff}->{'signal'} = $status & 127;
            $children{$stiff}->{'core_dumped'} = $status & 128;
        } else {
            # Child exited before start_child added it to %children
            $early_exits{$stiff} = $status;
        }
    }
    $SIG{CHLD} = \&REAPER; # install *after* calling waitpid
}

# Run a function with its arguments in a child process
sub start_child {
    my $type = shift;
    my $child = shift;
    my @args = @_;

    my $pid = fork();
    if (not defined $pid) {
        die("fork: $!");
    } elsif ($pid == 0) {
        undef $SIG{CHLD};
        $child->(@args);
        # Should not be reached
        exit(99);
    }

    $children{$pid} = {
        type => $type,
        pid => $pid,
        running => 1,
        core_dumped => undef,
        signal => undef,
    };

    # Handle race: child may have exited before we registered it
    if (exists $early_exits{$pid}) {
        my $status = delete $early_exits{$pid};
        $children{$pid}->{'running'} = undef;
        $children{$pid}->{'exit_code'} = $status >> 8;
        $children{$pid}->{'signal'} = $status & 127;
        $children{$pid}->{'core_dumped'} = $status & 128;
    }

    return $pid;
}

sub reap_children {
    # Not counted in sleeps, which the end of a child cuts short
    my $end = time() + 10;
    my %stuck;
    while (my @hit_list = grep($children{$_}->{'running'}, keys %children)) {
        if (time() > $end) {
            kill 9, @hit_list;
            $stuck{$_} = 1 foreach @hit_list;
        } else {
            kill 15, @hit_list;
        }
        sleep 1;
        REAPER(); # actively reap in case SIGCHLD was lost
    }

    # Check that all our children exited cleanly, and by themselves or when
    # told to. The harness itself only sends SIGTERM and SIGKILL, so death
    # from any other signal is a crash even when no core was dumped (core
    # dumps may be disabled).
    my @failures = grep($_->{'exit_code'} != 0 || $_->{'core_dumped'} ||
            $stuck{$_->{'pid'}} ||
            ($_->{'signal'} && $_->{'signal'} != 15 && $_->{'signal'} != 9),
            values %children);
    if (@failures) {
        print "Test failed.\n";
        foreach (@failures) {
            if ($stuck{$_->{'pid'}}) {
                print "$_->{'type'} did not end when told to\n";
            } elsif ($_->{'signal'}) {
                printf "%s died with signal %d, %s coredump\n", $_->{'type'}, $_->{'signal'}, $_->{'core_dumped'} ? 'with' : 'without';
            } else {
                print "$_->{'type'} failed with exit code $_->{'exit_code'}\n";
            }
        }
        exit 1;
    } else {
        # print "Test passed.\n";
        return;
    }
}

# Wait for the children of a type, at most the given number of seconds if any
sub wait_for_type($;$) {
    my ($type, $seconds) = @_;
    my $end = defined $seconds ? time() + $seconds : undef;

    while (!(defined $end && time() > $end) && grep($children{$_}->{'running'} && $children{$_}->{'type'} eq $type, keys %children) > 0) {
        sleep 1;
        REAPER(); # actively reap in case SIGCHLD was lost
    }
}

sub wait_for_port {
    my %args = @_;
    my $ip = $args{'ip'} || 'localhost';
    my $port = $args{'port'} or die "port required";

    my $delay = 1;
    while ($delay < 60) {
        my $port_open = undef;
        eval {
            my $socket = IO::Socket::INET->new(PeerAddr => $ip,
                                               PeerPort => $port,
                                               Proto => "tcp",
                                               Type => SOCK_STREAM);
            if ($socket && $socket->connected()) {
                $socket->shutdown(2);
                $port_open = 1;
            }
        };

        return 1 if ($port_open);

        sleep($delay);
        $delay *= 2;
    }

    return undef;
}

my %allocated_ports;

sub find_free_port {
    while (1) {
        my $socket = IO::Socket::INET->new(
            LocalAddr => '127.0.0.1',
            LocalPort => 0,
            Listen    => 1,
            Proto     => 'tcp',
            ReuseAddr => 1,
        ) or die "failed to allocate port: $!";

        my $port = $socket->sockport;
        close $socket;
        next if $allocated_ports{$port};
        $allocated_ports{$port} = 1;
        return $port;
    }
}

# How many lines of a log match, 0 when there is no log
sub lines($$) {
    my ($file, $pattern) = @_;

    open(my $fh, '<', $file) or return 0;
    return scalar(grep(/$pattern/, <$fh>));
}

# Print what a log says of helper processes that died. check_output.sh
# looks for that in what a test prints, and a test whose sniproxy logs to a
# file would keep it from it.
sub show_deaths($) {
    my $file = shift;

    open(my $fh, '<', $file) or return;
    print grep(/crashed with signal|was killed by signal/, <$fh>);
}

# Have the dumps of the connections in a directory of the test's own, which
# sniproxy only uses when it belongs to the user it runs as
sub own_dump_dir() {
    my $dir = File::Temp::tempdir(CLEANUP => 1);

    if ($> == 0) {
        my ($uid, $gid) = test_ids();
        chown($uid, $gid, $dir) or die "chown $dir: $!\n";
    }
    $ENV{XDG_RUNTIME_DIR} = $dir;
}

# Only OpenBSD does not use that directory, so that dumps of other runs are
# seen there
sub connection_dump_files() {
    my @dirs = "$ENV{XDG_RUNTIME_DIR}/sniproxy";

    if ($^O eq 'openbsd') {
        # The dump is written by the user sniproxy runs as, not by us
        my ($uid) = test_ids();
        push(@dirs, '/var/run/sniproxy', "/tmp/sniproxy-$uid");
    }

    my %files;
    foreach my $dir (@dirs) {
        opendir(my $dh, $dir) or next;
        foreach my $entry (readdir($dh)) {
            $files{"$dir/$entry"} = 1
                if $entry =~ /^connections-[0-9A-Za-z]{6,}$/;
        }
        closedir($dh);
    }

    return \%files;
}

# How many seconds of processor time a process has used, or undef where that
# cannot be told
sub cpu_seconds {
    my $pid = shift;

    if (open(my $fh, '<', "/proc/$pid/stat")) {
        my $line = <$fh>;
        my @fields = split(' ', $line =~ s/.*\)//r);
        return ($fields[11] + $fields[12]) / POSIX::sysconf(POSIX::_SC_CLK_TCK());
    }
    local $SIG{CHLD} = 'DEFAULT';
    my $time = `ps -o time= -p $pid`;
    return undef unless $time =~ /^\s*(?:(\d+)-)?((?:\d+:)*\d+(?:[.,]\d+)?)\s*$/;
    my ($seconds, $scale) = (($1 || 0) * 86400, 1);
    for my $part (reverse(split(/:/, $2 =~ tr/,/./r))) {
        $seconds += $part * $scale;
        $scale *= 60;
    }
    return $seconds;
}

# Answer questions for an IPv4 address on a UDP socket with those of the
# names given. No other name exists.
sub name_server {
    my ($socket, %addresses) = @_;

    while (my $peer = $socket->recv(my $query, 512)) {
        next unless length($query) > 12;
        my @labels = unpack('x12 (C/a)*', $query);
        my ($end) = grep { $labels[$_] eq '' } 0 .. $#labels;
        next unless defined $end;
        my $name = lc(join('.', @labels[0 .. $end - 1]));
        my $length = 12 + length($name) + 2;
        my $type = unpack("x$length n", $query);
        my $address = $addresses{$name};
        my $answers = defined $address && $type == 1 ? 1 : 0;
        $socket->send(substr($query, 0, 2) .
                pack('n5', defined $address ? 0x8180 : 0x8183, 1, $answers, 0, 0) .
                substr($query, 12, $length + 4 - 12) .
                ($answers ? pack('n3Nn/a', 0xc00c, 1, 1, 60,
                        IO::Socket::INET::inet_aton($address)) : ''),
                0, $peer);
    }
}

# Run sniproxy, under the command given after its configuration if any
sub proxy {
    my $config = shift;

    # As root the test user reads some of them, see config_tempfile()
    exec(@_, '../src/sniproxy', '-f', ($> == 0 ? '-g' : ()), '-c', $config);
}

# Make requests through the proxy, and exit with 0 when all succeed
sub worker($$$$) {
    my ($hostname, $path, $port, $requests) = @_;

    for (my $i = 0; $i < $requests; $i++) {
        system('curl',
                '-s', '-S', '--fail',
                '-H', "Host: $hostname",
                '-o', '/dev/null',
                "http://localhost:$port/$path");

        if ($? == -1) {
            die "failed to execute: $!\n";
        } elsif ($? & 127) {
            printf STDERR "child died with signal %d, %s coredump\n", ($? & 127), ($? & 128) ? 'with' : 'without';
            exit 255;
        } elsif ($? >> 8) {
            exit $? >> 8;
        }
    }
    # Success
    exit 0;
}

sub make_config($$) {
    my $proxy_port = shift;
    my $httpd_port = shift;

    my ($fh, $filename) = File::Temp::tempfile(UNLINK => 1);
    my $user = test_user();
    my $group = test_group();

    # Write out a test config file
    print $fh <<END;
# Minimal test configuration

user $user
group $group
per_ip_connection_rate 0

listen 127.0.0.1 $proxy_port {
    proto http
}

table {
    localhost 127.0.0.1 $httpd_port
}
END

    close ($fh);

    return $filename;
}

1;
# sniproxy refuses to keep running as root, so a run as root drops to
# nobody unless SNI_PROXY_USER says otherwise, as a real deployment would.
my $TEST_USER = $ENV{SNI_PROXY_USER};
unless (defined $TEST_USER && $TEST_USER ne '') {
    $TEST_USER = $> == 0 ? 'nobody' : getpwuid($>);
}
my $gid_list_env = $ENV{SNI_PROXY_GROUP};
my $TEST_GROUP;
if (defined $gid_list_env && $gid_list_env ne '') {
    $TEST_GROUP = $gid_list_env;
} else {
    my @pw = getpwnam($TEST_USER) or die "unknown user $TEST_USER\n";
    $TEST_GROUP = getgrgid($pw[3]) || $pw[3];
}

sub test_user { $TEST_USER }
sub test_group { $TEST_GROUP }

# The uid and gid of the user and group sniproxy runs as
sub test_ids {
    my $uid = $TEST_USER =~ /^\d+$/ ? $TEST_USER : getpwnam($TEST_USER);
    my $gid = $TEST_GROUP =~ /^\d+$/ ? $TEST_GROUP : getgrnam($TEST_GROUP);
    defined $uid && defined $gid
        or die "unknown user $TEST_USER or group $TEST_GROUP\n";
    return ($uid, $gid);
}

# A file for sniproxy to log to. Started as root it only takes over an
# existing log file the user it runs as owns, when others than root may
# write to the directory, as anyone may to /tmp: so the file goes to
# that user.
sub log_tempfile {
    my (undef, $filename) = File::Temp::tempfile(UNLINK => 1);
    if ($> == 0) {
        my ($uid, $gid) = test_ids();
        chown($uid, $gid, $filename) or die "chown $filename: $!\n";
    }
    return $filename;
}

# A file for a configuration that sniproxy reads again on SIGHUP, after
# dropping to the test user. Started as root it only accepts a file owned
# by root, so that user reads it through its group, which -g allows. What
# writes it again has to do so in place, to keep its owner and mode.
sub config_tempfile {
    my (undef, $filename) = File::Temp::tempfile(UNLINK => 1);
    if ($> == 0) {
        chown(0, (test_ids())[1], $filename) && chmod(0640, $filename)
            or die "$filename: $!\n";
    }
    return $filename;
}
