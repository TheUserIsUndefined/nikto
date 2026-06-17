#!/usr/bin/env perl
use strict;
use warnings;
use threads;
use Thread::Queue;
use IO::Socket::INET;
use IO::Select;
use Socket;
use Getopt::Long;
use Time::HiRes qw(gettimeofday tv_interval);
use FindBin qw($Bin);

require "$Bin/plugins/PortScanner.plugin";

my ($ports_spec, $timeout, $nthreads, $txt_out, $json_out, $do_udp, $do_known, $do_full, $max_rarity, $help);
my ($do_cve, $do_ai, $ai_key, $nvd_key, $model, $top, $provider);
GetOptions(
    'p|ports=s'             => \$ports_spec,
    't|timeout=i'           => \$timeout,
    'threads=i'             => \$nthreads,
    'o|output=s'            => \$txt_out,
    'j|json=s'              => \$json_out,
    'u|udp'                 => \$do_udp,
    'known'                 => \$do_known,
    'full'                  => \$do_full,
    'max-rarity|max_rarity=i' => \$max_rarity,
    'cve'                   => \$do_cve,
    'ai'                    => \$do_ai,
    'provider=s'            => \$provider,
    'ai-key=s'              => \$ai_key,
    'nvd-key=s'             => \$nvd_key,
    'model=s'               => \$model,
    'top=i'                 => \$top,
    'h|help'                => \$help,
);

my $host = shift @ARGV;
if ($help || !defined $host) {
    print <<"USAGE";
Nikto port-scanner extension - standalone runner

  perl portscan.pl <host> [options]

  -p, --ports    ports to scan, e.g. 22,80,443 or 1-1024 (default: common ports)
      --known    TCP: nmap's probe-covered ports + common ports (~800)
      --full     TCP: scan all ports 1-65535 (slow; finds services on any port)
  -t, --timeout  connection timeout in seconds (default: 2)
      --threads  number of worker threads (default: 50)
      --max-rarity  how hard to look for versions, 0-9 (default 5; 0 = banner only).
                    higher sends rarer nmap probes, so it finds more but is slower
  -u, --udp      also run a UDP scan (common UDP ports, or -p if given)
  -o, --output   write a text report to this file
  -j, --json     write a JSON report to this file
      --cve      map detected services to CVEs (NVD) + EPSS/KEV/PoC enrichment
      --ai       AI triage of the CVE findings (needs an API key, below)
      --provider AI backend for --ai: gemini (default) or anthropic
      --ai-key   API key for the chosen --provider
      --nvd-key  NVD API key for higher rate limits
      --model    model override for --ai (provider default if unset)
      --top      max CVEs to keep per service (default 10)
  -h, --help     show this help

  Only scan hosts you own or are authorised to test (e.g. scanme.nmap.org).
USAGE
    exit($help ? 0 : 1);
}

$timeout  ||= 2;
$nthreads ||= 50;
$max_rarity = 5 unless defined $max_rarity;
$top      ||= 10;
$provider ||= 'gemini';

$ai_key  = defined $ai_key  ? $ai_key  : '';
$nvd_key = defined $nvd_key ? $nvd_key : '';
$do_cve = 1 if $do_ai;
if ($do_cve) {
    require "$Bin/plugins/VulnIntel.pm";
    require "$Bin/plugins/AiTriage.pm";
}

my $tcp_ports = $ports_spec ? parse_ports($ports_spec)
              : $do_full    ? [ 1 .. 65535 ]
              : $do_known   ? merge_ports(known_ports('TCP'), default_ports())
              :               default_ports();
my $udp_ports = $ports_spec ? parse_ports($ports_spec) : default_udp_ports();

my $ip = '';
my $packed = inet_aton($host);
$ip = inet_ntoa($packed) if defined $packed;

print "Target: $host" . ($ip ne '' ? " ($ip)" : "") . "\n";
my $desc = "TCP " . scalar(@$tcp_ports) . ($do_udp ? " + UDP " . scalar(@$udp_ports) : "") . " ports";
printf "Scanning: %s | timeout: %ds | threads: %d\n\n", $desc, $timeout, $nthreads;

my $t0 = [gettimeofday];
my @found = run_port_scan($host, ports => $tcp_ports, timeout => $timeout,
                          threads => $nthreads, max_rarity => $max_rarity);
if ($do_udp) {
    push @found, run_port_scan($host, proto => 'udp', ports => $udp_ports,
                               timeout => $timeout, threads => $nthreads);
}
my $elapsed = tv_interval($t0);
my $nscanned = scalar(@$tcp_ports) + ($do_udp ? scalar(@$udp_ports) : 0);

printf "%-11s %-13s %-14s %s\n", "PORT", "STATE", "SERVICE", "VERSION / BANNER";
for my $f (@found) {
    printf "%-11s %-13s %-14s %s\n", "$f->{port}/$f->{proto}", $f->{state}, $f->{service}, version_or_banner($f);
}
printf "\n%d open port(s) found in %.1f s\n", scalar(@found), $elapsed;

my $triage;
if ($do_cve) {
    for my $f (@found) {
        $f->{cves} = VulnIntel::assess($f, top => $top, nvd_key => $nvd_key) if @{ $f->{cpe} || [] };
    }
    print_intel(\@found);
    if ($do_ai && AiTriage::available($ai_key)) {
        my @with = grep { $_->{cves} && @{ $_->{cves} } } @found;
        $triage = AiTriage::triage(\@with, provider => $provider, key => $ai_key, model => $model) if @with;
        print_triage($triage) if $triage;
    }
    elsif ($do_ai) {
        print "\nAI triage skipped: no API key (pass --ai-key).\n";
    }
}

sub svc_label {
    my ($f) = @_;
    my $n = ($f->{service} && $f->{service} ne '') ? $f->{service} : 'unknown';
    my $v = join(' ', grep { defined $_ && $_ ne '' } ($f->{product}, $f->{version}));
    return $v ne '' ? "$n $v" : $n;
}

sub print_intel {
    my ($found) = @_;
    print "\n== Vulnerability intelligence ==\n";
    my $any = 0;
    for my $f (@$found) {
        next unless $f->{cves} && @{ $f->{cves} };
        $any = 1;
        printf "%s/%s  %s\n", $f->{port}, $f->{proto}, svc_label($f);
        for my $c (@{ $f->{cves} }) {
            my $epss = defined $c->{epss} ? sprintf("%.0f%%", $c->{epss} * 100) : 'n/a';
            printf "  %-16s CVSS %-4s %-9s EPSS %-5s %s%s-> %-8s (%d)\n",
                $c->{id}, (defined $c->{cvss} ? $c->{cvss} : '?'), ($c->{severity} || ''),
                $epss, ($c->{kev} ? 'KEV ' : ''), ($c->{poc} ? 'PoC ' : ''),
                $c->{priority}, $c->{score};
        }
    }
    print "  (no CVEs mapped to the detected services)\n" unless $any;
}

sub print_triage {
    my ($t) = @_;
    print "\n== AI triage" . ($t->{model} ? " ($t->{model})" : "") . " ==\n";
    print $t->{summary}, "\n" if $t->{summary} ne '';
    for my $it (@{ $t->{items} }) {
        printf "\n[%s] %s\n  %s\n  Fix: %s\n",
            $it->{priority}, $it->{cve}, $it->{rationale}, $it->{remediation};
    }
    print "\n($t->{dropped} ungrounded item(s) dropped by the grounding check)\n" if $t->{dropped};
}

sub version_or_banner {
    my ($f) = @_;
    my $v = join(' ', grep { defined $_ && $_ ne '' } ($f->{product}, $f->{version}));
    return $v if $v ne '';
    return "[" . substr($f->{banner}, 0, 40) . "]" if $f->{service} eq 'unknown' && $f->{banner} ne '';
    return "";
}

sub merge_ports {
    my %seen;
    for my $list (@_) { $seen{$_} = 1 for @$list; }
    return [ sort { $a <=> $b } keys %seen ];
}

write_text_report($txt_out, $host, $ip, $nscanned, $elapsed, \@found, $triage) if $txt_out;
write_json_report($json_out, $host, $ip, $nscanned, $elapsed, \@found, $triage) if $json_out;

sub write_text_report {
    my ($file, $host, $ip, $nports, $elapsed, $found, $triage) = @_;
    open(my $fh, '>', $file) or do { warn "Cannot write $file: $!\n"; return; };
    print $fh "Nikto Port Scanner - service discovery report\n";
    print $fh "Target: $host" . ($ip ne '' ? " ($ip)" : "") . "\n";
    printf $fh "Ports scanned: %d | duration: %.1f s\n\n", $nports, $elapsed;
    printf $fh "%-11s %-13s %-14s %s\n", "PORT", "STATE", "SERVICE", "VERSION / BANNER";
    for my $f (@$found) {
        printf $fh "%-11s %-13s %-14s %s\n", "$f->{port}/$f->{proto}", $f->{state}, $f->{service}, version_or_banner($f);
    }
    printf $fh "\n%d open port(s)\n", scalar(@$found);

    my $any = grep { $_->{cves} && @{ $_->{cves} } } @$found;
    if ($any) {
        print $fh "\nVulnerability intelligence\n";
        for my $f (@$found) {
            next unless $f->{cves} && @{ $f->{cves} };
            printf $fh "  %s/%s  %s\n", $f->{port}, $f->{proto}, svc_label($f);
            for my $c (@{ $f->{cves} }) {
                my $epss = defined $c->{epss} ? sprintf("%.0f%%", $c->{epss} * 100) : 'n/a';
                printf $fh "    %-16s CVSS %s %s  EPSS %s%s%s  %s (%d)\n",
                    $c->{id}, (defined $c->{cvss} ? $c->{cvss} : '?'), ($c->{severity} || ''),
                    $epss, ($c->{kev} ? ' KEV' : ''), ($c->{poc} ? ' PoC' : ''),
                    $c->{priority}, $c->{score};
            }
        }
    }
    if ($triage) {
        print $fh "\nAI triage" . ($triage->{model} ? " ($triage->{model})" : "") . "\n";
        print $fh "  " . $triage->{summary} . "\n" if $triage->{summary} ne '';
        for my $it (@{ $triage->{items} }) {
            printf $fh "  [%s] %s: %s Fix: %s\n",
                $it->{priority}, $it->{cve}, $it->{rationale}, $it->{remediation};
        }
    }
    close($fh);
    print "Text report written to $file\n";
}

sub write_json_report {
    my ($file, $host, $ip, $nports, $elapsed, $found, $triage) = @_;
    require JSON::PP;
    my $data = {
        target        => $host,
        ip            => $ip,
        scanned_ports => $nports,
        duration_s    => sprintf("%.1f", $elapsed) + 0,
        open_ports    => $found,
    };
    $data->{triage} = $triage if $triage;
    open(my $fh, '>', $file) or do { warn "Cannot write $file: $!\n"; return; };
    print $fh JSON::PP->new->canonical->pretty->encode($data);
    close($fh);
    print "JSON report written to $file\n";
}
