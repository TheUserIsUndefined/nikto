package VulnIntel;

use strict;
use warnings;
use HTTP::Tiny;
use JSON::PP;
use Time::HiRes qw(time sleep);
use File::Spec;

our $DEBUG = 0;

my $UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       . "(KHTML, like Gecko) Chrome/124.0 Safari/537.36";
my $HTTP = HTTP::Tiny->new(timeout => 40, agent => $UA);
my $JSON = JSON::PP->new;

my $NVD_BASE  = "https://services.nvd.nist.gov/rest/json/cves/2.0";
my $EPSS_BASE = "https://api.first.org/data/v1/epss";
my $KEV_URL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

my $nvd_last = 0;

sub _warn { warn "[VulnIntel] $_[0]\n" if $DEBUG; }

sub _cache_dir {
    my $dir = File::Spec->catdir(File::Spec->tmpdir, 'nikto_vulnintel');
    mkdir $dir unless -d $dir;
    return $dir;
}

sub _slug {
    my ($s) = @_;
    $s =~ s/[^A-Za-z0-9._-]/_/g;
    return substr($s, 0, 150);
}

sub _cache_get {
    my ($key, $ttl) = @_;
    my $file = File::Spec->catfile(_cache_dir(), _slug($key) . '.json');
    return undef unless -f $file;
    return undef if (time() - (stat $file)[9]) > $ttl;
    open(my $fh, '<', $file) or return undef;
    local $/;
    my $raw = <$fh>;
    close($fh);
    my $data = eval { $JSON->decode($raw) };
    return $data;
}

sub _cache_put {
    my ($key, $data) = @_;
    my $file = File::Spec->catfile(_cache_dir(), _slug($key) . '.json');
    open(my $fh, '>', $file) or return;
    print $fh $JSON->encode($data);
    close($fh);
}

sub cpe22_to_23 {
    my ($c) = @_;
    return undef unless defined $c;
    return $c if $c =~ /^cpe:2\.3:/;
    if ($c =~ m{^cpe:/([aho]):(.*)$}) {
        my ($part, $rest) = ($1, $2);
        my @f = split /:/, $rest, -1;
        my @v = ('*') x 11;
        $v[0] = $part;
        for my $i (0 .. $#f) {
            last if $i >= 10;
            $v[$i + 1] = ($f[$i] eq '' ? '*' : $f[$i]);
        }
        return "cpe:2.3:" . join(':', @v);
    }
    return undef;
}

sub _nvd_throttle {
    my ($key) = @_;
    my $gap = ($key && $key ne '') ? 0.7 : 6;
    my $wait = $gap - (time() - $nvd_last);
    sleep($wait) if $wait > 0;
    $nvd_last = time();
}

sub _best_cvss {
    my ($m) = @_;
    return (undef, undef, undef) unless ref $m eq 'HASH';
    for my $k (qw(cvssMetricV31 cvssMetricV30)) {
        if ($m->{$k} && @{ $m->{$k} }) {
            my $cd = $m->{$k}[0]{cvssData};
            return ($cd->{baseScore}, $cd->{baseSeverity}, $cd->{version});
        }
    }
    if ($m->{cvssMetricV2} && @{ $m->{cvssMetricV2} }) {
        my $e = $m->{cvssMetricV2}[0];
        my $sev = $e->{baseSeverity} || _sev_from_score($e->{cvssData}{baseScore});
        return ($e->{cvssData}{baseScore}, $sev, '2.0');
    }
    return (undef, undef, undef);
}

sub _sev_from_score {
    my ($s) = @_;
    return 'UNKNOWN' unless defined $s;
    return 'CRITICAL' if $s >= 9.0;
    return 'HIGH'     if $s >= 7.0;
    return 'MEDIUM'   if $s >= 4.0;
    return 'LOW';
}

sub _first_cwe {
    my ($weaknesses) = @_;
    for my $w (@{ $weaknesses || [] }) {
        for my $d (@{ $w->{description} || [] }) {
            return $d->{value} if ($d->{value} || '') =~ /^CWE-/;
        }
    }
    return '';
}

sub _exploit_urls {
    my ($refs) = @_;
    my @urls;
    for my $r (@{ $refs || [] }) {
        next unless defined $r->{url} && $r->{url} ne '';
        for my $t (@{ $r->{tags} || [] }) {
            if ($t eq 'Exploit') { push @urls, $r->{url}; last; }
        }
    }
    return @urls;
}

sub cpe_to_cves {
    my ($cpe23, %opt) = @_;
    my $per = $opt{results} || 50;

    my $cache = _cache_get("nvd_$cpe23", 7 * 24 * 3600);
    return $cache if $cache;

    _nvd_throttle($opt{nvd_key});
    my $url = "$NVD_BASE?virtualMatchString=" . _enc($cpe23) . "&resultsPerPage=$per";
    my %headers;
    $headers{apiKey} = $opt{nvd_key} if (defined $opt{nvd_key} && $opt{nvd_key} ne '');
    my $res = $HTTP->get($url, { headers => \%headers });
    unless ($res->{success}) {
        _warn("NVD $cpe23 -> $res->{status} $res->{reason}");
        return [];
    }

    my $d = eval { $JSON->decode($res->{content}) };
    return [] unless $d;

    my @out;
    for my $v (@{ $d->{vulnerabilities} || [] }) {
        my $cve = $v->{cve} or next;
        my $id  = $cve->{id} or next;
        my ($score, $sev, $ver) = _best_cvss($cve->{metrics});
        my $summary = '';
        for my $desc (@{ $cve->{descriptions} || [] }) {
            if (($desc->{lang} || '') eq 'en') { $summary = $desc->{value}; last; }
        }
        my @exploit = _exploit_urls($cve->{references});
        push @out, {
            id           => $id,
            cvss         => $score,
            severity     => $sev,
            cvss_version => $ver,
            summary      => $summary,
            cwe          => _first_cwe($cve->{weaknesses}),
            poc          => (@exploit ? 1 : 0),
            exploit_urls => \@exploit,
            url          => "https://nvd.nist.gov/vuln/detail/$id",
        };
    }
    _cache_put("nvd_$cpe23", \@out);
    return \@out;
}

sub epss_for_many {
    my ($ids) = @_;
    my %out;
    my @miss;
    for my $id (@$ids) {
        my $c = _cache_get("epss_$id", 24 * 3600);
        if ($c) { $out{$id} = $c; }
        else    { push @miss, $id; }
    }
    if (@miss) {
        my $url = "$EPSS_BASE?cve=" . _enc(join(',', @miss));
        my $res = $HTTP->get($url);
        if ($res->{success}) {
            my $d = eval { $JSON->decode($res->{content}) };
            for my $row (@{ $d->{data} || [] }) {
                my $rec = { epss => ($row->{epss} // 0) + 0, percentile => ($row->{percentile} // 0) + 0 };
                $out{ $row->{cve} } = $rec;
                _cache_put("epss_$row->{cve}", $rec);
            }
        }
        else {
            _warn("EPSS -> $res->{status} $res->{reason}");
        }
    }
    return \%out;
}

my %KEV;
my $kev_loaded = 0;

sub _load_kev {
    return if $kev_loaded;
    $kev_loaded = 1;

    my $raw;
    {
        my $c = _cache_get('kev_feed', 24 * 3600);
        if ($c) {
            %KEV = %$c;
            return;
        }
        my $res = $HTTP->get($KEV_URL);
        unless ($res->{success}) {
            _warn("KEV -> $res->{status} $res->{reason}");
            return;
        }
        $raw = $res->{content};
    }

    my $d = eval { $JSON->decode($raw) };
    return unless $d;
    for my $v (@{ $d->{vulnerabilities} || [] }) {
        $KEV{ $v->{cveID} } = 1 if $v->{cveID};
    }
    _cache_put('kev_feed', \%KEV);
}

sub in_kev {
    my ($id) = @_;
    _load_kev();
    return $KEV{$id} ? 1 : 0;
}

sub priority_score {
    my ($r) = @_;
    my $cvss = defined $r->{cvss} ? $r->{cvss} : 0;
    my $epss = defined $r->{epss} ? $r->{epss} : 0;
    my $s = ($cvss / 10) * 50 + $epss * 30 + ($r->{kev} ? 15 : 0) + ($r->{poc} ? 5 : 0);
    $s = 100 if $s > 100;
    $s = 0   if $s < 0;
    return int($s + 0.5);
}

sub priority_label {
    my ($s) = @_;
    return 'critical' if $s >= 70;
    return 'high'     if $s >= 40;
    return 'medium'   if $s >= 20;
    return 'low';
}

sub assess {
    my ($finding, %opt) = @_;
    my $top = $opt{top} || 10;

    my %byid;
    for my $cpe (@{ $finding->{cpe} || [] }) {
        my $c23 = cpe22_to_23($cpe);
        next unless defined $c23;
        next unless $c23 =~ /^cpe:2\.3:a:/ || $opt{include_os};
        my $list = cpe_to_cves($c23, %opt);
        for my $rec (@$list) { $byid{ $rec->{id} } ||= $rec; }
    }

    my @cves = values %byid;
    return [] unless @cves;

    my $epss = epss_for_many([ map { $_->{id} } @cves ]);
    for my $r (@cves) {
        my $e = $epss->{ $r->{id} };
        $r->{epss}       = $e ? $e->{epss}       : undef;
        $r->{percentile} = $e ? $e->{percentile} : undef;
        $r->{kev}        = in_kev($r->{id});
        $r->{score}      = priority_score($r);
        $r->{priority}   = priority_label($r->{score});
    }

    @cves = sort {
        $b->{score} <=> $a->{score}
          || ($b->{cvss} || 0) <=> ($a->{cvss} || 0)
          || $a->{id} cmp $b->{id}
    } @cves;
    @cves = @cves[0 .. $top - 1] if @cves > $top;
    return \@cves;
}

sub _enc {
    my ($s) = @_;
    $s =~ s/([^A-Za-z0-9._~,:*\/-])/sprintf("%%%02X", ord($1))/ge;
    return $s;
}

1;
