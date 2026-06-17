package AiTriage;

use strict;
use warnings;
use HTTP::Tiny;
use JSON::PP;

our $DEBUG = 0;

my $GEMINI_BASE   = "https://generativelanguage.googleapis.com/v1beta/models";
my $ANTHROPIC_URL = "https://api.anthropic.com/v1/messages";
my $ANTHROPIC_VER = "2023-06-01";
my $JSON = JSON::PP->new->canonical;

sub _warn { warn "[AiTriage] $_[0]\n" if $DEBUG; }

sub available {
    my ($key) = @_;
    return (defined $key && $key ne '') ? 1 : 0;
}

sub _default_model {
    my ($provider) = @_;
    return ($provider eq 'anthropic') ? 'claude-haiku-4-5' : 'gemini-2.5-flash';
}

sub _system_prompt {
    return <<'SYS';
You are a senior vulnerability analyst writing the triage section of a defensive
security scan report. The scanner already found the open services and mapped them
to CVEs; your job is the last mile: turn that list into a clear, prioritized
"what to fix first and why" for the system administrator who owns this host.

Hard rules:
- Use ONLY the JSON records provided in the user message. Do not add CVEs, scores,
  products, or versions that are not in the records. Never guess a CVE ID.
- Cite the exact CVE ID (as given) for every item you report.
- If the records do not support a claim, do not make it.

How to prioritize (this matters more than raw CVSS):
- A CVE on the CISA KEV list ("kev": true) is confirmed exploited in the wild - treat it as top priority.
- A high EPSS value means it is likely to be exploited soon - weigh it heavily.
- "public_exploit": true means a ready-made exploit exists - it lowers the barrier to attack.
- CVSS/severity tells you how damaging it is if exploited, but a severe CVE that nobody
  exploits can rank below a moderate one that is actively exploited.

For each CVE you report give:
- a "rationale": one or two plain sentences on why it matters for THIS service, naming the signal
  that drove the ranking (KEV / EPSS / public exploit / severity).
- a "remediation": a concrete action, usually upgrading the product to a fixed version, or
  disabling/restricting the service if no fix applies.

Keep it concise and factual. No marketing language, no filler. Write for an admin who
just wants to know what to do.
SYS
}

sub _output_schema {
    return {
        type       => "object",
        properties => {
            summary => { type => "string" },
            items   => {
                type  => "array",
                items => {
                    type       => "object",
                    properties => {
                        cve         => { type => "string" },
                        priority    => { type => "string", enum => [qw(critical high medium low)] },
                        rationale   => { type => "string" },
                        remediation => { type => "string" },
                    },
                    required => [qw(cve priority rationale remediation)],
                },
            },
        },
        required => [qw(summary items)],
    };
}

sub _records {
    my ($findings) = @_;
    my @rec;
    for my $f (@$findings) {
        for my $c (@{ $f->{cves} || [] }) {
            push @rec, {
                port            => $f->{port},
                service         => $f->{service},
                product         => $f->{product},
                version         => $f->{version},
                cve             => $c->{id},
                cvss            => $c->{cvss},
                severity        => $c->{severity},
                epss            => $c->{epss},
                epss_percentile => $c->{percentile},
                kev             => ($c->{kev} ? JSON::PP::true : JSON::PP::false),
                public_exploit  => ($c->{poc} ? JSON::PP::true : JSON::PP::false),
                cwe             => $c->{cwe},
                summary         => $c->{summary},
            };
        }
    }
    return \@rec;
}

sub _user_message {
    my ($records) = @_;
    return "Here are the scan findings as JSON records (one CVE on one detected service):\n"
         . $JSON->encode($records)
         . "\n\nReturn the triage as a single JSON object with \"summary\" and \"items\".";
}

sub _gemini_post {
    my ($key, $model, $body) = @_;
    my $http = HTTP::Tiny->new(timeout => 120);
    my $url  = "$GEMINI_BASE/$model:generateContent";
    return $http->post($url, {
        headers => {
            "content-type"   => "application/json",
            "x-goog-api-key" => $key,
        },
        content => $JSON->encode($body),
    });
}

sub _text_from_response {
    my ($data) = @_;
    my $cand = $data->{candidates};
    return '' unless ref $cand eq 'ARRAY' && @$cand;
    my $parts = $cand->[0]{content}{parts};
    return '' unless ref $parts eq 'ARRAY';
    return join('', map { $_->{text} // '' } grep { !$_->{thought} } @$parts);
}

sub _extract_json {
    my ($text) = @_;
    return undef unless defined $text && $text =~ /\{/;
    my $start = index($text, '{');
    my $end   = rindex($text, '}');
    return undef if $end < $start;
    my $blob = substr($text, $start, $end - $start + 1);
    return eval { JSON::PP->new->decode($blob) };
}

sub _gemini_triage {
    my ($records, $key, $model) = @_;
    my $max = 2048 + 256 * scalar(@$records);
    $max = 8192 if $max > 8192;

    my %gen = (
        responseMimeType => "application/json",
        responseSchema   => _output_schema(),
        maxOutputTokens  => $max,
        temperature      => 0.2,
    );
    $gen{thinkingConfig} = { thinkingBudget => 0 }
        if $model =~ /gemini-(?:2\.5|3(?:\.\d+)?)-flash/;

    my $body = {
        systemInstruction => { parts => [ { text => _system_prompt() } ] },
        contents          => [ { role => "user", parts => [ { text => _user_message($records) } ] } ],
        generationConfig  => \%gen,
    };

    my $res = _gemini_post($key, $model, $body);

    if (!$res->{success} && $res->{status} == 400) {
        _warn("schema rejected, retrying plain JSON: " . substr($res->{content} // '', 0, 200));
        delete $body->{generationConfig}{responseSchema};
        $res = _gemini_post($key, $model, $body);
    }

    unless ($res->{success}) {
        _warn("Gemini API error $res->{status} $res->{reason}: " . substr($res->{content} // '', 0, 200));
        return undef;
    }

    my $data = eval { JSON::PP->new->decode($res->{content}) };
    return undef unless $data;

    if ($data->{promptFeedback}{blockReason}) {
        _warn("prompt blocked: $data->{promptFeedback}{blockReason}");
        return undef;
    }
    my $finish = $data->{candidates}[0]{finishReason} // '';
    if ($finish ne '' && $finish ne 'STOP' && $finish ne 'MAX_TOKENS') {
        _warn("model stopped early: $finish");
        return undef;
    }
    _warn("response hit MAX_TOKENS - output may be truncated") if $finish eq 'MAX_TOKENS';

    my $parsed = _extract_json(_text_from_response($data));
    return (ref $parsed eq 'HASH') ? $parsed : undef;
}

sub _anthropic_triage {
    my ($records, $key, $model) = @_;
    my $max = 2048 + 256 * scalar(@$records);
    $max = 8192 if $max > 8192;

    my $tool = {
        name         => "submit_triage",
        description  => "Return the prioritized vulnerability triage as structured data.",
        input_schema => _output_schema(),
    };
    my $body = {
        model       => $model,
        max_tokens  => $max,
        system      => _system_prompt(),
        tools       => [$tool],
        tool_choice => { type => "tool", name => "submit_triage" },
        messages    => [ { role => "user", content => _user_message($records) } ],
    };

    my $http = HTTP::Tiny->new(timeout => 120);
    my $res  = $http->post($ANTHROPIC_URL, {
        headers => {
            "content-type"      => "application/json",
            "x-api-key"         => $key,
            "anthropic-version" => $ANTHROPIC_VER,
        },
        content => $JSON->encode($body),
    });

    unless ($res->{success}) {
        _warn("Anthropic API error $res->{status} $res->{reason}: " . substr($res->{content} // '', 0, 200));
        return undef;
    }

    my $data = eval { JSON::PP->new->decode($res->{content}) };
    return undef unless $data;
    _warn("response hit max_tokens - output may be truncated")
        if ($data->{stop_reason} // '') eq 'max_tokens';

    for my $block (@{ $data->{content} || [] }) {
        return $block->{input}
            if ($block->{type} // '') eq 'tool_use' && ref $block->{input} eq 'HASH';
    }
    _warn("Anthropic response had no tool_use block");
    return undef;
}

sub triage {
    my ($findings, %opt) = @_;
    my $key = defined $opt{key} ? $opt{key} : '';
    return undef unless $key ne '';

    my $provider = lc($opt{provider} || 'gemini');
    my $records  = _records($findings);
    return undef unless @$records;

    my $model = (defined $opt{model} && $opt{model} ne '')
              ? $opt{model} : _default_model($provider);

    my $parsed = ($provider eq 'anthropic')
               ? _anthropic_triage($records, $key, $model)
               : _gemini_triage($records, $key, $model);
    return undef unless ref $parsed eq 'HASH';

    my %known = map { uc($_->{cve}) => 1 } @$records;
    my @kept;
    my $dropped = 0;
    for my $it (@{ $parsed->{items} || [] }) {
        my $id = uc($it->{cve} // '');
        if ($id && $known{$id}) { push @kept, $it; }
        else                    { $dropped++; }
    }
    _warn("dropped $dropped ungrounded item(s)") if $dropped;

    return {
        summary  => ($parsed->{summary} // ''),
        items    => \@kept,
        dropped  => $dropped,
        model    => $model,
        provider => $provider,
    };
}

1;
