# frozen_string_literal: true

require 'minitest/autorun'
require 'stringio'
require 'tmpdir'
require 'rbconfig'
require_relative '../verify'

class VerifyTest < Minitest::Test
  TARGET = '192.0.2.10'

  def report(*hosts)
    JSON.generate('report' => { 'hubs' => hosts.each_with_index.map do |host, index|
      address, asn = host.is_a?(Array) ? host : [host, 'AS???']
      { 'count' => index + 1, 'host' => address, 'ASN' => asn, 'Snt' => 3 }
    end })
  end

  def classify(*hosts, **options)
    RouteVerifier.classify(RouteVerifier.parse_report(report(*hosts)), target: TARGET, **options)
  end

  def test_cn2_fallback_works_without_asn_dns_and_across_silent_hops
    result = classify('59.43.1.1', '???', '59.43.2.1', TARGET)
    assert_includes result.profiles, 'cn2-gia'
    assert result.reached
    assert_equal [1, 3], result.evidence.map(&:ttl)
    assert_match(/candidate/, result.labels.first)
  end

  def test_single_cn2_router_and_routing_loops_do_not_establish_gia
    [%w[59.43.1.1], %w[59.43.1.1 59.43.1.1]].each do |hosts|
      result = classify(*hosts)
      assert_equal ['cn2'], result.profiles
      assert_match(/unconfirmed/, result.labels.first)
    end
  end

  def test_163_anywhere_prevents_a_gia_claim
    [
      %w[202.97.1.1 59.43.1.1 59.43.2.1],
      %w[59.43.1.1 59.43.2.1 202.97.1.1],
      ['59.43.1.1', ['198.51.100.1', 'AS4134'], '59.43.2.1']
    ].each do |hosts|
      result = classify(*hosts)
      assert_includes result.profiles, 'cn2'
      refute_includes result.profiles, 'cn2-gia'
      assert_match(/mixed/, result.labels.first)
    end
  end

  def test_partial_ttl_window_does_not_establish_gia
    result = classify('59.43.1.1', '59.43.2.1', first_ttl: 5)
    refute_includes result.profiles, 'cn2-gia'
  end

  def test_optional_single_20297_access_hop_keeps_evidence_and_allows_gia_candidate
    hosts = %w[202.97.1.1 59.43.1.1 59.43.2.1]
    refute_includes classify(*hosts).profiles, 'cn2-gia'
    result = classify(*hosts, allow_one_20297: true)
    assert_includes result.profiles, 'cn2-gia'
    assert_includes result.profiles, '163'
    assert_equal IPAddr.new('202.97.1.1'), result.evidence.first.address
    assert_includes result.labels, 'one source-side 202.97 hop allowed'
  end

  def test_access_hop_exception_does_not_allow_extra_163_hops_or_later_transit
    [
      %w[202.97.1.1 202.97.2.1 59.43.1.1 59.43.2.1],
      %w[59.43.1.1 202.97.1.1 59.43.2.1],
      [['198.51.100.1', 'AS4134'], '59.43.1.1', '59.43.2.1'],
      ['202.97.1.1', '59.43.1.1', '59.43.2.1', ['198.51.100.1', 'AS4134'], ['198.51.100.2', 'AS4134']]
    ].each do |hosts|
      result = classify(*hosts, allow_one_20297: true)
      refute_includes result.profiles, 'cn2-gia'
      assert_match(/mixed/, result.labels.first)
    end
    refute_includes classify('202.97.1.1', '59.43.1.1', allow_one_20297: true).profiles, 'cn2-gia'
    refute_includes classify('202.97.1.1', '59.43.1.1', '59.43.2.1',
                            first_ttl: 5, allow_one_20297: true).profiles, 'cn2-gia'
  end

  def test_as4134_handoff_after_cn2_does_not_create_a_false_mixed_route
    hosts = ['202.97.42.142', '59.43.137.237', '59.43.159.98', '???',
             '59.43.182.185', ['66.102.240.18', 'AS4134'], '???']
    result = classify(*hosts, allow_one_20297: true)
    assert_includes result.profiles, 'cn2-gia'
    assert_includes result.labels, 'one AS4134 interface after CN2 (possible handoff)'
    assert_equal IPAddr.new('66.102.240.18'), result.evidence.last.address
    refute result.reached
    refute_includes classify(*hosts).profiles, 'cn2-gia'
    assert_includes classify(*hosts.drop(1)).profiles, 'cn2-gia'
  end

  def test_handoff_exception_does_not_allow_20297_after_cn2_or_weak_cn2_evidence
    refute_includes classify('59.43.1.1', '59.43.2.1', '202.97.1.1',
                            allow_one_20297: true).profiles, 'cn2-gia'
    refute_includes classify('59.43.1.1', ['66.102.240.18', 'AS4134']).profiles, 'cn2-gia'
    refute_includes classify('59.43.1.1', '59.43.2.1', ['66.102.240.18', 'AS4134'],
                            first_ttl: 5).profiles, 'cn2-gia'
  end

  def test_9929_and_cug_are_distinct
    result = classify(['198.51.100.1', 'AS10099'])
    assert_equal ['cug'], result.profiles
    assert_match(/9929 unconfirmed/, result.labels.first)
    result = classify('210.51.1.1', '218.105.1.1', ['198.51.100.1', 'AS10099'])
    assert_includes result.profiles, '9929'
    assert_includes result.profiles, 'cug'
  end

  def test_9929_mixed_with_4837_is_visible
    result = classify('219.158.1.1', '218.105.1.1')
    assert_match(/9929 \+ 4837 \(mixed\)/, result.labels.first)
  end

  def test_asn_classification_for_other_carriers
    { 'AS58807' => 'cmin2', 'AS58453' => 'cmi', 'AS9808' => 'cmnet',
      'AS23764' => 'ctgnet', 'AS4837' => '4837' }.each do |asn, profile|
      assert_equal [profile], classify(['198.51.100.1', asn]).profiles
    end
    assert_equal ['cmnet'], classify('221.183.1.1').profiles
    assert_empty classify('43.252.1.1', '203.22.1.1').profiles
  end

  def test_target_network_is_not_mistaken_for_transit
    result = classify([TARGET, 'AS4809'])
    assert_empty result.profiles
    assert result.reached
  end

  def test_ignored_cidrs_and_addresses_are_excluded_from_classification
    ignored = [IPAddr.new('59.43.1.1'), IPAddr.new('59.43.2.0/24')]
    result = classify('59.43.1.1', '59.43.2.1', '219.158.1.1', ignore: ignored)
    assert_equal ['4837'], result.profiles
  end

  def test_silent_and_unrecognized_routes_are_inconclusive
    result = classify('???', '???')
    assert_empty result.profiles
    refute result.reached
    assert_match(/no replies/, result.labels.first)
    assert_match(/no recognized/, classify('198.51.100.1').labels.first)
  end

  def test_malformed_mtr_reports_are_operational_errors
    ['not json', '{}', '{"report":{"hubs":{}}}', report('hostname'),
     report('59.43.1.1/24'), report('::1'), '{"report":{"hubs":[null]}}'].each do |json|
      assert_raises(RouteVerifier::ProbeError) { RouteVerifier.parse_report(json) }
    end
  end

  def test_network_file_sections_and_inline_comments
    Dir.mktmpdir('route-verifier-test') do |dir|
      path = File.join(dir, 'routes.txt')
      File.write(path, <<~ROUTES)
        # AS1 CN2 GIA / CUVIP
        192.0.2.0/31 # two usable addresses

        # AS2 ordinary
        198.51.100.0/24
        # AS3 9929
        203.0.113.1/32
      ROUTES
      entries = RouteVerifier.read_networks(path)
      assert_equal 2, entries.length
      assert_equal %w[cn2-gia 9929], entries.first.expected
      assert_equal ['9929'], entries.last.expected
      assert_equal 3, RouteVerifier.read_networks(path, all: true).length
    end
  end

  def test_address_sampling_handles_small_networks_and_excludes_broadcast
    assert_equal '192.0.2.7', RouteVerifier.random_address(IPAddr.new('192.0.2.7/32'))
    30.times do
      assert_includes %w[192.0.2.0 192.0.2.1], RouteVerifier.random_address(IPAddr.new('192.0.2.0/31'))
      assert_includes %w[192.0.2.1 192.0.2.2], RouteVerifier.random_address(IPAddr.new('192.0.2.0/30'))
    end
  end

  def test_no_response_retries_are_bounded_and_keep_partial_hops
    options, = RouteVerifier.parse_options(['--retries', '2'])
    entry = RouteVerifier::Entry.new(network: IPAddr.new("#{TARGET}/32"), expected: [])
    runner = Object.new
    hops = RouteVerifier.parse_report(report('198.51.100.1', '???'))
    runner.define_singleton_method(:trace) { |_target| hops }
    attempts = RouteVerifier.check(entry, options, runner)
    assert_equal 3, attempts.length
    assert_equal IPAddr.new('198.51.100.1'), attempts.last[1].first.address
  end

  def test_command_failures_are_not_retried_as_unreachable_targets
    options, = RouteVerifier.parse_options([])
    entry = RouteVerifier::Entry.new(network: IPAddr.new(TARGET), expected: [])
    calls = 0
    runner = Object.new
    runner.define_singleton_method(:trace) do |_target|
      calls += 1
      raise RouteVerifier::ProbeError, 'missing mtr'
    end
    assert_raises(RouteVerifier::ProbeError) { RouteVerifier.check(entry, options, runner) }
    assert_equal 1, calls
  end

  def test_invalid_options_fail_before_probing
    [%w[--jobs 0], %w[--count -1], %w[--cycles 0], %w[--timeout 0],
     %w[--retries -1], %w[-t 0-30], %w[-t 8-4], %w[-t 1-256],
     %w[-t invalid], %w[-n ::1], ['--ssh', '-oProxyCommand=bad'],
     ['--ssh', 'host command'], %w[--expect invalid], ['unexpected']].each do |argv|
      error = StringIO.new
      assert_equal 2, RouteVerifier.main(argv, output: StringIO.new, error: error), argv.inspect
      assert_match(/ERROR/, error.string)
    end
  end

  def test_deadline_kills_a_child_that_ignores_term
    runner = RouteVerifier::Runner.new(timeout: 1)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    error = assert_raises(RouteVerifier::ProbeError) do
      runner.capture([RbConfig.ruby, '-e', "trap('TERM') {}; sleep 20"])
    end
    assert_match(/timed out/, error.message)
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 5
  end

  def test_deadline_also_covers_pipes_left_open_by_a_descendant
    runner = RouteVerifier::Runner.new(timeout: 1)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_raises(RouteVerifier::ProbeError) do
      runner.capture([RbConfig.ruby, '-e', 'fork { sleep 20 }; exit'])
    end
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 5
  end

  def test_subprocess_diagnostics_and_missing_executable
    runner = RouteVerifier::Runner.new(timeout: 5)
    error = assert_raises(RouteVerifier::ProbeError) do
      runner.capture([RbConfig.ruby, '-e', 'warn "unknown interface"; exit 42'])
    end
    assert_match(/exited 42: unknown interface/, error.message)
    assert_raises(RouteVerifier::ProbeError) { runner.capture(['/nonexistent/route-verifier-mtr']) }
  end

  def with_fake_commands(mtr_source)
    Dir.mktmpdir('route-verifier-test') do |dir|
      mtr = File.join(dir, 'mtr')
      ssh = File.join(dir, 'ssh')
      File.write(mtr, "#!#{RbConfig.ruby}\nrequire 'json'\n#{mtr_source}\n")
      File.write(ssh, "#!#{RbConfig.ruby}\nexec('sh', '-c', ARGV.last)\n")
      File.chmod(0o755, mtr, ssh)
      yield dir
    end
  end

  def run_cli(dir, *argv)
    Open3.capture3({ 'PATH' => "#{dir}:#{ENV.fetch('PATH')}" }, RbConfig.ruby,
                  File.expand_path('../verify.rb', __dir__), *argv)
  end

  def test_cli_ssh_interface_is_shell_escaped_and_local_arguments_are_preserved
    source = <<~RUBY
      File.write(File.join(__dir__, 'arguments.json'), JSON.generate(ARGV))
      puts #{report('59.43.1.1', '???', '59.43.2.1', TARGET).inspect}
    RUBY
    with_fake_commands(source) do |dir|
      marker = File.join(dir, 'injected')
      interface = "wan; touch #{marker}"
      stdout, stderr, status = run_cli(dir, '-n', TARGET, '--ssh', 'probe-host',
                                      '--interface', interface, '--expect', 'cn2-gia', '-v')
      assert status.success?, stderr
      assert_match(/MATCH.*CN2 GIA candidate/, stdout)
      refute File.exist?(marker)
      args = JSON.parse(File.read(File.join(dir, 'arguments.json')))
      assert_equal interface, args[args.index('--interface') + 1]
      assert_includes args, '--aslookup'
      assert_equal TARGET, args.last

      _stdout, stderr, status = run_cli(dir, '-n', TARGET, '--cycles', '1', '--interface', 'lo')
      assert status.success?, stderr
      args = JSON.parse(File.read(File.join(dir, 'arguments.json')))
      assert_equal '1', args[args.index('--report-cycles') + 1]
      assert_equal 'lo', args[args.index('--interface') + 1]
    end
  end

  def test_cli_preserves_all_requested_samples_and_warns_on_mixed_gia
    with_fake_commands("puts #{report('59.43.1.1', '202.97.1.1', TARGET).inspect}") do |dir|
      stdout, stderr, status = run_cli(dir, '-n', TARGET, '--expect', 'cn2-gia', '-c', '5', '-j', '2')
      assert_equal 1, status.exitstatus, stderr
      assert_equal 5, stdout.lines.count { |line| line.start_with?('WARN ') }
      assert_match(/GIA\/GT unconfirmed/, stdout)
    end
  end

  def test_cli_operational_errors_are_distinct_from_route_warnings
    with_fake_commands('warn "mtr needs network capabilities"; exit 1') do |dir|
      _stdout, stderr, status = run_cli(dir, '-n', TARGET)
      assert_equal 2, status.exitstatus
      assert_match(/mtr needs network capabilities/, stderr)
    end
  end

  def test_cli_single_20297_exception_is_opt_in
    with_fake_commands("puts #{report('202.97.1.1', '59.43.1.1', '59.43.2.1', TARGET).inspect}") do |dir|
      _stdout, stderr, status = run_cli(dir, '-n', TARGET, '--expect', 'cn2-gia')
      assert_equal 1, status.exitstatus, stderr
      stdout, stderr, status = run_cli(dir, '-n', TARGET, '--expect', 'cn2-gia', '--allow-one-20297')
      assert status.success?, stderr
      assert_match(/MATCH.*CN2 GIA candidate/, stdout)
      assert_match(/202.97 hop allowed/, stdout)
    end
  end

  def test_cli_all_silent_output_is_finite
    with_fake_commands("puts #{report('???', '???').inspect}") do |dir|
      stdout, stderr, status = run_cli(dir, '-n', TARGET, '--retries', '1', '-v')
      assert_equal 1, status.exitstatus, stderr
      assert_match(/UNKNOWN.*no replies/, stdout)
      assert_match(/2 attempt\(s\)/, stdout)
      assert_equal 2, stdout.lines.count { |line| line.include?('target ') }
    end
  end
end
