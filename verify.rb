#!/usr/bin/env ruby
# frozen_string_literal: true

require 'ipaddr'
require 'json'
require 'open3'
require 'optparse'
require 'shellwords'

module RouteVerifier
  class ProbeError < StandardError; end

  Entry = Struct.new(:network, :section, :expected, keyword_init: true)
  Hop = Struct.new(:ttl, :address, :asns, keyword_init: true)
  Result = Struct.new(:profiles, :labels, :evidence, :reached, keyword_init: true)

  PROFILES = %w[cn2 cn2-gia 163 9929 cug 4837 cmin2 cmi cmnet ctgnet].freeze
  ASN_PROFILES = {
    4809 => 'cn2', 4134 => '163', 9929 => '9929', 10099 => 'cug',
    4837 => '4837', 58807 => 'cmin2', 58453 => 'cmi', 9808 => 'cmnet',
    23764 => 'ctgnet'
  }.freeze

  # Router interfaces can be absent from BGP/ASN DNS (notably 59.43.0.0/16).
  # Keep fallbacks to backbone signatures; broad customer allocations such as
  # 43.252.0.0/16 and 203.22.0.0/16 do not identify a carrier reliably.
  PREFIX_ASNS = {
    '59.43.0.0/16' => 4809, '202.97.0.0/16' => 4134,
    '218.105.0.0/16' => 9929, '210.51.0.0/16' => 9929,
    '219.158.0.0/16' => 4837, '221.183.0.0/16' => 9808,
    '111.24.0.0/16' => 9808
  }.map { |prefix, asn| [IPAddr.new(prefix), asn] }.freeze

  def self.ipv4(value)
    network = IPAddr.new(value)
    raise ArgumentError, "IPv4 is required: #{value}" unless network.ipv4?

    network
  end

  def self.expected_profiles(section)
    profiles = []
    profiles << 'cn2-gia' if section.match?(/CN2\s*GIA/i)
    profiles << 'cn2' if section.match?(/CN2/i) && !profiles.include?('cn2-gia')
    profiles << '9929' if section.match?(/9929|CUVIP/i)
    profiles << 'cmin2' if section.match?(/CMIN2/i)
    profiles << 'ctgnet' if section.match?(/CTGNET/i)
    profiles
  end

  def self.read_networks(filename, all: false)
    section = ''
    entries = []
    File.foreach(filename).with_index(1) do |line, number|
      if line.lstrip.start_with?('#')
        section = line.sub(/^\s*#\s*/, '').strip
        next
      end

      value = line.split('#', 2).first.to_s.strip
      next if value.empty?

      expected = expected_profiles(section)
      next if expected.empty? && !all

      begin
        entries << Entry.new(network: ipv4(value), section: section, expected: expected)
      rescue ArgumentError => e
        raise ArgumentError, "#{filename}:#{number}: #{e.message}"
      end
    end
    entries
  end

  def self.random_address(network)
    range = network.to_range
    first = range.begin.to_i
    last = range.end.to_i
    # Both addresses in a /31, and the sole address in a /32, are usable.
    first, last = first + 1, last - 1 if network.prefix < 31
    IPAddr.new(rand(first..last), Socket::AF_INET).to_s
  end

  def self.parse_report(output)
    hubs = JSON.parse(output).fetch('report').fetch('hubs')
    raise ProbeError, 'MTR JSON report.hubs is not an array' unless hubs.is_a?(Array)

    hubs.map do |hub|
      host = hub.fetch('host')
      address = host == '???' ? nil : ipv4(host)
      raise ArgumentError, "invalid hop address: #{host}" if address && address.prefix != 32

      ttl = Integer(hub.fetch('count'))
      raise ArgumentError, "invalid hop TTL: #{ttl}" unless (1..255).cover?(ttl)

      asns = address ? hub.fetch('ASN', '').to_s.scan(/\b(?:AS)?(\d+)\b/).flatten.map(&:to_i) : []
      signature = PREFIX_ASNS.find { |prefix, _asn| address && prefix.include?(address) }
      asns << signature.last if signature
      Hop.new(ttl: ttl, address: address, asns: asns.uniq)
    end.sort_by(&:ttl)
  rescue JSON::ParserError, KeyError, TypeError, NoMethodError, ArgumentError => e
    raise ProbeError, "invalid MTR JSON: #{e.message}"
  end

  def self.classify(hops, target:, first_ttl: 1, ignore: [], allow_one_20297: false)
    destination = ipv4(target)
    evidence = hops.select do |hop|
      hop.address && hop.address != destination &&
        ignore.none? { |network| network.include?(hop.address) }
    end
    by_profile = Hash.new { |hash, key| hash[key] = [] }
    evidence.each do |hop|
      hop.asns.each do |asn|
        profile = ASN_PROFILES[asn]
        by_profile[profile] << hop if profile
      end
    end
    profiles = by_profile.keys
    labels = []
    if profiles.include?('cn2')
      telecom_hops = by_profile['163']
      backbone_hops, other_telecom_hops = telecom_hops.partition do |hop|
        IPAddr.new('202.97.0.0/16').include?(hop.address)
      end
      # Some broadband access paths enter CN2 through one local 163 router.
      # Restrict the exception to that source-side hop, keeping it in evidence.
      access_hop = allow_one_20297 && backbone_hops.length == 1 &&
                   backbone_hops.first.ttl < by_profile['cn2'].first.ttl
      # An overseas handoff can use an AS4134-registered interface after CN2.
      # One such interface does not establish a separate 163 backbone segment.
      handoff_hop = other_telecom_hops.length == 1 &&
                    other_telecom_hops.first.ttl > by_profile['cn2'].last.ttl
      if (backbone_hops.any? && !access_hop) || (other_telecom_hops.any? && !handoff_hop)
        labels << 'CN2 + Telecom AS4134 (mixed; GIA/GT unconfirmed)'
      elsif by_profile['cn2'].map(&:address).uniq.length >= 2 && first_ttl == 1
        profiles << 'cn2-gia'
        labels << 'CN2 GIA candidate (not proof of service tier)'
        labels << 'one source-side 202.97 hop allowed' if access_hop
        labels << 'one AS4134 interface after CN2 (possible handoff)' if handoff_hop
      else
        labels << 'CN2 (GIA unconfirmed)'
      end
    elsif profiles.include?('163')
      labels << 'Telecom 163 / AS4134'
    end
    if profiles.include?('9929')
      labels << (profiles.include?('4837') ? 'Unicom 9929 + 4837 (mixed)' : 'Unicom 9929')
    elsif profiles.include?('4837')
      labels << 'Unicom 4837'
    end
    labels << (profiles.include?('9929') ? 'Unicom CUG' : 'Unicom CUG (9929 unconfirmed)') if profiles.include?('cug')
    labels << 'Mobile CMIN2' if profiles.include?('cmin2')
    labels << 'Mobile CMI' if profiles.include?('cmi')
    labels << 'Mobile CMNET' if profiles.include?('cmnet')
    labels << 'Telecom CTGNET' if profiles.include?('ctgnet')
    if labels.empty?
      labels << (hops.any?(&:address) ? 'inconclusive (no recognized transit backbone)' : 'inconclusive (no replies)')
    end
    Result.new(profiles: profiles, labels: labels,
               evidence: evidence.select { |hop| hop.asns.any? { |asn| ASN_PROFILES.key?(asn) } },
               reached: hops.any? { |hop| hop.address == destination })
  end

  class Runner
    def initialize(options)
      @options = options
    end

    def command(target)
      args = ['mtr', '-4', '--json', '--no-dns', '--aslookup',
              '--report-cycles', @options[:cycles].to_s,
              '--first-ttl', @options[:first_ttl].to_s,
              '--max-ttl', @options[:max_ttl].to_s,
              '--max-unknown', @options[:max_ttl].to_s]
      args.concat(['--interface', @options[:interface]]) if @options[:interface]
      args << target
      return args unless @options[:ssh]

      # SSH joins the remote command for a shell; escape each MTR argument once.
      ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
       '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2',
       '--', @options[:ssh], Shellwords.join(args)]
    end

    def capture(command)
      Open3.popen3(*command, pgroup: true) do |stdin, stdout, stderr, process|
        stdin.close
        readers = [stdout, stderr].map { |stream| Thread.new { stream.read } }
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @options[:timeout]
        begin
          [process, *readers].each do |thread|
            remaining = [deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC), 0].max
            raise ProbeError, "command timed out after #{@options[:timeout]}s" unless thread.join(remaining)
          end

          output, error = readers.map(&:value)
          unless process.value.success?
            raise ProbeError, "#{command.first} exited #{process.value.exitstatus}: #{error.strip}"
          end
          output
        ensure
          if process.alive? || readers.any?(&:alive?)
            signal_group('TERM', process.pid)
            process.join(0.5)
            readers.each { |reader| reader.join(0.25) }
            signal_group('KILL', process.pid) if process.alive? || readers.any?(&:alive?)
          end
          readers.each(&:join)
        end
      end
    rescue SystemCallError => e
      raise ProbeError, e.message
    end

    def trace(target)
      RouteVerifier.parse_report(capture(command(target)))
    end

    private

    def signal_group(signal, pid)
      Process.kill(signal, -pid)
    rescue Errno::ESRCH
      # The child may have exited between the wait and the signal.
    end
  end

  def self.check(entry, options, runner)
    attempts = []
    (options[:retries] + 1).times do
      target = random_address(entry.network)
      hops = runner.trace(target)
      result = classify(hops, target: target, first_ttl: options[:first_ttl],
                        ignore: options[:ignore], allow_one_20297: options[:allow_one_20297])
      attempts << [target, hops, result]
      break unless result.profiles.empty?
    end
    attempts
  end

  def self.print_result(entry, attempts, options, output)
    target, _hops, result = attempts.last
    expected = options[:expect] ? [options[:expect]] : entry.expected
    matched = expected.empty? ? !result.profiles.empty? : !(result.profiles & expected).empty?
    status = result.profiles.empty? ? 'UNKNOWN' : (matched ? 'MATCH' : 'WARN')
    cidr = "#{entry.network}/#{entry.network.prefix}"
    output.puts "#{status} #{cidr} #{target}: #{result.labels.join('; ')}"
    output.puts "  expected: #{expected.join(' or ')}" unless expected.empty?
    output.puts "  destination #{result.reached ? 'replied' : 'did not reply'}; #{attempts.length} attempt(s)"
    if options[:verbose]
      attempts.each_with_index do |(address, hops, _result), index|
        output.puts "  attempt #{index + 1}, target #{address}:"
        hops.each do |hop|
          ignored = hop.address && options[:ignore].any? { |network| network.include?(hop.address) }
          output.puts "    #{hop.ttl}: #{hop.address || '*'} #{hop.asns.map { |asn| "AS#{asn}" }.join(',')}#{' (ignored)' if ignored}"
        end
      end
    else
      evidence = result.evidence.map { |hop| "#{hop.ttl}:#{hop.address}[#{hop.asns.map { |asn| "AS#{asn}" }.join(',')}]" }
      output.puts "  evidence: #{evidence.join(' -> ')}" unless evidence.empty?
    end
    matched ? 0 : 1
  end

  def self.parse_options(argv)
    options = { file: 'chnroutes-alike.txt', count: 1, jobs: 4, first_ttl: 1,
                max_ttl: 30, cycles: 3, timeout: 60, retries: 2, ignore: [] }
    parser = OptionParser.new do |opts|
      opts.banner = 'Usage: verify.rb [options]'
      opts.on('-f', '--file FILE', 'Route list (default: chnroutes-alike.txt)') { |v| options[:file] = v }
      opts.on('-n', '--network CIDR', 'One IPv4 network or address') { |v| options[:network] = ipv4(v) }
      opts.on('--all', 'Include sections without premium-route labels') { options[:all] = true }
      opts.on('-c', '--count COUNT', Integer, 'Targets per network (default: 1)') { |v| options[:count] = v }
      opts.on('-j', '--jobs JOBS', Integer, 'Concurrent MTR commands (default: 4)') { |v| options[:jobs] = v }
      opts.on('-t', '--ttlrange MIN-MAX', 'TTL range (default: 1-30)') do |v|
        raise OptionParser::InvalidArgument, 'TTL range must be MIN-MAX' unless v.match?(/\A\d+-\d+\z/)

        options[:first_ttl], options[:max_ttl] = v.split('-').map(&:to_i)
      end
      opts.on('-i', '--ignore CIDRS', Array, 'Ignore comma-separated IPs/CIDRs; repeatable') { |v| options[:ignore].concat(v.map { |ip| ipv4(ip) }) }
      opts.on('--ssh HOST', 'Run MTR over SSH (uses SSH config)') { |v| options[:ssh] = v }
      opts.on('-I', '--interface NAME', 'Outgoing interface on the probing host') { |v| options[:interface] = v }
      opts.on('--cycles COUNT', Integer, 'MTR cycles per target (default: 3)') { |v| options[:cycles] = v }
      opts.on('--timeout SECONDS', Integer, 'Deadline per MTR/SSH command (default: 60)') { |v| options[:timeout] = v }
      opts.on('--retries COUNT', Integer, 'Extra targets for inconclusive traces (default: 2)') { |v| options[:retries] = v }
      opts.on('--expect PROFILE', PROFILES, "Override expected route: #{PROFILES.join(', ')}") { |v| options[:expect] = v }
      opts.on('--allow-one-20297', 'Allow one 202.97.* access hop before CN2 for GIA candidates') { options[:allow_one_20297] = true }
      opts.on('-v', '--verbose', 'Show every hop and retry') { options[:verbose] = true }
      opts.on('-h', '--help', 'Show help') { options[:help] = true }
    end
    parser.parse!(argv)
    raise OptionParser::InvalidArgument, "unexpected arguments: #{argv.join(' ')}" unless argv.empty?

    %i[count jobs cycles timeout].each do |key|
      raise OptionParser::InvalidArgument, "#{key} must be positive" unless options[key].positive?
    end
    raise OptionParser::InvalidArgument, 'retries must be nonnegative' if options[:retries].negative?
    unless (1..255).cover?(options[:first_ttl]) && (options[:first_ttl]..255).cover?(options[:max_ttl])
      raise OptionParser::InvalidArgument, 'TTL range must satisfy 1 <= MIN <= MAX <= 255'
    end
    if options[:ssh] && (options[:ssh].empty? || options[:ssh].start_with?('-') || options[:ssh].match?(/\s/))
      raise OptionParser::InvalidArgument, 'SSH host must be a hostname, alias, or user@host'
    end
    [options, parser]
  end

  def self.main(argv, output: $stdout, error: $stderr)
    options, parser = parse_options(argv)
    if options[:help]
      output.puts parser
      return 0
    end
    entries = if options[:network]
                [Entry.new(network: options[:network], section: '', expected: [])]
              else
                read_networks(options[:file], all: options[:all])
              end
    raise ArgumentError, 'no eligible networks found (use --all for unlabelled sections)' if entries.empty?

    queue = Queue.new
    entries.each { |entry| options[:count].times { queue << entry } }
    queue.close
    runner = Runner.new(options)
    mutex = Mutex.new
    status = 0
    output.puts 'Classifying forward paths; GIA candidates and hop ASNs do not prove service tier or return routing.'
    workers = Array.new([options[:jobs], queue.size].min) do
      Thread.new do
        while (entry = queue.pop)
          begin
            attempts = check(entry, options, runner)
            mutex.synchronize { status = [status, print_result(entry, attempts, options, output)].max }
          rescue ProbeError => e
            mutex.synchronize do
              error.puts "ERROR #{entry.network}/#{entry.network.prefix}: #{e.message}"
              status = 2
              queue.clear
            end
          end
        end
      end
    end
    workers.each(&:value)
    status
  rescue OptionParser::ParseError, ArgumentError, SystemCallError => e
    error.puts "ERROR: #{e.message}"
    2
  ensure
    workers&.each { |worker| worker.kill if worker.alive? }
    workers&.each(&:join)
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    exit RouteVerifier.main(ARGV)
  rescue Interrupt
    warn 'Interrupted'
    exit 130
  end
end
