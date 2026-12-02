# @summary 
#  Module used to configere the zone monitor scripts
# @param tsigs 
#   list of tsigs used by the monitor scripts
# @param zones
#   list of zones used by the monitor scripts
# @param remotes
#   list of remotes used by the monitor scripts
# @param gsi_servers
#   list of servers respnoisible for distributing signed zones
# @param default_tsig_name
#   the defaulttsig key, esencially used to pull zones from gsi
# @param default_masters
#   list of masters to use if a zone deffinition dosn't specify them directly
# @param default_provide_xfrs
#   list of slaves to use if a zone deffinition dosn't specify them directly
# @param zone_report_ensure
#   weather to configure the zone report
# @param rrsig_report_ensure
#   weather to configure the rrsig report
# @param rdns_report_ensure
#   weather to configure the rdns report
# @param monitor_imrs
#   indicats if we want to monitor imrs nodes with the zone_reportr
# @param node_hiera_data
#   where to find hiera data, used to create a list 
#   of imrs nodes if monitor_imrs is true
# @param conf_dir
#   dirpath for configuration files
# @param bin_dir
#   dirpath for binaries
# @param enable
#   is this module enabled (boolean)
class zone_monitor (
  Stdlib::Absolutepath               $conf_dir             = '/usr/local/etc/zone_monitor',
  Stdlib::Absolutepath               $bin_dir              = '/usr/local/bin',
  Hash[String, Dns::Zone]            $zones                = {},
  Hash[String, Zone_monitor::Tsig]   $tsigs                = {},
  Hash[String, Zone_monitor::Remote] $remotes              = {},
  Array                              $gsi_servers          = [],
  String                             $default_tsig_name    = 'NOKEY',
  Array[String]                      $default_masters      = [],
  Array[String]                      $default_provide_xfrs = [],
  Enum['present', 'absent']          $zone_report_ensure   = 'present',
  Enum['present', 'absent']          $rrsig_report_ensure  = 'present',
  Enum['present', 'absent']          $rdns_report_ensure   = 'present',
  Boolean                            $monitor_imrs         = true,
  Boolean                            $enable               = true,
  Stdlib::Absolutepath               $node_hiera_data      = '/etc/hieradata/nodes',
) {
  stdlib::ensure_packages(['libyaml-perl', 'libdate-calc-perl', 'libsort-naturally-perl'])
  unless $default_tsig_name in $tsigs {
    fail("\$tsigs must contain a tisg matching \$default_tsig_name (${default_tsig_name})")
  }
  $gsi_servers.each |String $gsi_server| {
    unless $gsi_server in $remotes {
      fail("\$remotes must contain a server for all entries in \$gsi_servers. ${gsi_server} is missing")
    }
  }
  $tsig = $tsigs[$default_tsig_name]
  file { $conf_dir:
    ensure => directory,
  }
  $rrsig_config = {
    'zones' => $zones,
    'tsig' => $tsig + { 'name' => $default_tsig_name },
    'servers' => $gsi_servers,
  }
  file { "${conf_dir}/rrsig_check.json":
    ensure  => file,
    content => $rrsig_config.stdlib::to_json,
  }
  file { "${conf_dir}/nameservers.conf":
    ensure  => file,
    content => template('zone_monitor/etc/nameservers.conf.erb'),
  }
  file { "${bin_dir}/rdns_report":
    ensure => $rdns_report_ensure,
    mode   => '0555',
    owner  => 'root',
    group  => 'root',
    source => 'puppet:///modules/zone_monitor/bin/rdns_report',
  }
  file { "${bin_dir}/rdns_report.cron":
    ensure  => $rdns_report_ensure,
    mode    => '0555',
    owner   => 'root',
    group   => 'root',
    source  => 'puppet:///modules/zone_monitor/bin/rdns_report.cron',
    require => File["${bin_dir}/rdns_report"],
  }
  cron { 'rdns_report':
    ensure  => $rdns_report_ensure,
    command => "${bin_dir}/rdns_report.cron internal-rdns-daily-report@icann.org",
    user    => 'root',
    minute  => fqdn_rand(60),
    hour    => fqdn_rand(24),
    require => File["${bin_dir}/rdns_report.cron"],
  }
  file { "${bin_dir}/rrsig_check":
    ensure  => $rrsig_report_ensure,
    mode    => '0555',
    owner   => 'root',
    group   => 'root',
    content => template('zone_monitor/bin/rrsig_check.erb'),
  }
  file { "${bin_dir}/rrsig_check.cron":
    ensure  => $rrsig_report_ensure,
    mode    => '0555',
    owner   => 'root',
    group   => 'root',
    source  => 'puppet:///modules/zone_monitor/bin/rrsig_check.cron',
    require => File["${bin_dir}/rrsig_check"],
  }
  cron { 'rrsig_check':
    ensure  => $rrsig_report_ensure,
    command => "${bin_dir}/rrsig_check.cron",
    user    => 'root',
    minute  => fqdn_rand(60),
    hour    => '*/6',
    require => File["${bin_dir}/rrsig_check.cron"],
  }
  file { "${bin_dir}/zone_report":
    ensure  => $zone_report_ensure,
    mode    => '0555',
    owner   => 'root',
    group   => 'root',
    content => template('zone_monitor/bin/zone_report.erb'),
  }
  file { "${bin_dir}/zone_report.cron":
    ensure  => $zone_report_ensure,
    mode    => '0555',
    owner   => 'root',
    group   => 'root',
    source  => 'puppet:///modules/zone_monitor/bin/zone_report.cron',
    require => File["${bin_dir}/zone_report"],
  }
  cron { 'zone_report':
    ensure  => $zone_report_ensure,
    command => "${bin_dir}/zone_report.cron dnsops-robots@icann.org",
    user    => 'root',
    minute  => fqdn_rand(60),
    hour    => '*/2',
    require => File["${bin_dir}/zone_report.cron"],
  }
}
