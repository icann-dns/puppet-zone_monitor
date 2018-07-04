# @sumary 
#  Module used to configere the zone monitor scripts
# @param
#   tsigs: list of tsigs used by the monitor scripts
# @param
#   zones: list of zones used by the monitor scripts
# @param
#   remotes: list of remotes used by the monitor scripts
# @param
#   zone_report: weather to configure the zone report
# @param
#   rrsig_report: weather to configure the rrsig report
# @param
#   rdns_report: weather to configure the rdns report
#
class zone_monitor (
  Stdlib::Absolutepath               $conf_dir  = '/usr/local/etc/zone_monitor',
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
  Stdlib::Absolutepath               $node_hiera_data     = '/etc/hieradata/nodes',
  Boolean                            $monitor_imrs        = true,
) {
  ensure_packages(['libyaml-perl'])
  unless $tsigs.has_key($default_tsig_name) {
    fail("\$tsigs must contain a tisg matching \$default_tsig_name (${default_tsig_name})")
  }
  $gsi_servers.each |String $gsi_server| {
    unless $remotes.has_key($gsi_server) {
      fail("\$remotes must contain a server for all entries in \$gsi_servers. ${gsi_server} is missing")
    }
  }
  $tsig = $tsigs[$default_tsig_name]
  file {$conf_dir:
    ensure =>  directory,
  }
  file {"${conf_dir}/nameservers.conf":
    ensure  => file,
    content => template('zone_monitor/etc/nameservers.conf.erb'),
  }
  file {"${bin_dir}/rdns_report":
    ensure => $rdns_report_ensure,
    mode   => '0555',
    source => 'puppet:///modules/zone_monitor/bin/rdns_report',
  }
  file {"${bin_dir}/rrsig_check":
    ensure  => $rrsig_report_ensure,
    mode    => '0555',
    content => template('zone_monitor/bin/rrsig_check.erb'),
  }
  file {"${bin_dir}/zone_report":
    ensure  => $zone_report_ensure,
    mode    => '0555',
    content => template('zone_monitor/bin/zone_report.erb'),
  }
}
